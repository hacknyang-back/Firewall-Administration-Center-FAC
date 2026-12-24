"""Persistent configuration store: candidate, running and numbered revisions.

Layout (``FAC_DATA_DIR``, default /var/lib/fac):
    candidate.json      configuration being edited
    candidate-edu.json  practice draft: what the Easy/Learning Center labs edit instead of the candidate
    running.json        last confirmed configuration
    revisions/000001.json  {"meta": {...}, "config": {...}} (the newest KEEP_REVISIONS)
    audit.log           JSON lines of every admin action; audit.log.1 and audit-<time>.log.gz are older parts,
                        compressed but never deleted
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import shutil
import threading
import time
from contextvars import ContextVar
from pathlib import Path

from .defaults import default_config
from .models import FacConfig

# True while a request of a practice lab is served (header X-FAC-Draft: edu): the candidate that request reads
# and writes is the practice draft, so a lab can neither change nor lose the administrator's configuration.
DRAFT: ContextVar[bool] = ContextVar("fac_draft", default=False)

KEEP_REVISIONS = 500
AUDIT_ROTATE_BYTES = 5 * 1024 * 1024


def clean_text(x):
    """Text from outside may hold half of a surrogate pair, which no file and no answer can carry as UTF-8."""
    if isinstance(x, str):
        return x.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    if isinstance(x, dict):
        return {clean_text(k): clean_text(v) for k, v in x.items()}
    return [clean_text(v) for v in x] if isinstance(x, (list, tuple)) else x


class Store:
    def __init__(self, data_dir: str | os.PathLike):
        self.dir = Path(data_dir)
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.dir.stat().st_mode & 0o077 and self.dir.stat().st_uid == os.geteuid():
            self.dir.chmod(0o700)  # keys, password hash, captures: for the owner only
        self.rev_dir = self.dir / "revisions"
        self.rev_dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "rulesets").mkdir(exist_ok=True)
        (self.dir / "captures").mkdir(exist_ok=True)
        self.lock = threading.RLock()
        if not (self.dir / "candidate.json").exists():
            self.save_candidate(default_config())

    # ---- helpers -------------------------------------------------------
    def write_text(self, path: Path, text: str) -> None:
        """Atomic and on disk before it counts: a power loss leaves the old or the new file, never half of one."""
        tmp = path.with_suffix(".tmp")
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    def _write(self, path: Path, data: dict) -> None:
        self.write_text(path, json.dumps(data, indent=2, ensure_ascii=False))

    # ---- candidate / running ------------------------------------------
    @property
    def draft(self) -> Path:
        return self.dir / "candidate-edu.json"

    def candidate(self) -> FacConfig:
        with self.lock:
            # no draft yet: a lab starts from what the administrator has
            if DRAFT.get() and self.draft.exists():
                return FacConfig.model_validate_json(self.draft.read_text())
            return self.admin_candidate()

    def admin_candidate(self) -> FacConfig:
        """The administrator's candidate, also while a practice lab is served."""
        with self.lock:
            return FacConfig.model_validate_json((self.dir / "candidate.json").read_text())

    def save_candidate(self, cfg: FacConfig) -> None:
        with self.lock:
            FacConfig.model_validate(cfg.model_dump())  # full re-validation incl. references
            self._write(self.draft if DRAFT.get() else self.dir / "candidate.json", cfg.model_dump())

    def edit(self, change) -> FacConfig:
        """Read the candidate, let ``change(dict)`` alter it, save it: one step, so two requests at the same time
        (two tabs, two administrators) cannot lose each other's change."""
        with self.lock:
            d = self.candidate().model_dump()
            change(d)
            cfg = FacConfig.model_validate(d)
            self.save_candidate(cfg)
            return cfg

    def _running_path(self, target: str) -> Path:
        return self.dir / ("running.json" if target == "host" else f"running-{target}.json")

    def running(self, target: str = "host") -> FacConfig | None:
        """Last confirmed configuration of a target (host machine or practice lab)."""
        p = self._running_path(target)
        return FacConfig.model_validate_json(p.read_text()) if p.exists() else None

    def running_or_none(self, target: str = "host") -> FacConfig | None:
        """For readers that must keep working (status, a repairing apply) when the file is damaged;
        ``ApplyManager.restore_confirmed`` is the place that reports the damage."""
        try:
            return self.running(target)
        except (OSError, ValueError):
            return None

    def set_running(self, cfg: FacConfig, target: str = "host") -> None:
        with self.lock:
            self._write(self._running_path(target), cfg.model_dump())

    def dirty(self, target: str = "host") -> bool:
        r = self.running_or_none(target)
        return r is None or r.model_dump() != self.candidate().model_dump()

    # ---- revisions -----------------------------------------------------
    def add_revision(self, cfg: FacConfig, message: str, user: str, target: str) -> int:
        with self.lock:
            nums = [int(p.stem) for p in self.rev_dir.glob("*.json")]
            n = max(nums, default=0) + 1
            meta = {"rev": n, "time": time.time(), "user": user, "message": message, "target": target}
            self._write(self.rev_dir / f"{n:06d}.json", {"meta": meta, "config": cfg.model_dump()})
            for old in sorted(nums)[:-(KEEP_REVISIONS - 1)]:
                (self.rev_dir / f"{old:06d}.json").unlink(missing_ok=True)
            return n

    def revisions(self) -> list[dict]:
        out = []
        for p in sorted(self.rev_dir.glob("*.json"), reverse=True):
            try:
                out.append(json.loads(p.read_text())["meta"])
            except (OSError, ValueError, KeyError, TypeError):  # one damaged file must not hide the others
                continue
        return out

    def revision(self, n: int) -> FacConfig:
        d = json.loads((self.rev_dir / f"{n:06d}.json").read_text())
        return FacConfig.model_validate(d["config"])

    # ---- audit ---------------------------------------------------------
    def audit(self, user: str, action: str, detail: str = "", ok: bool = True, meta: dict | None = None) -> None:
        rec = {"time": time.time(), "user": user[:64], "action": action[:200], "detail": detail[:4000], "ok": ok}
        if meta:  # AI Agent Boarding: actor, provider, session, experiment, approval
            rec["meta"] = meta
        line = json.dumps(clean_text(rec), ensure_ascii=False)
        p = self.dir / "audit.log"
        try:
            with self.lock:
                with open(p, "a") as f:
                    f.write(line + "\n")
                if p.stat().st_size >= AUDIT_ROTATE_BYTES:
                    self._rotate_audit(p)
        except OSError as e:  # a full disk must not stop a rollback half way; the journal keeps the record
            logging.getLogger("fac").error("audit log not writable (%s): %s", e, line)

    def _rotate_audit(self, p: Path) -> None:
        old = self.dir / "audit.log.1"
        if old.exists():
            tmp = self.dir / "audit.gz.tmp"
            with open(old, "rb") as src, gzip.open(tmp, "wb") as dst:
                shutil.copyfileobj(src, dst)
            os.replace(tmp, self.dir / f"audit-{time.time_ns()}.log.gz")
        os.replace(p, old)

    def audit_tail(self, limit: int = 200) -> list[dict]:
        """Newest first. Reads only the end of the current and the previous part."""
        out: list[dict] = []
        with self.lock:
            for p in (self.dir / "audit.log", self.dir / "audit.log.1"):
                if len(out) >= limit or not p.exists():
                    continue
                with open(p, "rb") as f:
                    f.seek(max(0, p.stat().st_size - 2 * 1024 * 1024))
                    lines = f.read().splitlines()
                for x in reversed(lines):
                    if len(out) >= limit:
                        break
                    try:
                        out.append(json.loads(x))
                    except ValueError:  # cut by a power loss, or the first piece of the window
                        continue
        return out

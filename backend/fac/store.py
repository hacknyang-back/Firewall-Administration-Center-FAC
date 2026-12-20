"""Persistent configuration store: candidate, running and numbered revisions.

Layout (``FAC_DATA_DIR``, default /var/lib/fac):
    candidate.json      configuration being edited
    candidate-edu.json  practice draft: what the Easy/Learning Center labs edit instead of the candidate
    running.json        last confirmed configuration
    revisions/000001.json  {"meta": {...}, "config": {...}}
    audit.log           JSON lines of every admin action
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from contextvars import ContextVar
from pathlib import Path

from .defaults import default_config
from .models import FacConfig

# True while a request of a practice lab is served (header X-FAC-Draft: edu): the candidate that request reads
# and writes is the practice draft, so a lab can neither change nor lose the administrator's configuration.
DRAFT: ContextVar[bool] = ContextVar("fac_draft", default=False)


class Store:
    def __init__(self, data_dir: str | os.PathLike):
        self.dir = Path(data_dir)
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
        with open(tmp, "w") as f:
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
            p = self.draft if DRAFT.get() and self.draft.exists() else self.dir / "candidate.json"
            return FacConfig.model_validate_json(p.read_text())

    def save_candidate(self, cfg: FacConfig) -> None:
        with self.lock:
            FacConfig.model_validate(cfg.model_dump())  # full re-validation incl. references
            self._write(self.draft if DRAFT.get() else self.dir / "candidate.json", cfg.model_dump())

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
            return n

    def revisions(self) -> list[dict]:
        out = []
        for p in sorted(self.rev_dir.glob("*.json"), reverse=True):
            out.append(json.loads(p.read_text())["meta"])
        return out

    def revision(self, n: int) -> FacConfig:
        d = json.loads((self.rev_dir / f"{n:06d}.json").read_text())
        return FacConfig.model_validate(d["config"])

    # ---- audit ---------------------------------------------------------
    def audit(self, user: str, action: str, detail: str = "", ok: bool = True, meta: dict | None = None) -> None:
        rec = {"time": time.time(), "user": user, "action": action, "detail": detail, "ok": ok}
        if meta:  # AI Agent Boarding: actor, provider, session, experiment, approval
            rec["meta"] = meta
        line = json.dumps(rec, ensure_ascii=False)
        try:
            with self.lock, open(self.dir / "audit.log", "a") as f:
                f.write(line + "\n")
        except OSError as e:  # a full disk must not stop a rollback half way; the journal keeps the record
            logging.getLogger("fac").error("audit log not writable (%s): %s", e, line)

    def audit_tail(self, limit: int = 200) -> list[dict]:
        p = self.dir / "audit.log"
        if not p.exists():
            return []
        lines = p.read_text().splitlines()[-limit:]
        return [json.loads(x) for x in reversed(lines)]

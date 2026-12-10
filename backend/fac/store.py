"""Persistent configuration store: candidate, running and numbered revisions.

Layout (``FAC_DATA_DIR``, default /var/lib/fac):
    candidate.json      configuration being edited
    running.json        last confirmed configuration
    revisions/000001.json  {"meta": {...}, "config": {...}}
    audit.log           JSON lines of every admin action
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from .defaults import default_config
from .models import FacConfig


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
    def _write(self, path: Path, data: dict) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        os.replace(tmp, path)

    # ---- candidate / running ------------------------------------------
    def candidate(self) -> FacConfig:
        with self.lock:
            return FacConfig.model_validate_json((self.dir / "candidate.json").read_text())

    def save_candidate(self, cfg: FacConfig) -> None:
        with self.lock:
            FacConfig.model_validate(cfg.model_dump())  # full re-validation incl. references
            self._write(self.dir / "candidate.json", cfg.model_dump())

    def _running_path(self, target: str) -> Path:
        return self.dir / ("running.json" if target == "host" else f"running-{target}.json")

    def running(self, target: str = "host") -> FacConfig | None:
        """Last confirmed configuration of a target (host machine or practice lab)."""
        p = self._running_path(target)
        return FacConfig.model_validate_json(p.read_text()) if p.exists() else None

    def set_running(self, cfg: FacConfig, target: str = "host") -> None:
        with self.lock:
            self._write(self._running_path(target), cfg.model_dump())

    def dirty(self, target: str = "host") -> bool:
        r = self.running(target)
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
        with self.lock, open(self.dir / "audit.log", "a") as f:
            f.write(line + "\n")

    def audit_tail(self, limit: int = 200) -> list[dict]:
        p = self.dir / "audit.log"
        if not p.exists():
            return []
        lines = p.read_text().splitlines()[-limit:]
        return [json.loads(x) for x in reversed(lines)]

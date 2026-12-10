"""Validate -> Apply -> Confirm / Auto-rollback, for *every* engine.

The workflow mirrors "commit confirmed" from carrier-grade routers:

1. ``validate()``  compile candidate, ``nft -c -f`` (kernel dry-run) and ask
                   every registered *applier* (network, QoS, DNS, VPN, IPS...)
                   to validate its part.
2. ``apply()``     snapshot every engine, then apply in ``order``; if one step
                   fails, everything already applied is restored (reverse order).
3. ``confirm()``   operator still has access -> running config + revision.
4. ``rollback()``  restore all snapshots (timer on confirm timeout, or manual).

Appliers
--------
An applier is an ``Applier`` subclass instance exposed as ``APPLIER`` by a
module inside the package ``fac.appliers``. Modules are discovered
automatically, so a new engine only adds one file.
nftables itself is the built-in applier ``NftApplier`` (order 50).
"""
from __future__ import annotations

import importlib
import pkgutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..compiler.nft import CompileError, compile_config
from ..models import FacConfig
from ..store import Store
from . import runner

LAB_FW_NS = "fac-fw"


def target_ns(target: str) -> str | None:
    if target == "host":
        return None
    if target == "lab":
        return LAB_FW_NS
    raise ValueError("target must be host or lab")


@dataclass
class ApplyContext:
    store: Store
    data_dir: Any
    user: str = "admin"
    prev: FacConfig | None = None  # running config of the target before this apply


class Applier:
    """Base class for engine appliers.

    name      short id shown in the GUI ("nftables", "network", "qos", ...)
    order     apply order (lower first); restore runs in reverse
    sections  FacConfig top-level keys this applier owns; when all of them are
              unchanged versus the running config of the target, the applier is
              skipped (unless ``always`` is True)
    """

    name = "base"
    order = 100
    sections: tuple[str, ...] = ()
    always = False

    def validate(self, cfg: FacConfig, target: str, ns: str | None) -> dict:
        """Return {"errors": [...], "warnings": [...]}. Must not change the system."""
        return {"errors": [], "warnings": []}

    def snapshot(self, target: str, ns: str | None, ctx: ApplyContext) -> Any:
        """Capture whatever is needed to restore the current state."""
        return None

    def apply(self, cfg: FacConfig, target: str, ns: str | None, ctx: ApplyContext) -> dict:
        """Make the system match ``cfg`` (idempotent; also disables what is off).
        Return {"ok": bool, "error": str|None, "commands": [str, ...]}."""
        return {"ok": True, "error": None, "commands": []}

    def restore(self, snap: Any, target: str, ns: str | None, ctx: ApplyContext) -> dict:
        return {"ok": True, "error": None}

    def drifted(self, cfg: FacConfig, target: str, ns: str | None, ctx: ApplyContext) -> bool:
        """True when the live engine no longer matches the running config even
        though the config sections did not change (reboot, Lab re-created,
        process died, manual change). Such appliers are re-applied."""
        return False


class NftApplier(Applier):
    name = "nftables"
    order = 50
    always = True

    def snapshot(self, target, ns, ctx):
        r = runner.run(["nft", "list", "table", "inet", "fac"], ns=ns)
        return r.stdout if r.ok else ""

    def _load(self, script: str, ns, ctx) -> runner.CmdResult:
        path = ctx.store.dir / "rulesets" / f"load-{int(time.time() * 1000)}.nft"
        path.write_text(script)
        try:
            return runner.run(["nft", "-f", str(path)], ns=ns)
        finally:
            path.unlink(missing_ok=True)

    def apply(self, cfg, target, ns, ctx):
        script = compile_config(cfg).script
        r = self._load(script, ns, ctx)
        cmds = [" ".join(r.argv)]
        if r.ok and cfg.settings.ip_forward:
            f = runner.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], ns=ns)
            cmds.append(" ".join(f.argv))
        return {"ok": r.ok, "error": None if r.ok else r.stderr.strip(), "commands": cmds}

    def restore(self, snap, target, ns, ctx):
        script = "table inet fac\ndelete table inet fac\n" + (snap or "")
        r = self._load(script, ns, ctx)
        return {"ok": r.ok, "error": None if r.ok else r.stderr.strip()}


def discover_appliers() -> list[Applier]:
    found: list[Applier] = [NftApplier()]
    try:
        pkg = importlib.import_module("fac.appliers")
    except ImportError:
        return found
    for m in pkgutil.iter_modules(pkg.__path__):
        if m.name.startswith("_"):
            continue
        mod = importlib.import_module(f"fac.appliers.{m.name}")
        a = getattr(mod, "APPLIER", None)
        if a is not None:
            found.append(a)
    return sorted(found, key=lambda a: a.order)


@dataclass
class PendingApply:
    target: str
    started: float
    deadline: float | None
    snapshots: list
    previous_running: dict | None
    config: dict
    user: str
    message: str
    steps: list = field(default_factory=list)
    outcome: str | None = None  # "confirmed" | "rolled_back" | "rollback_failed" once it is no longer pending
    timer: threading.Timer | None = field(default=None, repr=False)


_MANAGERS: dict[str, "ApplyManager"] = {}


def live_config(store: Store, target: str) -> FacConfig:
    """The configuration that is *live* in ``target``: the pending (applied but
    not yet confirmed) one during a confirm window, else the running one, else
    the candidate. Background consumers (EVE active response, analytics
    classifier) must use this, not ``store.running`` - otherwise a freshly
    applied IDS/app-control config would only act after Confirm."""
    am = _MANAGERS.get(str(Path(store.dir).resolve()))
    p = am.pending if am is not None else None
    if p is not None and p.target == target:
        return FacConfig.model_validate(p.config)
    return store.running(target) or store.candidate()


class ApplyManager:
    def __init__(self, store: Store, appliers: list[Applier] | None = None):
        self.store = store
        self.appliers = appliers if appliers is not None else discover_appliers()
        self.pending: PendingApply | None = None
        self.lock = threading.RLock()
        self.last_event: dict | None = None
        _MANAGERS[str(Path(store.dir).resolve())] = self

    def _ctx(self, user: str, target: str) -> ApplyContext:
        return ApplyContext(self.store, self.store.dir, user, self.store.running(target))

    def _active(self, cfg: FacConfig, prev: FacConfig | None, target: str | None = None,
                ctx: ApplyContext | None = None) -> list[Applier]:
        out = []
        for a in self.appliers:
            if a.always or prev is None or not a.sections:
                out.append(a)
            elif any(getattr(cfg, s) != getattr(prev, s) for s in a.sections):
                out.append(a)
            elif target is not None and ctx is not None:
                try:
                    if a.drifted(cfg, target, target_ns(target), ctx):
                        out.append(a)
                except Exception:  # a broken drift probe must not block the apply
                    out.append(a)
        return out

    # ------------------------------------------------------------------
    def validate(self, cfg: FacConfig | None = None, target: str = "host") -> dict:
        cfg = cfg or self.store.candidate()
        ns = target_ns(target)
        try:
            res = compile_config(cfg)
        except CompileError as e:
            return {"ok": False, "stage": "compile", "errors": [str(e)], "script": "", "warnings": [], "engines": []}
        path = self.store.dir / "rulesets" / "candidate.nft"
        path.write_text(res.script)
        if not runner.which("nft"):
            return {"ok": False, "stage": "kernel", "errors": ["nft binary not found (install nftables)"],
                    "script": res.script, "warnings": res.warnings, "engines": []}
        r = runner.run(["nft", "-c", "-f", str(path)], ns=ns)
        errors = [] if r.ok else [r.stderr.strip()]
        warnings = list(res.warnings)
        engines = [{"name": "nftables", "ok": r.ok, "errors": list(errors), "warnings": list(res.warnings)}]
        for a in self.appliers:
            if isinstance(a, NftApplier):
                continue
            try:
                v = a.validate(cfg, target, ns)
            except Exception as e:  # an applier bug must not hide other results
                v = {"errors": [f"internal error: {e}"], "warnings": []}
            errors += [f"[{a.name}] {x}" for x in v.get("errors", [])]
            warnings += [f"[{a.name}] {x}" for x in v.get("warnings", [])]
            engines.append({"name": a.name, "ok": not v.get("errors"), "errors": v.get("errors", []),
                            "warnings": v.get("warnings", [])})
        stage = "kernel" if not r.ok else ("engines" if errors else "ok")
        return {"ok": not errors, "stage": stage, "errors": errors, "script": res.script, "warnings": warnings,
                "rules": len(res.rules), "command": " ".join(r.argv), "engines": engines}

    # ------------------------------------------------------------------
    def apply(self, user: str = "admin", message: str = "", target: str = "host",
              confirm_timeout: int | None = None) -> dict:
        with self.lock:
            if self.pending:
                return {"ok": False, "error": "another apply is waiting for confirmation"}
            return self._apply_cfg(self.store.candidate(), user, message, target, confirm_timeout)

    def apply_config(self, cfg: FacConfig, user: str, message: str, target: str, confirm_timeout: int,
                     record_revision: bool = True) -> dict:
        """Apply a given configuration through the same path as ``apply`` without
        reading or changing the administrator's candidate (AI proposals, baseline restore)."""
        with self.lock:
            if self.pending:
                return {"ok": False, "error": "another apply is waiting for confirmation"}
            return self._apply_cfg(cfg, user, message, target, confirm_timeout, record_revision=record_revision)

    def _apply_cfg(self, cfg: FacConfig, user: str, message: str, target: str, confirm_timeout: int | None,
                   record_revision: bool = True, only_drifted: bool = False, force_all: bool = False) -> dict:
        """validate -> snapshot+apply every active applier -> pending/confirm.
        Caller holds ``self.lock``."""
        t_start = time.time()
        v = self.validate(cfg, target)
        if not v["ok"]:
            self.store.audit(user, "apply", f"validation failed: {v['errors']}", ok=False)
            return {"ok": False, "validation": v, "error": "; ".join(v["errors"])[:500],
                    "engines": [{"name": e["name"], "ok": e["ok"], "errors": e["errors"]} for e in v["engines"]]}
        ns = target_ns(target)
        ctx = self._ctx(user, target)
        active = list(self.appliers) if force_all else self._active(cfg, ctx.prev, target, ctx)
        if only_drifted:  # boot/restart restore: re-apply only engines that are not live
            active = [a for a in active if a.always or a.drifted(cfg, target, ns, ctx)] \
                if self._nft_loaded(ns) else active
        snaps: list = []
        steps: list[dict] = []
        for a in active:
            t0 = time.time()
            try:
                snaps.append((a, a.snapshot(target, ns, ctx)))
                res = a.apply(cfg, target, ns, ctx)
            except Exception as e:
                res = {"ok": False, "error": f"internal error: {e}", "commands": []}
            steps.append({"engine": a.name, **res, "ms": int((time.time() - t0) * 1000)})
            if not res.get("ok"):
                restored = self._restore_all(snaps, target, ns, ctx)
                self.store.audit(user, "apply", f"{a.name} failed: {res.get('error')}", ok=False)
                return {"ok": False, "error": f"{a.name}: {res.get('error')}", "failed_engine": a.name,
                        "steps": steps, "restored": restored, "validation": v,
                        "duration_ms": int((time.time() - t_start) * 1000)}
        timeout = cfg.settings.confirm_timeout_sec if confirm_timeout is None else confirm_timeout
        self.pending = PendingApply(target, time.time(), time.time() + timeout if timeout else None, snaps,
                                    ctx.prev.model_dump() if ctx.prev else None, cfg.model_dump(), user,
                                    message, steps)
        self.store.audit(user, "apply", f"target={target} engines={[a.name for a in active]} timeout={timeout}")
        dur = int((time.time() - t_start) * 1000)
        if timeout:
            self._write_marker(self.pending)
            t = threading.Timer(timeout, self._auto_rollback, args=(self.pending,))
            t.daemon = True
            self.pending.timer = t
            t.start()
            return {"ok": True, "state": "pending_confirm", "deadline": self.pending.deadline,
                    "warnings": v["warnings"], "steps": steps, "duration_ms": dur}
        return self.confirm(user, record_revision=record_revision) | {"warnings": v["warnings"], "steps": steps,
                                                                       "duration_ms": dur}

    def _nft_loaded(self, ns) -> bool:
        return runner.run(["nft", "list", "table", "inet", "fac"], ns=ns, record=False).ok

    # ---------------------------------------------------------------- crash safety
    # A pending (unconfirmed) apply lives in memory. If FAC stops before Confirm
    # (crash, systemctl restart, reboot) the timer is gone; a marker file lets
    # the next start roll back to the last *confirmed* configuration.
    def _marker(self):
        return self.store.dir / "pending-apply.json"

    def _write_marker(self, p: "PendingApply") -> None:
        import json
        try:
            self._marker().write_text(json.dumps({"target": p.target, "started": p.started, "deadline": p.deadline,
                                                  "user": p.user, "message": p.message}))
        except OSError:
            pass

    def _clear_marker(self) -> None:
        self._marker().unlink(missing_ok=True)

    def recover(self) -> dict | None:
        """At server start: an apply that was never confirmed is rolled back by
        re-applying the last confirmed (running) configuration of its target."""
        import json
        m = self._marker()
        if not m.exists():
            return None
        try:
            info = json.loads(m.read_text())
        except (OSError, ValueError):
            info = {}
        self._clear_marker()
        target = info.get("target", "host")
        if target not in ("host", "lab"):
            return None
        with self.lock:
            if self.pending:
                return None
            if target == "lab" and not runner.run(["nft", "list", "tables"], ns=target_ns("lab"), record=False).ok:
                self.store.audit("system", "recover", "unconfirmed lab apply; lab is gone - nothing to do")
                return {"ok": True, "target": target, "action": "none"}
            cfg = self.store.running(target)
            if cfg is None:
                r = self.disable("system", target)
                self.store.audit("system", "recover", f"unconfirmed first apply on {target}: FAC table removed",
                                 ok=r["ok"])
                self.last_event = {"type": "rolled_back", "reason": "unconfirmed apply before restart",
                                   "ok": r["ok"], "time": time.time(), "results": []}
                return {"ok": r["ok"], "target": target, "action": "disable"}
            # the live system holds the unconfirmed config: every engine is re-applied
            r = self._apply_cfg(cfg, "system", "recover: rollback of an unconfirmed apply", target, 0,
                                record_revision=False, force_all=True)
            self.store.audit("system", "recover", f"unconfirmed apply on {target} rolled back to running config",
                             ok=r.get("ok", False))
            self.last_event = {"type": "rolled_back", "reason": "unconfirmed apply before restart",
                               "ok": r.get("ok", False), "time": time.time(), "results": r.get("steps", [])}
            return {**r, "target": target, "action": "reapply-running"}

    def ensure_running(self, target: str = "host") -> dict | None:
        """Boot persistence (FAC_RESTORE_ON_START=1): make the live system match
        the confirmed running config after a reboot or engine crash. Engines
        that are still live are left alone (no restarts on a plain FAC restart);
        the nftables table is only reloaded when it is missing or something
        else had to be re-applied (block sets are re-filled by the ips applier)."""
        cfg = self.store.running(target)
        if cfg is None:
            return None
        with self.lock:
            if self.pending:
                return None
            ns = target_ns(target)
            ctx = self._ctx("system", target)
            drift = [a.name for a in self.appliers if not isinstance(a, NftApplier) and a.drifted(cfg, target, ns, ctx)]
            if self._nft_loaded(ns) and not drift:
                return {"ok": True, "target": target, "action": "none"}
            r = self._apply_cfg(cfg, "system", "restore running config at start", target, 0,
                                record_revision=False, only_drifted=True)
            self.store.audit("system", "boot-restore", f"target={target} drifted={drift}", ok=r.get("ok", False))
            return {**r, "target": target, "action": "reapply", "drifted": drift}

    def _restore_all(self, snaps, target, ns, ctx) -> list[dict]:
        out = []
        for a, snap in reversed(snaps):
            try:
                r = a.restore(snap, target, ns, ctx)
            except Exception as e:
                r = {"ok": False, "error": f"internal error: {e}"}
            out.append({"engine": a.name, **r})
        return out

    def confirm(self, user: str = "admin", record_revision: bool = True) -> dict:
        with self.lock:
            p = self.pending
            if not p:
                return {"ok": False, "error": "nothing to confirm"}
            if p.timer:
                p.timer.cancel()
            cfg = FacConfig.model_validate(p.config)
            self.store.set_running(cfg, p.target)
            rev = self.store.add_revision(cfg, p.message or "apply", user, p.target) if record_revision else None
            p.outcome = "confirmed"
            self.pending = None
            self._clear_marker()
            self.store.audit(user, "confirm", f"revision {rev}")
            self.last_event = {"type": "confirmed", "rev": rev, "time": time.time()}
            return {"ok": True, "state": "committed", "revision": rev}

    def extend(self, seconds: int = 60, user: str = "admin") -> dict:
        """Give the operator more time before auto-rollback."""
        with self.lock:
            p = self.pending
            if not p or not p.deadline:
                return {"ok": False, "error": "nothing pending"}
            if p.timer:
                p.timer.cancel()
            p.deadline = max(p.deadline, time.time()) + max(10, min(seconds, 600))
            t = threading.Timer(p.deadline - time.time(), self._auto_rollback, args=(p,))
            t.daemon = True
            p.timer = t
            t.start()
            self.store.audit(user, "extend", f"+{seconds}s")
            return {"ok": True, "deadline": p.deadline}

    def rollback(self, user: str = "admin", reason: str = "manual") -> dict:
        with self.lock:
            p = self.pending
            if not p:
                return {"ok": False, "error": "no pending apply; use revision restore instead"}
            if p.timer:
                p.timer.cancel()
            ns = target_ns(p.target)
            prev = FacConfig.model_validate(p.previous_running) if p.previous_running else None
            ctx = ApplyContext(self.store, self.store.dir, user, prev)
            results = self._restore_all(p.snapshots, p.target, ns, ctx)
            ok = all(r.get("ok") for r in results)
            p.outcome = "rolled_back" if ok else "rollback_failed"
            self.pending = None
            self._clear_marker()
            self.store.audit(user, "rollback", f"{reason}: {results}", ok=ok)
            self.last_event = {"type": "rolled_back", "reason": reason, "ok": ok, "time": time.time(),
                               "results": results}
            err = "; ".join(f"{r['engine']}: {r.get('error')}" for r in results if not r.get("ok"))
            return {"ok": ok, "state": "rolled_back", "results": results, "error": err or None}

    def _auto_rollback(self, pending: "PendingApply | None" = None) -> None:
        with self.lock:
            p = self.pending
            # the timer may have fired while confirm()/extend() held the lock:
            # only roll back the apply it was armed for, and only once its deadline passed
            if p is None or (pending is not None and p is not pending):
                return
            if p.deadline and time.time() < p.deadline - 0.05:
                return
            self.rollback(user="system", reason="confirm timeout expired")

    def status(self, target: str = "host") -> dict:
        p = self.pending
        now = time.time()
        return {
            "now": now,
            "target": target,
            "pending": None if not p else {"target": p.target, "started": p.started, "deadline": p.deadline,
                                           "remaining": max(0, p.deadline - now) if p.deadline else None,
                                           "user": p.user, "message": p.message, "steps": p.steps},
            "dirty": self.store.dirty(target),
            "last_event": self.last_event,
            "engines": [{"name": a.name, "order": a.order, "sections": list(a.sections)} for a in self.appliers],
        }

    def restore_revision(self, rev: int, user: str = "admin") -> dict:
        cfg = self.store.revision(rev)
        self.store.save_candidate(cfg)
        self.store.audit(user, "restore", f"revision {rev} loaded into candidate")
        return {"ok": True, "message": f"revision {rev} loaded into candidate; review and apply"}

    def disable(self, user: str = "admin", target: str = "host") -> dict:
        """Emergency: remove FAC table completely (fail-open for the FAC table)."""
        r = runner.run(["nft", "delete", "table", "inet", "fac"], ns=target_ns(target))
        self.store.audit(user, "disable", r.stderr if not r.ok else "table removed", ok=r.ok)
        return {"ok": r.ok, "error": r.stderr.strip() or None}

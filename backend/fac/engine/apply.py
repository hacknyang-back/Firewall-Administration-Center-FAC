"""Validate -> Apply -> Confirm / Auto-rollback, for *every* engine.

The workflow mirrors "commit confirmed" from carrier-grade routers:

1. ``validate()``  compile candidate, ``nft -c -f`` (kernel dry-run) and ask
                   every registered *applier* (network, QoS, DNS, VPN, IPS...)
                   to validate its part.
2. ``apply()``     snapshot every engine and write the recovery marker, then apply
                   in ``order``; if one step fails, everything already applied is
                   restored (reverse order). Nothing changes without a snapshot.
3. ``confirm()``   operator still has access -> running config + revision.
4. ``rollback()``  restore all snapshots (timer on confirm timeout, or manual).

Start-up is different (``recover``, ``ensure_running``): there is no previous state
worth going back to, so every engine is restored on its own and the firewall table
never depends on an auxiliary engine. When the table itself cannot be restored, the
lockdown ruleset (``compile_lockdown``) is loaded: no forwarding, trusted management only.

Appliers
--------
An applier is an ``Applier`` subclass instance exposed as ``APPLIER`` by a
module inside the package ``fac.appliers``. Modules are discovered
automatically, so a new engine only adds one file.
nftables itself is the built-in applier ``NftApplier`` (order 50).
"""
from __future__ import annotations

import importlib
import json
import logging
import pkgutil
import secrets
import shutil
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..compiler.nft import CompileError, compile_config, compile_lockdown, for_target, mgmt_access, trusted_ifaces
from ..models import FacConfig, Settings
from ..store import DRAFT, Store
from . import live, network, runner, system

log = logging.getLogger("fac")
LOW_DISK_MB = 50  # below this, warn before an apply (snapshots, revisions and the marker need space)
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
    restoring: bool = False  # the confirmed configuration is loaded again: nothing new may start to count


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
        """Capture whatever is needed to restore the current state. Must raise when the
        state cannot be read: "could not read" is never "there was nothing"."""
        return None

    def apply(self, cfg: FacConfig, target: str, ns: str | None, ctx: ApplyContext) -> dict:
        """Make the system match ``cfg`` (idempotent; also disables what is off).
        Return {"ok": bool, "error": str|None, "commands": [str, ...]}."""
        return {"ok": True, "error": None, "commands": []}

    def restore(self, snap: Any, target: str, ns: str | None, ctx: ApplyContext) -> dict:
        return {"ok": True, "error": None}

    def restored(self, target: str, ns: str | None, ctx: ApplyContext) -> None:
        """Every engine is back (restore runs in reverse order): align what depends on the others."""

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
        if r.ok:
            return r.stdout
        if system.ruleset_absent(r.stderr):
            return ""
        raise RuntimeError(r.stderr.strip() or f"nft exited {r.rc}")

    def _load(self, script: str, ns) -> runner.CmdResult:
        # from stdin: restoring the firewall must also work on a full disk
        r = runner.run(["nft", "-f", "-"], ns=ns, input=script)
        live.forget()
        return r

    def _load_with_blocks(self, script: str, cfg, target, ns, ctx, going_back: bool) -> tuple[runner.CmdResult, list[str]]:
        """The ruleset and the blocks in one transaction: a blocked address never gets a moment in between, and a released
        one does not come back with an older ruleset."""
        from . import ids
        mon = ids.get_monitor(ctx.data_dir, target)
        with mon.blocks.lock:  # a block that is added now waits: it would go into the old table and be missing in the new one
            bare = script
            try:
                blocks = mon.block_script(cfg, script)
                bare = ids.without_blocks(script)
            except ids.ListDamaged as e:
                if not going_back:  # a new configuration can wait; loading it now would release every block
                    return runner.CmdResult(["nft", "-f", "-"], 1, "", str(e), 0, time.time()), []
                log.error("the ruleset from before is loaded without the list of blocks: %s", e)
                mon.blocks.lost[str(mon.blocks._path(target))], blocks = str(e), ""
            except Exception as e:  # the list of blocks must never keep the firewall from being loaded
                log.error("blocks are not part of this ruleset load: %s", e)
                blocks = ""
            for _ in range(2):  # once more before the blocks have to follow a moment later (the ips applier adds them again)
                r = self._load(bare + blocks, ns)
                if r.ok or bare + blocks == script:
                    break
            if r.ok or bare + blocks == script:
                return r, [f"# {blocks.count('add element')} set(s) of blocked addresses loaded with the ruleset"] if "add element" in blocks else []
            return self._load(script, ns), []

    def apply(self, cfg, target, ns, ctx):
        return self._compiled(cfg, target, ns, ctx, ctx.restoring)

    def _compiled(self, cfg, target, ns, ctx, going_back: bool) -> dict:
        r, kept = self._load_with_blocks(for_target(compile_config(cfg).script, target), cfg, target, ns, ctx, going_back)
        return {"ok": r.ok, "error": None if r.ok else r.stderr.strip(), "commands": [r.cmdline, *kept]}

    def restore(self, snap, target, ns, ctx):
        script = "table inet fac\ndelete table inet fac\n" + (snap or "")
        r = self._load_with_blocks(script, ctx.prev or FacConfig(), target, ns, ctx, True)[0] if snap else self._load(script, ns)
        if not r.ok and snap and ctx.prev:  # nft 1.0.2 cannot read every time window that it prints: write the rules anew
            log.warning("the saved ruleset does not load, the confirmed configuration is compiled again: %s", r.stderr.strip()[:300])
            return self._compiled(ctx.prev, target, ns, ctx, True)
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
    id: str = field(default_factory=lambda: secrets.token_hex(6))  # confirm/rollback must name the apply they mean
    expires: float = 0.0  # time.monotonic() twin of ``deadline``: a clock step must not disarm the rollback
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
    return store.running_or_none(target) or store.candidate()


class ApplyManager:
    def __init__(self, store: Store, appliers: list[Applier] | None = None):
        self.store = store
        plugins = appliers if appliers is not None else discover_appliers()
        # Shared module instances must never retain another manager's data directory.
        self.appliers = [a.for_store(store) if hasattr(a, "for_store") else a for a in plugins]
        self.pending: PendingApply | None = None
        self.lock = threading.RLock()
        self.last_event: dict | None = None
        self.alerts: dict[str, dict] = {}  # target -> a restore that did not (fully) succeed; stays until it does
        self._moving: PendingApply | None = None  # the apply whose engines are being switched right now, forth or back
        self._scripts: dict[tuple, tuple[float, str | None]] = {}  # what ``live`` compares with, by configuration
        _MANAGERS[str(Path(store.dir).resolve())] = self

    def _ctx(self, user: str, target: str) -> ApplyContext:
        return ApplyContext(self.store, self.store.dir, user, self.store.running_or_none(target))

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
    def validate(self, cfg: FacConfig | None = None, target: str = "host",
                 confirm_timeout: int | None = None) -> dict:
        cfg = cfg or self.store.candidate()
        if confirm_timeout is not None:  # engines judge the window that will really be used
            cfg = cfg.model_copy(update={"settings": cfg.settings.model_copy(
                update={"confirm_timeout_sec": confirm_timeout})})
        ns = target_ns(target)
        try:
            res = compile_config(cfg)
        except CompileError as e:
            return {"ok": False, "stage": "compile", "errors": [str(e)], "script": "", "warnings": [], "engines": []}
        path = self.store.dir / "rulesets" / "candidate.nft"
        argv, stdin = ["nft", "-c", "-f", str(path)], None
        try:
            path.write_text(res.script)
        except OSError:  # full disk: the check itself does not need the file
            argv, stdin = ["nft", "-c", "-f", "-"], res.script
        if not runner.which("nft"):
            return {"ok": False, "stage": "kernel", "errors": ["nft binary not found (install nftables)"],
                    "script": res.script, "warnings": res.warnings, "engines": []}
        r = runner.run(argv, ns=ns, input=stdin)
        errors = [] if r.ok else [r.stderr.strip()]
        warnings = list(res.warnings) + self._open_connection_warnings(cfg, target)
        if target == "host":
            errors += network.missing_zone_nics(cfg)
            warnings += self._host_warnings(cfg)
        engines = [{"name": "nftables", "ok": not errors, "errors": list(errors), "warnings": list(warnings)}]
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
        stage = "kernel" if not engines[0]["ok"] else ("engines" if errors else "ok")
        return {"ok": not errors, "stage": stage, "errors": errors, "script": res.script, "warnings": warnings,
                "rules": len(res.rules), "command": r.cmdline, "engines": engines}

    def _open_connection_warnings(self, cfg: FacConfig, target: str) -> list[str]:
        """Changes that only new connections notice: NAT and the inspection mark are decided by the first packet."""
        prev = self.store.running_or_none(target)
        if prev is None:
            return []

        def inspected(c: FacConfig) -> set:
            if not c.ips.enabled or c.ips.mode != "ips":
                return set()
            return {"all"} if c.ips.inline_scope == "all" else {p.id for p in c.policies if p.enabled and p.ips}

        def dns(c: FacConfig) -> bool:
            return c.dns_filter.enabled and c.dns_filter.force_redirect

        def forwards(c: FacConfig) -> list[dict]:
            return [n.model_dump(exclude={"id", "name", "description"}) for n in c.nat if n.type == "dnat" and n.enabled]

        what = [text for changed, text in (
            (inspected(cfg) - inspected(prev) and "all" not in inspected(prev), "inline IPS inspection"),
            (dns(cfg) and not dns(prev), "the DNS redirect"),
            (any(n not in forwards(cfg) for n in forwards(prev)), "a removed or changed port forward"),
        ) if changed]
        what += self._tightened(prev, cfg)
        return [f"connections that are already open keep their old treatment, so {' and '.join(what)} takes effect for new "
                "connections only; end the open ones on the Sessions page"] if what else []

    @staticmethod
    def _tightened(prev: FacConfig, cfg: FacConfig) -> list[str]:
        """Does the new configuration stop anything that the old one let through? Compared are the compiled rules, so a
        smaller address group counts, too; new "accept" rules alone stop nothing."""
        def rules(c: FacConfig) -> list[str]:
            return [r.text for r in compile_config(c).rules if r.kind == "pol"]
        try:
            old, new = rules(prev), rules(cfg)
        except CompileError:
            return []
        rest = iter(new)
        known, there = set(old), set(new)
        # every old rule is still there, in the same order; an old drop that is gone stops nothing any more
        kept = all(any(x == y for y in rest) for x in old if x in there or " accept " in x)
        added = [r for r in new if r not in known]
        same = kept and all(" accept " in r for r in added) \
            and (prev.settings.default_forward_policy, cfg.settings.default_forward_policy) != ("accept", "drop")
        return [] if same else ["a changed or stricter policy"]

    def _host_warnings(self, cfg: FacConfig) -> list[str]:
        """What could cost the operator the access to this machine (shown before the apply)."""
        out = []
        port = system.gui_port()
        for ip in network.mgmt_clients(120):
            dev = (system.route_get(ip) or {}).get("dev")
            if dev == "lo":
                out.append("you are connected from this machine itself (local browser or SSH tunnel): Confirm cannot "
                           "prove that new connections from outside still work")
            if dev and dev != "lo" and not mgmt_access(cfg, dev, port):
                out.append(f"your own connection ({ip} via {dev}) could not reconnect to port {port} with this "
                           "configuration; it will be rolled back unless you can confirm it")
        if any(i.addresses and i.name in trusted_ifaces(cfg) for i in cfg.interfaces):
            out.append("FAC sets the address of a management interface: if FAC cannot start after a reboot, "
                       "only the machine console can repair it")
        free = shutil.disk_usage(self.store.dir).free // 2**20
        if free < LOW_DISK_MB:
            out.append(f"only {free} MB free in {self.store.dir}: an apply needs space for its recovery data")
        return out

    # ------------------------------------------------------------------
    def apply(self, user: str = "admin", message: str = "", target: str = "host",
              confirm_timeout: int | None = None) -> dict:
        if target == "host" and DRAFT.get():
            return {"ok": False, "error": "a practice lab configuration is never applied to the host"}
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
                   record_revision: bool = True) -> dict:
        """validate -> snapshot every active engine -> marker on disk -> apply -> pending/confirm.
        Caller holds ``self.lock``."""
        t_start = time.time()
        timeout = cfg.settings.confirm_timeout_sec if confirm_timeout is None else confirm_timeout
        v = self.validate(cfg, target, timeout)
        if not v["ok"]:
            self.store.audit(user, "apply", f"validation failed: {v['errors']}", ok=False)
            return {"ok": False, "validation": v, "error": "; ".join(v["errors"])[:500],
                    "engines": [{"name": e["name"], "ok": e["ok"], "errors": e["errors"]} for e in v["engines"]]}
        ns = target_ns(target)
        ctx = self._ctx(user, target)
        active = self._active(cfg, ctx.prev, target, ctx)
        p = PendingApply(target, time.time(), None, [], ctx.prev.model_dump() if ctx.prev else None,
                         cfg.model_dump(), user, message)
        name = "marker"
        try:
            for a in active:
                name = a.name
                p.snapshots.append((a, a.snapshot(target, ns, ctx)))
            name = "marker"
            self._write_marker(p)
        except Exception as e:
            err = f"{name}: cannot save the current state, so nothing was changed: {e}"
            self.store.audit(user, "apply", err, ok=False)
            return {"ok": False, "error": err, "failed_engine": name, "steps": [], "restored": [], "validation": v}
        self._moving = p
        try:
            for i, a in enumerate(active):
                t0 = time.time()
                try:
                    res = a.apply(cfg, target, ns, ctx)
                except Exception as e:
                    res = {"ok": False, "error": f"internal error: {e}", "commands": []}
                p.steps.append({"engine": a.name, **res, "ms": int((time.time() - t0) * 1000)})
                if not res.get("ok"):
                    restored = self._restore_all(p.snapshots[:i + 1], target, ns, ctx)
                    self._after_restore(target, restored, f"{a.name} failed during an apply", ctx.prev)
                    self.store.audit(user, "apply", f"{a.name} failed: {res.get('error')}", ok=False)
                    return {"ok": False, "error": f"{a.name}: {res.get('error')}", "failed_engine": a.name,
                            "steps": p.steps, "restored": restored, "validation": v,
                            "duration_ms": int((time.time() - t_start) * 1000)}
            p.started = time.time()
            self.pending = p
        finally:
            self._moving = None
        if timeout:
            self._arm(p, timeout)
        self.store.audit(user, "apply", f"target={target} engines={[a.name for a in active]} timeout={timeout}")
        out = {"warnings": v["warnings"], "steps": p.steps, "duration_ms": int((time.time() - t_start) * 1000)}
        if timeout:
            return {"ok": True, "state": "pending_confirm", "id": p.id, "deadline": p.deadline, **out}
        r = self.confirm(user, record_revision=record_revision)
        if not r["ok"]:  # could not be saved as the running configuration: do not leave it half committed
            self.rollback(user, "the configuration could not be saved")
        return r | out

    def _arm(self, p: "PendingApply", seconds: float) -> None:
        if p.timer:
            p.timer.cancel()
        p.deadline, p.expires = time.time() + seconds, time.monotonic() + seconds
        p.timer = threading.Timer(seconds, self._auto_rollback, args=(p,))
        p.timer.daemon = True
        p.timer.start()

    # ---------------------------------------------------------------- crash safety
    # Written before the first change and removed only when the apply was confirmed or the
    # previous state is back. If FAC stops in between (crash, restart, reboot, full disk),
    # the next start finds the marker and restores the last *confirmed* configuration.
    def _marker(self, target: str) -> Path:
        return self.store.dir / ("pending-apply.json" if target == "host" else f"pending-apply-{target}.json")

    def _write_marker(self, p: "PendingApply") -> None:
        nft = next((snap for a, snap in p.snapshots if isinstance(a, NftApplier)), None)
        self.store._write(self._marker(p.target), {"id": p.id, "target": p.target, "started": p.started,
                                                   "user": p.user, "message": p.message, "nft": nft})

    def _settled(self, target: str) -> None:
        self._marker(target).unlink(missing_ok=True)
        self.alerts.pop(target, None)

    def _after_restore(self, target: str, results: list[dict], reason: str, prev: FacConfig | None) -> bool:
        """The previous state is back -> forget the marker. Otherwise keep it, raise a lasting
        alert and, if the firewall table itself was not restored, fall back to the lockdown."""
        bad = [r for r in results if not r.get("ok")]
        if not bad:
            if target not in self.alerts:  # an older failure is still unresolved: its marker stays
                self._marker(target).unlink(missing_ok=True)
            if lost := self._lost_blocks(target):
                self._alert(target, "engines", reason, [{"engine": "blocks", "error": lost}])
            return True
        kind = "engines"
        if any(r["engine"] == "nftables" for r in bad):
            kind = "lockdown" if self.lockdown(target, prev)["ok"] else "unprotected"
        self._alert(target, kind, reason, bad)
        return False

    def _lost_blocks(self, target: str) -> str | None:
        from . import ids
        why = ids.BlockManager.lost.pop(str(ids.BlockManager(self.store.dir)._path(target)), None)
        return why and f"blocked addresses may be free again, look at the block list: {why}"

    def _alert(self, target: str, kind: str, reason: str, failed: list[dict]) -> None:
        """kind: engines (firewall ok, others not) | lockdown | unprotected (not even the lockdown loaded)"""
        self.alerts[target] = {"target": target, "kind": kind, "reason": reason, "time": time.time(),
                               "failed": [{"engine": r["engine"], "error": r.get("error")} for r in failed]}
        log.error("FAC %s on %s: %s %s", kind, target, reason, self.alerts[target]["failed"])

    def _as_it_is(self, alert: dict) -> dict | None:
        """"Traffic is stopped" is said only while the kernel stops it: somebody may have removed the table, or an apply is being tried."""
        if alert["kind"] != "lockdown":
            return alert
        state = self.live(alert["target"])["state"]
        if state in ("lockdown", "unknown"):
            return alert
        if state == "loaded" or state == "changed" and self.pending and self.pending.target == alert["target"]:
            return None  # the status bar says what is there
        return alert | {"kind": "unprotected"}  # neither the lockdown nor the confirmed rules

    def lockdown(self, target: str, cfg: FacConfig | None = None) -> dict:
        """Last resort when the confirmed ruleset cannot be loaded."""
        scripts = []
        try:
            if cfg is not None:
                scripts.append(compile_lockdown(cfg))
            elif target == "host":
                scripts.append((self.store.dir / "fallback.nft").read_text())
        except (OSError, CompileError):
            pass
        for script in [*scripts, *scripts, compile_lockdown(None)]:  # twice: the last one has no way in for the administrator
            r = runner.run(["nft", "-f", "-"], ns=target_ns(target), input=script)
            if r.ok:
                break
        live.forget()
        self.store.audit("system", "lockdown", f"target={target} {r.stderr.strip()}", ok=r.ok)
        return {"ok": r.ok, "error": None if r.ok else r.stderr.strip()}

    def save_fallback(self, cfg: FacConfig) -> None:
        """Keep ``fallback.nft`` (loaded by fac-lockdown.service before the network comes up) in step
        with the confirmed host configuration. A bad file never replaces a good one."""
        try:
            script = compile_lockdown(cfg)
            r = runner.run(["nft", "-c", "-f", "-"], input=script, record=False)
            if not r.ok:
                raise RuntimeError(r.stderr.strip())
            self.store.write_text(self.store.dir / "fallback.nft", script)
        except Exception as e:
            log.error("fallback.nft was not updated: %s", e)

    def recover(self) -> dict | None:
        """At server start: an apply that was never confirmed is rolled back by
        re-applying the last confirmed (running) configuration of its target."""
        out = None
        for m in (self._marker("lab"), self._marker("host")):
            if m.exists():
                try:
                    info = json.loads(m.read_text())
                except (OSError, ValueError):
                    info = {}
                # releases before 0.4.1 kept the marker of both targets in one file
                out = self._recover_one(m, info if isinstance(info, dict) else {}) or out
        return out

    def _recover_one(self, marker: Path, info: dict) -> dict | None:
        target = info.get("target") or ("lab" if marker == self._marker("lab") else "host")
        if target not in ("host", "lab"):
            return None
        with self.lock:
            if self.pending:
                return None
            if target == "lab" and not runner.run(["nft", "list", "tables"], ns=target_ns("lab"), record=False).ok:
                marker.unlink(missing_ok=True)
                self.store.audit("system", "recover", "unconfirmed lab apply; lab is gone - nothing to do")
                return {"ok": True, "target": target, "action": "none"}
            r = self.restore_confirmed("system", target, "unconfirmed apply before restart", info.get("nft"))
            if r["ok"]:
                marker.unlink(missing_ok=True)
            self.last_event = {"type": "rolled_back", "reason": "unconfirmed apply before restart",
                               "ok": r["ok"], "time": time.time(), "results": r.get("steps", [])}
            return r

    def ensure_running(self, target: str = "host") -> dict | None:
        """Boot persistence (FAC_RESTORE_ON_START=1): make the live system match
        the confirmed running config after a reboot or engine crash. Engines
        that are still live are left alone (no restarts on a plain FAC restart);
        the nftables table is only reloaded when it is missing, holds the boot
        lockdown, or something else had to be re-applied (block sets are
        re-filled by the ips applier)."""
        if not self.store._running_path(target).exists():
            return None
        with self.lock:
            if self.pending:
                return None
            return self.restore_confirmed("system", target, "restore at start", only_drifted=True)

    def restore_confirmed(self, user: str, target: str, reason: str, nft_text: str | None = None,
                          only_drifted: bool = False) -> dict:
        """Load the last confirmed configuration. Unlike an apply, a failing engine does not
        undo the others: the firewall and the addresses stay whatever DNS/IPS/VPN/QoS do.
        ``nft_text``: the table saved before the interrupted apply, used if the config does not load."""
        with self.lock:
            if self.pending:
                return {"ok": False, "error": "another apply is waiting for confirmation"}
            try:
                cfg = self.store.running(target)
            except (OSError, ValueError) as e:
                ld = self.lockdown(target)
                failed = [{"engine": "nftables", "ok": False, "error": f"the confirmed configuration is unreadable: {e}"[:400]}]
                self._alert(target, "lockdown" if ld["ok"] else "unprotected", reason, failed)
                return {"ok": False, "target": target, "action": "lockdown", "steps": failed}
            if cfg is None:
                return self._undo_first_apply(user, target, reason)
            return self._restore_engines(cfg, user, target, reason, nft_text, only_drifted)

    def _undo_first_apply(self, user: str, target: str, reason: str) -> dict:
        """Nothing was ever confirmed: the state before the first apply is "no FAC". The engines are switched
        off first (VPN, forwarding, ...); the table goes last and stays if one of them could not be stopped."""
        ns, ctx = target_ns(target), self._ctx(user, target)
        off, steps = FacConfig(settings=Settings(ip_forward=False)), []
        for a in reversed(self.appliers):
            if isinstance(a, NftApplier) or a.name == "network":  # addresses are no way in; they stay as they are
                continue
            try:
                res = a.apply(off, target, ns, ctx)
            except Exception as e:
                res = {"ok": False, "error": f"internal error: {e}"}
            steps.append({"engine": a.name, "ok": bool(res.get("ok")), "error": res.get("error")})
        failed = [s for s in steps if not s["ok"]]
        if not failed:
            r = runner.run(["nft", "delete", "table", "inet", "fac"], ns=ns)
            live.forget()
            ok = r.ok or system.ruleset_absent(r.stderr)
            steps.append({"engine": "nftables", "ok": ok, "error": None if ok else r.stderr.strip()})
            failed = [s for s in steps if not s["ok"]]
        self.store.audit(user, "recover", f"unconfirmed first apply on {target}: "
                         + (f"failed={[s['engine'] for s in failed]}" if failed else "engines off, FAC table removed"), ok=not failed)
        if failed:
            self._alert(target, "engines", reason, failed)
        else:
            self._settled(target)
        return {"ok": not failed, "target": target, "action": "disable", "steps": steps}

    def _restore_engines(self, cfg: FacConfig, user: str, target: str, reason: str, nft_text: str | None,
                         only_drifted: bool) -> dict:
        ns = target_ns(target)
        ctx = self._ctx(user, target)
        ctx.restoring = True
        active, drift = list(self.appliers), []
        if only_drifted:
            for a in self.appliers:
                try:
                    if not isinstance(a, NftApplier) and a.drifted(cfg, target, ns, ctx):
                        drift.append(a.name)
                except Exception:  # a broken probe must not keep the others from being restored
                    drift.append(a.name)
            if system.table_state(ns)["state"] == "loaded":
                if self.live(target)["state"] == "changed":  # FAC's table, but not these rules (changed from outside, or
                    drift.append("nftables")                 # written by an older version of FAC)
                if not drift:
                    return {"ok": True, "target": target, "action": "none"}
                active = [a for a in active if a.always or a.name in drift]
        v = self.validate(cfg, target)
        bad = {e["name"]: "; ".join(e["errors"]) for e in v["engines"] if not e["ok"]}
        if not v["engines"]:  # did not even compile, or nft is missing
            bad["nftables"] = "; ".join(v["errors"])
        steps: list[dict] = []
        for a in active:
            t0 = time.time()
            try:
                res = {"ok": False, "error": bad[a.name], "commands": []} if a.name in bad \
                    else a.apply(cfg, target, ns, ctx)
            except Exception as e:
                res = {"ok": False, "error": f"internal error: {e}", "commands": []}
            if isinstance(a, NftApplier) and not res["ok"]:
                if nft_text and a.restore(nft_text, target, ns, ctx)["ok"]:
                    res = {"ok": True, "error": None, "commands": ["nft -f -"],
                           "warnings": [f"loaded the saved ruleset instead: {res['error']}"]}
                else:
                    res["lockdown"] = self.lockdown(target, cfg)["ok"]
            steps.append({"engine": a.name, **res, "ms": int((time.time() - t0) * 1000)})
        if lost := self._lost_blocks(target):  # the firewall comes first, but nobody may think that the addresses are still blocked
            steps.append({"engine": "blocks", "ok": False, "error": lost})
        failed = [s for s in steps if not s["ok"]]
        fw = next((s for s in failed if s["engine"] == "nftables"), None)
        if failed:
            self._alert(target, "engines" if fw is None else "lockdown" if fw["lockdown"] else "unprotected",
                        reason, failed)
        else:
            self._settled(target)
        self.store.audit(user, "restore-confirmed", f"target={target} {reason}; drifted={drift} "
                         f"failed={[s['engine'] for s in failed]}", ok=not failed)
        return {"ok": not failed, "target": target, "action": "reapply", "drifted": drift, "steps": steps,
                "error": "; ".join(f"{s['engine']}: {s['error']}" for s in failed) or None}

    def _restore_all(self, snaps, target, ns, ctx) -> list[dict]:
        out = []
        for a, snap in reversed(snaps):
            try:
                r = a.restore(snap, target, ns, ctx)
            except Exception as e:
                r = {"ok": False, "error": f"internal error: {e}"}
            out.append({"engine": a.name, **r})
        for a, _ in snaps:
            try:
                a.restored(target, ns, ctx)
            except Exception as e:
                next(r for r in out if r["engine"] == a.name).update(ok=False, error=f"internal error: {e}")
        return out

    def _pending(self, apply_id: str | None) -> PendingApply | dict:
        p = self.pending
        if not p:
            return {"ok": False, "error": "nothing is waiting for confirmation"}
        if apply_id is not None and apply_id != p.id:
            return {"ok": False, "error": "another apply is pending now; reload the page and check it first"}
        return p

    def confirm(self, user: str = "admin", record_revision: bool = True, apply_id: str | None = None) -> dict:
        with self.lock:
            p = self._pending(apply_id)
            if isinstance(p, dict):
                return p
            cfg = FacConfig.model_validate(p.config)
            live.forget()
            held = self.live(p.target)["state"] if p.timer else "loaded"  # without a window it was loaded a moment ago
            if held == "unknown":  # one failed read must not hide that the rules were changed
                held = self.live(p.target)["state"]
            if held not in ("loaded", "unknown"):  # still armed: the automatic rollback runs as announced
                return {"ok": False, "error": f"the rules in the kernel are not the ones you are confirming ({held}): something "
                                              "outside FAC changed them. Roll back and apply again"}
            try:  # still armed: if this fails, the automatic rollback runs as announced
                self.store.set_running(cfg, p.target)
            except OSError as e:
                return {"ok": False, "error": f"cannot save the running configuration: {e}"}
            if p.timer:
                p.timer.cancel()
            p.outcome = "confirmed"
            self.pending = None
            self._settled(p.target)
            if p.target == "host":
                self.save_fallback(cfg)
            try:
                rev = self.store.add_revision(cfg, p.message or "apply", user, p.target) if record_revision else None
            except OSError as e:  # the firewall state is committed; only its history entry is missing
                log.error("revision was not saved: %s", e)
                rev = None
            self.store.audit(user, "confirm", f"revision {rev}" + (" (the rules in the kernel could not be compared)" if held == "unknown" else ""))
            self.last_event = {"type": "confirmed", "rev": rev, "time": time.time()}
            return {"ok": True, "state": "committed", "revision": rev}

    def extend(self, seconds: int = 60, user: str = "admin", apply_id: str | None = None) -> dict:
        """Give the operator more time before auto-rollback."""
        with self.lock:
            p = self._pending(apply_id)
            if isinstance(p, dict):
                return p
            if not p.deadline:
                return {"ok": False, "error": "nothing pending"}
            self._arm(p, max(p.expires - time.monotonic(), 0) + max(10, min(seconds, 600)))
            self.store.audit(user, "extend", f"+{seconds}s")
            return {"ok": True, "deadline": p.deadline}

    def rollback(self, user: str = "admin", reason: str = "manual", apply_id: str | None = None) -> dict:
        with self.lock:
            p = self._pending(apply_id)
            if isinstance(p, dict):
                return p
            if p.timer:
                p.timer.cancel()
            ns = target_ns(p.target)
            prev = FacConfig.model_validate(p.previous_running) if p.previous_running else None
            ctx = ApplyContext(self.store, self.store.dir, user, prev)
            self._moving = p
            try:
                results = self._restore_all(p.snapshots, p.target, ns, ctx)
            finally:
                self._moving = None
            ok = self._after_restore(p.target, results, f"rollback ({reason}) failed", prev)
            p.outcome = "rolled_back" if ok else "rollback_failed"
            self.pending = None
            self.store.audit(user, "rollback", f"{reason}: {results}", ok=ok)
            self.last_event = {"type": "rolled_back", "reason": reason, "ok": ok, "time": time.time(),
                               "results": results}
            err = "; ".join(f"{r['engine']}: {r.get('error')}" for r in results if not r.get("ok"))
            return {"ok": ok, "state": p.outcome, "results": results, "error": err or None}

    def _auto_rollback(self, pending: PendingApply) -> None:
        with self.lock:
            # the timer may have fired while confirm()/extend() held the lock:
            # only roll back the apply it was armed for, and only once its deadline passed
            if self.pending is not pending or time.monotonic() < pending.expires - 0.05:
                return
            self.rollback(user="system", reason="confirm timeout expired")

    def live(self, target: str) -> dict:
        """What the kernel holds, compared with the configuration that should be live (see ``engine/live.py``). While FAC goes
        from one configuration to the other (the rules are only one of the steps), either of the two is right."""
        p = self._moving
        if p is None or p.target != target:
            return self._live(target, self.pending)
        for q in (p, None, p):  # the third: the rules were loaded between the first two looks
            if (st := self._live(target, q))["state"] not in ("changed", "absent"):
                break
        return st

    def _live(self, target: str, p: PendingApply | None) -> dict:
        path = self.store._running_path(target)

        try:
            stamp = path.stat().st_mtime_ns
        except OSError:
            stamp = None
        key = (str(path), stamp, p.id if p else None)

        def script() -> str | None:
            """Open pages ask every few seconds. The same configuration gives the same ruleset for a minute: what a script
            depends on besides (the clock for a daylight-saving change, the abilities of the kernel) is asked again then."""
            at, text = self._scripts.get(key, (None, None))
            if at is None or time.monotonic() - at > 60:
                cfg = FacConfig.model_validate(p.config) if p and p.target == target else self.store.running_or_none(target)
                text = for_target(compile_config(cfg).script, target) if cfg else None
                self._scripts = {k: v for k, v in list(self._scripts.items())[-3:] if k != key} | {key: (time.monotonic(), text)}
            return text
        try:
            return live.state(target_ns(target), script, key)
        except CompileError as e:
            return {"state": "unknown", "error": str(e)}

    def status(self, target: str = "host") -> dict:
        p = self.pending
        now = time.time()
        left = max(0.0, p.expires - time.monotonic()) if p and p.deadline else None  # not the wall clock: it may be set
        live = self.live(target)
        return {
            "now": now,
            "target": target,
            "alerts": [a for a in map(self._as_it_is, list(self.alerts.values())) if a],
            "live": live | {"expected": self.store._running_path(target).exists()},
            "pending": None if not p else {"id": p.id, "target": p.target, "started": p.started, "deadline": None if left is None else now + left,
                                           "remaining": left,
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
        live.forget()
        self.store.audit(user, "disable", r.stderr if not r.ok else "table removed", ok=r.ok)
        return {"ok": r.ok, "error": r.stderr.strip() or None}

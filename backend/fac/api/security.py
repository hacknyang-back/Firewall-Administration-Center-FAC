"""Security engine API: Suricata IDS/IPS, rules, alerts, EVE, blocks, application control.

All endpoints take ``target=host|lab``. Mutations need the usual CSRF header
(``X-FAC-Request: 1``). Rule toggles and app rules edit the *candidate*
configuration (apply to activate); start/stop/reload/blocks act immediately.
See docs/dev-notes/security-engines.md for request/response examples.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..deps import Ctx, ctx, current_user
from ..engine.apply import live_config
from ..engine import appctl, dnsfilter, ids, runner, suricata, system
from ..engine.analytics import auto_step, get_db, resolve_period
from ..models import AppRule, _ip

router = APIRouter(prefix="/api/security", tags=["security"])
Target = Literal["host", "lab"]


def _ns(target: str) -> str | None:
    return "fac-fw" if target == "lab" else None


def _cfg(c: Ctx, target: str):
    return live_config(c.store, target)


def _monitor(c: Ctx, target: str) -> ids.EveMonitor:
    return ids.get_monitor(c.data_dir, target, cfg_provider=lambda: _cfg(c, target))


# ------------------------------------------------------------------ models

class TargetReq(BaseModel):
    target: Target = "lab"


class StartReq(BaseModel):
    target: Target = "lab"
    mode: Optional[Literal["ids", "ips"]] = None  # default: from the target's running config


class RuleEdit(BaseModel):
    enabled: Optional[bool] = None
    drop: Optional[bool] = None  # IPS mode: alert -> drop
    block: Optional[bool] = None  # active response on this SID


class BlockReq(BaseModel):
    target: Target = "lab"
    ip: str
    timeout: int = Field(default=3600, ge=0, le=30 * 86400)
    reason: str = Field(default="manual", max_length=120)


class AppRuleReq(BaseModel):
    rules: list[AppRule]
    enabled: Optional[bool] = None


class NdpiReq(BaseModel):
    target: Target = "lab"
    iface: str = Field(default="any", pattern=r"^[A-Za-z0-9_.\-@]{1,15}$")
    seconds: int = Field(default=10, ge=2, le=60)


# ------------------------------------------------------------------ engine

@router.get("/capability")
def capability(u: str = Depends(current_user)):
    return {"suricata": {"installed": suricata.installed(), "version": suricata.version()},
            "nfqueue": suricata.nfqueue_capability(refresh=True),
            "tools": {t: bool(runner.which(t)) for t in ("suricatasc", "suricata-update", "ndpiReader", "tshark",
                                                          "tcpdump", "dnsmasq", "conntrack")},
            "systemd": Path("/run/systemd/system").exists()}


@router.get("/status")
def status(target: Target = "lab", c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    cfg = _cfg(c, target)
    m = _monitor(c, target)
    m.poll()
    st = suricata.status(c.data_dir, target)
    bl = ids.BlockManager(c.data_dir).list(target, history=0)
    return {**st, "configured": {"enabled": cfg.ips.enabled, "mode": cfg.ips.mode,
                                 "effective_mode": suricata.effective_mode(cfg),
                                 "interfaces": suricata.monitor_interfaces(cfg),
                                 "home_net": suricata.home_net(cfg, system.get_links(_ns(target))),
                                 "active_response": cfg.ips.active_response.model_dump()},
            "eve_counts": dict(m.counts), "engine_stats": (m.last_stats or {}).get("stats"),
            "blocks_active": len(bl["active"]), "app_control": {"enabled": cfg.app_control.enabled,
                                                                 "rules": len(cfg.app_control.rules)}}


def _engine_free(c: Ctx = Depends(ctx)):
    """Starting, stopping and reloading the engine by hand never mixes with a running apply or rollback."""
    if not c.am.lock.acquire(blocking=False):
        raise HTTPException(409, "an apply or a rollback is running; try again when it is done")
    try:
        yield
    finally:
        c.am.lock.release()


@router.post("/ids/start", dependencies=[Depends(_engine_free)])
def ids_start(body: StartReq, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    cfg = _cfg(c, body.target).model_copy(deep=True)
    cfg.ips.enabled = True
    if body.mode:
        cfg.ips.mode = body.mode
    mode = suricata.effective_mode(cfg)
    if mode == "ips" and not runner.run(["nft", "list", "chain", "inet", "fac", "ips"], ns=_ns(body.target), record=False).ok:
        raise HTTPException(409, "the loaded ruleset sends no traffic to an inline engine: turn IPS on, choose the policies "
                                 "to inspect and apply (or start it in IDS mode)")
    info = suricata.write_config(cfg, c.data_dir, body.target, mode)
    t = suricata.test_config(c.data_dir, body.target)
    if not t["ok"]:
        raise HTTPException(400, f"suricata -T failed: {t['error']}")
    r = suricata.start(cfg, c.data_dir, body.target, mode)
    c.store.audit(u, "ids-start", f"target={body.target} mode={mode} ok={r['ok']}", ok=r["ok"])
    if not r["ok"]:
        raise HTTPException(502, f"suricata did not start: {r.get('error')} {(r.get('log') or '')[-300:]}".strip())
    _monitor(c, body.target)
    return {**r, "config": info}


@router.post("/ids/stop", dependencies=[Depends(_engine_free)])
def ids_stop(body: TargetReq, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    r = suricata.stop(c.data_dir, body.target)
    c.store.audit(u, "ids-stop", f"target={body.target}")
    return r


@router.post("/ids/reload", dependencies=[Depends(_engine_free)])
def ids_reload(body: TargetReq, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    """Regenerate rule files from the target's running config and hot-reload them."""
    cfg = _cfg(c, body.target)
    if not suricata.running(c.data_dir, body.target):
        raise HTTPException(409, "suricata is not running for this target")
    st = suricata.status(c.data_dir, body.target)
    info = suricata.write_config(cfg, c.data_dir, body.target, st.get("mode") or suricata.effective_mode(cfg))
    r = suricata.reload_rules(c.data_dir, body.target)
    c.store.audit(u, "ids-reload", f"target={body.target} ok={r.get('ok')}", ok=bool(r.get("ok")))
    if not r.get("ok"):
        raise HTTPException(502, f"suricata still uses the previous rules: {r.get('error') or r.get('message')}")
    return {**r, "config": info}


@router.get("/ids/config")
def ids_config(target: Target = "lab", c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    p = suricata.paths(c.data_dir, target)
    files = []
    if p["rules"].exists():
        for f in sorted(p["rules"].glob("*.rules")):
            lines = f.read_text(errors="replace").splitlines()
            files.append({"name": f.name, "rules": sum(1 for l in lines if l and not l.startswith("#")),
                          "disabled": sum(1 for l in lines if suricata.RULE_RE.match(l) and l.lstrip().startswith("#"))})
    return {"yaml": p["yaml"].read_text() if p["yaml"].exists() else None, "rule_files": files,
            "log": suricata.log_tail(c.data_dir, target), "paths": {k: str(v) for k, v in p.items()},
            "systemd_unit": suricata.systemd_unit(suricata.argv(_cfg(c, target), c.data_dir, target,
                                                                suricata.effective_mode(_cfg(c, target)) if _cfg(c, target).ips.enabled else "ids"))}


@router.get("/ids/pipeline")
def ids_pipeline(target: Target = "lab", c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    """Data for the 'how a packet is inspected and blocked' visualisation."""
    cfg = _cfg(c, target)
    m = _monitor(c, target)
    m.poll()
    st = suricata.status(c.data_dir, target)
    stats = (m.last_stats or {}).get("stats") or {}
    ctr = system.get_counters(_ns(target))["counters"]
    pick = lambda pfx: {k: v["packets"] for k, v in ctr.items() if k.startswith(pfx)}  # noqa: E731
    db = get_db(c.data_dir)
    since = time.time() - 3600
    bl = ids.BlockManager(c.data_dir).list(target, history=0)
    mode = st.get("mode") or ("off" if not cfg.ips.enabled else suricata.effective_mode(cfg))
    return {
        "target": target, "mode": mode, "running": st["running"],
        "stages": [
            {"id": "capture", "label": "NFQUEUE (inline)" if mode == "ips" else "AF_PACKET (copy)",
             "interfaces": suricata.monitor_interfaces(cfg), "packets": stats.get("kernel_packets"),
             "drops": stats.get("kernel_drops"), "nfq_counter": pick("fac:sys:ips")},
            {"id": "decode", "packets": stats.get("decoder_packets"), "bytes": stats.get("decoder_bytes"),
             "invalid": stats.get("decoder_invalid")},
            {"id": "detect", "rules_loaded": st.get("rules_loaded") or stats.get("rules_loaded"),
             "rules_failed": st.get("rules_failed"), "flows_active": stats.get("flows_active")},
            {"id": "alert", "alerts_1h": db.event_count(target, since, ["alert"]),
             "app_hits_1h": db.event_count(target, since, ["app"]),
             "engine_alerts": stats.get("alerts")},
            {"id": "respond", "active_response": cfg.ips.active_response.enabled,
             "blocks_1h": db.event_count(target, since, ["block"]),
             "blocks_active": len(bl["active"]), "nfq_blocked": stats.get("nfq_blocked")},
            {"id": "enforce", "set_counters": pick("fac:ips:"), "app_counters": pick("fac:app:")},
        ],
        "recent": db.events(target, kinds=["alert", "block", "app"], limit=15),
    }


# ------------------------------------------------------------------ rules

@router.get("/rules")
def rules(q: str = "", source: Optional[str] = None, sid: Optional[int] = None, enabled: Optional[bool] = None,
          limit: int = 100, offset: int = 0, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    cfg = c.store.candidate()
    return suricata.list_rules(cfg, c.data_dir, q=q, source=source, sid=sid, enabled=enabled,
                               limit=max(1, min(limit, 1000)), offset=max(0, offset))


@router.get("/rules/update")
def rules_update_info(c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    return suricata.update_info(c.data_dir)


@router.post("/rules/update")
def rules_update(c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    r = suricata.run_update(c.data_dir)
    c.store.audit(u, "ids-update", f"ok={r['ok']} total={r.get('rules_total')} errors={r.get('errors')}", ok=r["ok"])
    return r


@router.post("/rules/{sid}")
def rule_edit(sid: int, body: RuleEdit, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    if not suricata.find_rule_source_line(c.store.candidate(), c.data_dir, sid):
        raise HTTPException(404, f"rule {sid} not found")

    def toggle(lst: list[int], on: bool | None, inverse: bool = False) -> list[int]:
        if on is None:
            return lst
        want = (not on) if inverse else on
        s = set(lst)
        s.add(sid) if want else s.discard(sid)
        return sorted(s)

    def change(d):
        ips = d["ips"]
        ips["disabled_sids"] = toggle(ips["disabled_sids"], body.enabled, inverse=True)
        ips["drop_sids"] = toggle(ips["drop_sids"], body.drop)
        ips["active_response"]["sids"] = toggle(ips["active_response"]["sids"], body.block)
    cfg = c.store.edit(change)
    c.store.audit(u, "ids-rule", f"sid={sid} {body.model_dump(exclude_none=True)}")
    return {"ok": True, "apply_required": True, "rule": suricata.find_rule_source_line(cfg, c.data_dir, sid)}


# ------------------------------------------------------------------ alerts / EVE

@router.get("/alerts")
def alerts(target: Target = "lab", since_id: int = 0, limit: int = 100, severity: Optional[int] = None,
           q: str = "", src: Optional[str] = None, sid: Optional[int] = None,
           kind: Literal["alert", "app", "all"] = "alert", c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    _monitor(c, target).poll()
    kinds = ["alert", "app"] if kind == "all" else [kind]
    db = get_db(c.data_dir)
    limit = max(1, min(limit, 5000))
    match = {"since_id": since_id, "kinds": kinds, "q": q, "src": src, "sid": sid}
    ev = db.events(target, limit=limit, severity=severity, **match)
    missed = 0
    if len(ev) == limit:  # more than fits: the most severe ones are never the ones left out
        have = {e["id"] for e in ev}
        ev += [e for e in db.events(target, limit=limit, severity=1, **match) if e["id"] not in have]
        missed = max(0, db.event_count(target, None, severity=severity, **match) - len(ev))
    return {"alerts": ev, "last_id": max([e["id"] for e in ev], default=since_id), "missed": missed}


@router.get("/alerts/summary")
def alerts_summary(target: Target = "lab", period: str = "24h", c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    _monitor(c, target).poll()
    since, until = resolve_period(period)
    db = get_db(c.data_dir)
    step = auto_step(since, until, 60)
    k = ["alert"]
    return {"period": period, "since": since, "until": until, "step": step,
            "total": db.event_count(target, since, k),
            "by_severity": db.event_counts(target, since, until, "severity", k, 10),
            "by_signature": db.event_counts(target, since, until, "signature", k, 10),
            "by_src": db.event_counts(target, since, until, "src", k, 10),
            "by_dst": db.event_counts(target, since, until, "dst", k, 10),
            "by_category": db.event_counts(target, since, until, "category", k, 10),
            "by_app": db.event_counts(target, since, until, "app", ["app"], 10),
            "series": {"alerts": db.event_series(target, since, until, step, k),
                       "blocks": db.event_series(target, since, until, step, ["block"]),
                       "app": db.event_series(target, since, until, step, ["app"])}}


@router.get("/eve/stats")
def eve_stats(target: Target = "lab", c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    m = _monitor(c, target)
    m.poll()
    return {"counts": dict(m.counts), "stats": m.last_stats, "last_poll": m.last_poll,
            "eve": str(m.path), "offset": m.offset}


@router.get("/eve/events")
def eve_events(target: Target = "lab", types: str = "dns,http,tls", limit: int = 100, q: str = "",
               c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    m = _monitor(c, target)
    m.poll()
    tl = [t for t in types.split(",") if t in ("flow", "dns", "http", "tls", "ssh", "anomaly", "drop")]
    return {"events": m.recent_events(tuple(tl), max(1, min(limit, 1000)), q)}


# ------------------------------------------------------------------ blocks

@router.get("/blocks")
def blocks(target: Target = "lab", history: int = 100, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    r = ids.BlockManager(c.data_dir).list(target, history=max(0, min(history, 1000)))
    ctr = system.get_counters(_ns(target))["counters"]
    r["counters"] = {k: v for k, v in ctr.items() if k.startswith("fac:ips:")}
    return r


@router.post("/blocks")
def block_add(body: BlockReq, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    try:
        ip = _ip(body.ip)
    except ValueError:
        raise HTTPException(422, "invalid IP address")
    r = ids.BlockManager(c.data_dir).add(body.target, ip, reason=body.reason, source="manual",
                                         timeout=body.timeout, user=u)
    c.store.audit(u, "block", f"target={body.target} ip={ip} timeout={body.timeout}", ok=r["ok"])
    if not r["ok"]:
        raise HTTPException(409, f"nft refused the element (is the ruleset applied to {body.target}?): {r['error']}")
    return r


@router.delete("/blocks/{ip}")
def block_remove(ip: str, target: Target = "lab", set: Optional[str] = None, client: Optional[str] = None,
                 c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    try:
        ip, client = _ip(ip), client and _ip(client)
    except ValueError:
        raise HTTPException(422, "invalid IP address")
    import re
    if set is not None and not re.match(ids.SET_RE, set):
        raise HTTPException(422, "invalid set name")
    r = ids.BlockManager(c.data_dir).remove(target, ip, set, user=u, client=client)
    c.store.audit(u, "unblock", f"target={target} ip={ip}" + (f" client={client}" if client else ""), ok=r["ok"])
    if r["error"]:
        raise HTTPException(409, f"nft did not remove the block: {r['error']}")
    if not r["ok"]:
        raise HTTPException(404, "address is not blocked")
    return r


# ------------------------------------------------------------------ application control

@router.get("/apps")
def apps(c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    cfg = c.store.candidate()
    actions = {r.app: r.action for r in cfg.app_control.rules if r.enabled}
    return {"categories": appctl.categories(), "enabled": cfg.app_control.enabled,
            "apps": [{**a, "action": actions.get(a["id"])} for a in appctl.catalog(cfg)],
            "rules": [r.model_dump() for r in cfg.app_control.rules],
            "settings": cfg.app_control.model_dump(exclude={"rules", "custom_apps"}),
            "custom_apps": [a.model_dump() for a in cfg.app_control.custom_apps]}


@router.put("/apps/rules")
def apps_rules(body: AppRuleReq, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    """Replace the application rules in the candidate config (apply to activate)."""
    cfg = c.store.candidate()
    idx = appctl.app_index(cfg)
    bad = [r.app for r in body.rules if r.app not in idx]
    if bad:
        raise HTTPException(422, f"unknown application(s): {bad}")

    def change(d):
        d["app_control"]["rules"] = [r.model_dump() for r in body.rules]
        if body.enabled is not None:
            d["app_control"]["enabled"] = body.enabled
    cfg = c.store.edit(change)
    c.store.audit(u, "app-rules", f"{len(body.rules)} rule(s), enabled={cfg.app_control.enabled}")
    return {"ok": True, "apply_required": True, "rules": [r.model_dump() for r in cfg.app_control.rules]}


@router.get("/apps/stats")
def apps_stats(target: Target = "lab", source: Literal["auto", "suricata", "conntrack"] = "auto",
               c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    cfg = _cfg(c, target)
    m = _monitor(c, target)
    m.poll()
    events = m.all_recent()
    out: dict = {"target": target}
    if source in ("auto", "suricata") and events:
        out.update(appctl.app_stats_from_events(events, cfg), source="suricata", events=len(events))
    if source == "conntrack" or (source == "auto" and "apps" not in out):
        out.update(appctl.conntrack_app_stats(system.get_sessions(_ns(target), 20000)["sessions"], cfg))
    ctr = system.get_counters(_ns(target))["counters"]
    out["counters"] = {k[len("fac:app:"):]: v for k, v in ctr.items() if k.startswith("fac:app:")}
    since = time.time() - 3600
    out["alerts_1h"] = get_db(c.data_dir).event_counts(target, since, time.time() + 1, "app", ["app"], 50)
    return out


@router.post("/apps/ndpi")
def apps_ndpi(body: NdpiReq, c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    c.store.audit(u, "capture", f"nDPI target={body.target} {body.iface} {body.seconds}s")  # full packets, like /api/capture
    return appctl.ndpi_report(c.data_dir, _ns(body.target), body.iface, body.seconds)


@router.get("/apps/dnsmasq")
def apps_dnsmasq(c: Ctx = Depends(ctx), u: str = Depends(current_user)):
    cfg = c.store.candidate()
    return {"nftset": appctl.dnsmasq_nftset_lines(cfg), "blocked_domains": appctl.blocked_domains(cfg),
            "suricata_rules": appctl.suricata_rules(cfg)}


# ------------------------------------------------------------------ background EVE poller

class _Poller:
    """One thread for the whole process: polls every registered (data_dir,
    target) EVE file once per second so active response reacts quickly, and keeps the DNS log bounded."""

    def __init__(self):
        self.ctxs: list = []
        self.stop_ev = threading.Event()
        self.thread: threading.Thread | None = None

    def add(self, c: Ctx) -> None:
        if all(x.data_dir != c.data_dir for x in self.ctxs):
            self.ctxs.append(c)
        if not self.thread or not self.thread.is_alive():
            self.stop_ev.clear()
            self.thread = threading.Thread(target=self._loop, name="fac-eve-poller", daemon=True)
            self.thread.start()

    def _loop(self) -> None:
        while not self.stop_ev.wait(1.0):
            for c in list(self.ctxs):
                for t in ("host", "lab"):
                    try:
                        dnsfilter.rotate_log(t, c.data_dir)
                    except OSError:
                        pass
                    eve = suricata.paths(c.data_dir, t)["eve"]
                    if not eve.exists() and not eve.with_name("eve.json.1").exists():
                        continue
                    try:
                        _monitor(c, t).poll()
                    except Exception:
                        pass

    def stop(self) -> None:
        self.stop_ev.set()
        t = self.thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=5)


POLLER = _Poller()


def setup(app) -> None:
    import os
    from ..appliers import ips as ips_applier
    st = app.state
    ips_applier._set_data_dir(st.data_dir)
    if os.environ.get("FAC_EVE_POLLER", "on") == "off":
        return
    app.router.on_startup.append(lambda: POLLER.add(Ctx(st.store, st.am, Path(st.data_dir))))
    app.router.on_shutdown.append(POLLER.stop)

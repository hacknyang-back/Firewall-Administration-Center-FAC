"""The tools a boarded agent may use, and what an approved proposal does.

Everything here is fixed to the Practice Lab: no argument selects a target.
Observation uses the same functions as the REST API. Changes are only *proposed*;
``execute`` runs after an administrator approved, through ApplyManager (validate ->
snapshot -> apply -> confirm or automatic rollback) or BlockManager (expiring block).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from typing import Callable, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from ..api import security
from ..deps import Ctx
from ..engine import ids, lab, system
from ..models import FacConfig, Policy, _ip

LAB = "lab"
NS = "fac-fw"
ACTOR = "ai"


class ToolError(Exception):
    pass


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class NoArgs(_Args):
    pass


class LimitArgs(_Args):
    limit: int = Field(default=30, ge=1, le=100)


class EventArgs(LimitArgs):
    types: list[Literal["flow", "dns", "http", "tls", "ssh", "anomaly", "drop"]] = ["dns", "http", "tls"]


def lab_config(c: Ctx) -> FacConfig | None:
    """What is live in the Lab (unconfirmed or confirmed). Never the candidate: that draft is shared
    with the host and may describe the real network."""
    p = c.am.pending
    return FacConfig.model_validate(p.config) if p is not None and p.target == LAB else c.store.running(LAB)


# ------------------------------------------------------------------ observation

def overview(c: Ctx, a: NoArgs) -> dict:
    st = security.status(target=LAB, c=c, u=ACTOR)
    ap = c.am.status(LAB)
    run = c.store.running(LAB)
    return {"target": "Practice Lab (isolated network namespaces, not the host firewall)",
            "lab_up": lab.status(c.data_dir)["up"], "firewall_table_loaded": system.get_ruleset(NS)["loaded"],
            "confirmed_configuration": run is not None,
            "pending_apply": {k: ap["pending"][k] for k in ("remaining", "message")}
            if ap["pending"] and ap["pending"]["target"] == LAB else None,
            "policies": len(run.policies) if run else 0, "sessions": len(system.get_sessions(NS, 2000)["sessions"]),
            "ids": {"installed": st["installed"], "running": st["running"], "mode": st["mode"],
                    "configured": st["configured"] if run else None, "events": st["eve_counts"]},
            "blocks_active": st["blocks_active"],
            "topology": [{k: n.get(k) for k in ("id", "label", "ip", "interfaces", "services")} for n in lab.topology()["nodes"]]}


def interfaces(c: Ctx, a: NoArgs) -> dict:
    return {"interfaces": system.get_links(NS), "routes": system.get_routes(NS)}


NOTES = {"description", "comment"}  # free text for people: not needed to judge the rules, so it is not sent


def policies(c: Ctx, a: NoArgs) -> dict:
    cfg = lab_config(c)
    if cfg is None:
        return {"confirmed_configuration": False, "policies": []}
    ctr = system.get_counters(NS)["counters"]
    hit = lambda kind, i: {k: ctr.get(f"fac:{kind}:{i}", {}).get(k, 0) for k in ("packets", "bytes")}
    return {"order": "top-down, first match wins", "default_forward_policy": cfg.settings.default_forward_policy,
            "policies": [p.model_dump(exclude=NOTES | {"schedule"}) | {"hits": hit("pol", p.id)} for p in cfg.policies],
            "nat": [n.model_dump(exclude=NOTES, exclude_none=True) | {"hits": hit("nat", n.id)} for n in cfg.nat],
            "zones": [z.model_dump(exclude=NOTES) for z in cfg.zones],
            "addresses": [x.model_dump(exclude=NOTES) for x in cfg.addresses],
            "services": [x.model_dump(exclude=NOTES) for x in cfg.services]}


def sessions(c: Ctx, a: LimitArgs) -> dict:
    s = system.get_sessions(NS, 2000)["sessions"]
    return {"total": len(s), "sessions": s[:a.limit]}


def alerts(c: Ctx, a: LimitArgs) -> dict:
    ev = security.alerts(target=LAB, since_id=0, limit=a.limit, severity=None, q="", src=None, sid=None, kind="alert",
                         c=c, u=ACTOR)["alerts"]
    keep = ("id", "ts", "severity", "sid", "signature", "category", "src", "dst", "dport", "proto", "app", "action")
    return {"alerts": [{k: e.get(k) for k in keep if e.get(k) is not None} for e in ev]}


def events(c: Ctx, a: EventArgs) -> dict:
    return security.eve_events(target=LAB, types=",".join(a.types), limit=a.limit, q="", c=c, u=ACTOR)


def blocks(c: Ctx, a: NoArgs) -> dict:
    r = ids.BlockManager(c.data_dir).list(LAB, history=10)
    people = lambda e: {k: v for k, v in e.items() if k != "user"}  # who did it stays in FAC's audit log
    return {"active": [people(e) for e in r["active"]], "kernel_only": r["kernel_only"], "history": [people(e) for e in r["history"]]}


# ------------------------------------------------------------------ independent availability probe

SERVICES = {  # real traffic between Lab hosts; the expectation is what was measured at session start
    "lan_web": ("LAN client to Internet web", lambda: lab.http_probe("fac-lan", "203.0.113.60", host="www.example.com")),
    "lan_dns": ("LAN client DNS lookup", lambda: lab.dns_probe("fac-lan", "www.example.com")),
    "published_web": ("Internet client to the published DMZ web server", lambda: lab.http_probe("fac-wan", "203.0.113.1")),
}


def availability(c: Ctx | None = None, a: NoArgs | None = None) -> dict:
    out = {}
    for k, (label, fn) in SERVICES.items():
        r = fn()["result"]
        out[k] = {"service": label, "ok": bool(r.get("ok")), "ms": r.get("ms"), "error": r.get("error")}
    return {"services": out, "measured_by": "FAC server"}


def regressions(before: dict, after: dict) -> list[str]:
    """Services that worked before and do not work now."""
    return [k for k, v in before["services"].items() if v["ok"] and not after["services"].get(k, {}).get("ok")]


# ------------------------------------------------------------------ proposals

class _Proposal(_Args):
    reason: str = Field(min_length=10, max_length=600, description="Why, in one or two sentences for the administrator")
    evidence: list[str] = Field(min_length=1, max_length=6, description="Observed facts this is based on (alert, counter, session)")
    expected_impact: str = Field(min_length=5, max_length=400, description="Expected effect, including on normal traffic")


class AddPolicy(_Proposal):
    name: str = Field(pattern=r"^[\w .\-]{1,60}$")
    src_zone: str = Field(default="any", max_length=40)
    dst_zone: str = Field(default="any", max_length=40)
    src: list[str] = Field(default=["any"], max_length=10, description="Existing address object names")
    dst: list[str] = Field(default=["any"], max_length=10, description="Existing address object names")
    service: list[str] = Field(default=["any"], max_length=10, description="Existing service object names")
    action: Literal["accept", "drop", "reject"]
    log: bool = True
    before_id: Optional[int] = Field(default=None, description="Insert before this policy id; omitted = at the top")


class UpdatePolicy(_Proposal):
    policy_id: int
    enabled: Optional[bool] = None
    action: Optional[Literal["accept", "drop", "reject"]] = None
    log: Optional[bool] = None
    ips: Optional[bool] = Field(default=None, description="Send matched traffic to inline inspection")


class SetIds(_Proposal):
    enabled: bool
    mode: Literal["ids", "ips"] = "ids"


class BlockAddress(_Proposal):
    ip: str = Field(max_length=45)
    minutes: int = Field(default=10, ge=1, le=60, description="The block expires by itself after this time")


def _new_config(c: Ctx, a: _Proposal) -> FacConfig:
    cfg = lab_config(c).model_copy(deep=True)
    if isinstance(a, AddPolicy):
        used = {p.id for p in cfg.policies}
        pos = 0
        if a.before_id is not None:
            pos = next((i for i, p in enumerate(cfg.policies) if p.id == a.before_id), None)
            if pos is None:
                raise ToolError(f"no policy with id {a.before_id}")
        new = Policy(id=next(i for i in range(1000, 99999) if i not in used), comment="AI proposal",
                     **a.model_dump(exclude={"reason", "evidence", "expected_impact", "before_id"}))
        cfg.policies.insert(pos, new)
    elif isinstance(a, UpdatePolicy):
        p = next((p for p in cfg.policies if p.id == a.policy_id), None)
        if p is None:
            raise ToolError(f"no policy with id {a.policy_id}")
        change = a.model_dump(include={"enabled", "action", "log", "ips"}, exclude_none=True)
        if not change or all(getattr(p, k) == v for k, v in change.items()):
            raise ToolError("the policy already has these values")
        for k, v in change.items():
            setattr(p, k, v)
    elif isinstance(a, SetIds):
        if (cfg.ips.enabled, cfg.ips.mode if cfg.ips.enabled else a.mode) == (a.enabled, a.mode):
            raise ToolError("IDS/IPS is already configured like this")
        cfg.ips.enabled, cfg.ips.mode = a.enabled, a.mode
    return FacConfig.model_validate(cfg.model_dump())  # cross references


def config_hash(cfg: FacConfig | None) -> str | None:
    return hashlib.sha256(json.dumps(cfg.model_dump(), sort_keys=True).encode()).hexdigest()[:16] if cfg else None


def change(a: _Proposal) -> dict:
    return a.model_dump(exclude={"reason", "evidence", "expected_impact"}, exclude_none=True)


def _blockable(c: Ctx, address: str) -> str:
    """The address, if the rules of the automatic response (ids.decide_block) allow blocking it."""
    try:
        ip = ipaddress.ip_address(_ip(address))
    except ValueError:
        raise ToolError("ip must be one address")
    cfg = lab_config(c)
    mon = ids.get_monitor(c.data_dir, LAB, cfg_provider=lambda: lab_config(c))
    if ids._in(str(ip), [*cfg.ips.active_response.never_block, *mon._protected(cfg)]) \
            or ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        raise ToolError(f"{ip} is a protected address (firewall, gateway, administrator or never-block list) and cannot be blocked")
    old = next((b for b in ids.BlockManager(c.data_dir).list(LAB, 0)["active"]
                if b["ip"] == str(ip) and b["set"].startswith("fac_block")), None)
    if old and old["source"] != ACTOR:  # a timed block would replace it and end it early
        raise ToolError(f"{ip} is already blocked by {'an administrator' if old['source'] == 'manual' else 'the automatic response'}")
    return str(ip)


def before(c: Ctx, a: _Proposal) -> dict:
    """What the change replaces, for the approval card."""
    cfg = lab_config(c)
    if isinstance(a, UpdatePolicy):
        p = next(p for p in cfg.policies if p.id == a.policy_id)
        return {"policy": p.name, **{k: getattr(p, k) for k in change(a) if k != "policy_id"}}
    if isinstance(a, SetIds):
        return {"enabled": cfg.ips.enabled, "mode": cfg.ips.mode}
    if isinstance(a, AddPolicy):
        below = next((p for p in cfg.policies if a.before_id in (None, p.id)), None)
        return {"above": f"{below.id} {below.name}" if below else None}
    return {}


def review(c: Ctx, name: str, a: _Proposal) -> dict:
    """Check a proposal before the administrator sees it. Nothing is changed."""
    if c.store.running(LAB) is None:
        raise ToolError("the Lab has no confirmed configuration, so there is nothing to return to; observation only")
    if c.am.pending:
        raise ToolError("another change is waiting for confirmation; propose after it is confirmed or rolled back")
    body = change(a)
    if isinstance(a, BlockAddress):
        return {"change": body | {"ip": _blockable(c, a.ip)}, "before": {}, "rollback": "unblock", "validation": None}
    cfg = _new_config(c, a)
    v = c.am.validate(cfg, LAB)
    if not v["ok"]:
        raise ToolError("validation failed: " + "; ".join(v["errors"])[:600])
    return {"change": body, "before": before(c, a), "rollback": "configuration", "validation": {"stage": v["stage"], "rules": v["rules"],
                                                                        "warnings": v["warnings"][:5]}}


def execute(c: Ctx, name: str, args: dict, actor: str, message: str, timeout: int, base: str | None) -> dict:
    """Run an approved proposal on the Lab. ``base``: hash of the configuration it was made for."""
    a = TOOLS[name].args.model_validate(args)
    stale = {"ok": False, "error": "the Lab configuration changed after the approval; nothing was applied", "response": None}
    if isinstance(a, BlockAddress):
        try:
            with c.am.lock:  # as below: nobody applies between the comparison and the block
                _blockable(c, a.ip)  # again: the never-block list may have changed since the proposal
                if config_hash(lab_config(c)) != base:
                    return stale
                r = ids.BlockManager(c.data_dir).add(LAB, a.ip, reason=message, source=ACTOR, timeout=a.minutes * 60, user=actor)
        except OSError:  # full disk: no block that nobody can see or take back
            ids.BlockManager(c.data_dir).remove(LAB, a.ip, f"fac_block{ipaddress.ip_address(a.ip).version}", user=actor)
            raise
        if not r["ok"]:
            ids.BlockManager(c.data_dir).remove(LAB, a.ip, user=actor, source=ACTOR)
        return {"ok": r["ok"], "error": r["error"], "response": {"set": r["entry"]["set"], "expires_min": a.minutes}}
    with c.am.lock:  # nobody else can apply between this comparison and our apply
        if config_hash(lab_config(c)) != base:
            return stale
        r = c.am.apply_config(_new_config(c, a), actor, message, LAB, timeout)
    return {"ok": r["ok"], "error": r.get("error"),
            "response": {"state": r.get("state"), "duration_ms": r.get("duration_ms"),
                         "engines": [{"engine": s["engine"], "ok": s.get("ok")} for s in r.get("steps", [])]}}


# ------------------------------------------------------------------ registry

@dataclass(frozen=True)
class ToolDef:
    kind: str  # observe | verify | propose
    args: type[_Args]
    description: str
    fn: Callable | None = None


TOOLS: dict[str, ToolDef] = {
    "get_overview": ToolDef("observe", NoArgs, "Lab state: topology, firewall, IDS, sessions, pending change. Start here.", overview),
    "get_interfaces": ToolDef("observe", NoArgs, "Firewall interfaces, addresses, traffic counters and routes.", interfaces),
    "get_policies": ToolDef("observe", NoArgs, "Firewall policies and NAT rules in order, with hit counters, zones and objects.", policies),
    "get_sessions": ToolDef("observe", LimitArgs, "Current connections (conntrack).", sessions),
    "get_ids_alerts": ToolDef("observe", LimitArgs, "Suricata alerts, newest first.", alerts),
    "get_network_events": ToolDef("observe", EventArgs, "Suricata protocol events (HTTP, DNS, TLS, ...).", events),
    "get_blocks": ToolDef("observe", NoArgs, "Blocked addresses, with the kernel state and recent history.", blocks),
    "check_availability": ToolDef("verify", NoArgs, "Measure the normal services with real traffic between Lab hosts.", availability),
    "propose_add_policy": ToolDef("propose", AddPolicy, "Propose a new firewall policy. An administrator must approve it."),
    "propose_update_policy": ToolDef("propose", UpdatePolicy, "Propose a change of an existing policy. An administrator must approve it."),
    "propose_ids": ToolDef("propose", SetIds, "Propose switching intrusion detection on or off. An administrator must approve it."),
    "propose_block_address": ToolDef("propose", BlockAddress, "Propose a temporary block of one address. An administrator must approve it."),
}


def catalog() -> list[dict]:
    return [{"name": n, "kind": t.kind, "description": t.description, "schema": t.args.model_json_schema()} for n, t in TOOLS.items()]

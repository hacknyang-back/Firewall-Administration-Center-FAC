"""Interfaces & static routes: live state, diff preview, validation and
post-apply verification (NET-03/04/08). Changes are applied through the normal
/api/apply flow (network applier joins confirm/auto-rollback)."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from ..deps import Target, ctx, current_user
from ..engine import network, runner
from ..engine.apply import target_ns

router = APIRouter(prefix="/api/net", tags=["network"])


class TargetBody(BaseModel):
    target: Target = "lab"
    use_running: bool = False


@router.get("/state")
def state(target: Target = "lab", u: str = Depends(current_user)):
    st = network.read_state(target_ns(target))
    return {"target": target, "links": list(st["links"].values()), "fac_routes": st["routes"],
            "main_routes": st["main"], "mgmt_ips": network.mgmt_ips()}


@router.get("/capabilities")
def capabilities(refresh: bool = False, u: str = Depends(current_user)):
    c = network.kernel_caps(refresh)
    c.pop("_time", None)
    return c


@router.post("/plan")
def plan(body: TargetBody, u: str = Depends(current_user), c=Depends(ctx)):
    cfg = (c.store.running(body.target) if body.use_running else None) or c.store.candidate()
    ns = target_ns(body.target)
    st = network.read_state(ns)
    caps = network.kernel_caps() if any(i.vlan_parent for i in cfg.interfaces) else None
    v = network.validate_against(cfg, st, caps, network.mgmt_ips() if body.target == "host" else None,
                                 cfg.settings.confirm_timeout_sec)
    ops = network.diff(cfg, st)
    prefix = f"ip netns exec {runner.labns(ns)} " if ns else ""
    return {"target": body.target, "ok": not v["errors"], "errors": v["errors"], "warnings": v["warnings"],
            "ops": [{"op": o["op"], "cmd": prefix + o["cmd"], "why": o["why"]} for o in ops],
            "changes": len(ops)}


@router.post("/verify")
def verify(body: TargetBody, u: str = Depends(current_user), c=Depends(ctx)):
    cfg = (c.store.running(body.target) if body.use_running else None) or c.store.candidate()
    checks = network.verify(cfg, target_ns(body.target))
    return {"target": body.target, "ok": all(x["ok"] for x in checks), "checks": checks}

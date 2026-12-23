"""QoS / traffic shaping: applied tree, live per-class statistics, kernel capabilities."""
from __future__ import annotations

import shlex

from fastapi import APIRouter, Depends

from ..compiler import services as svc
from ..deps import Target, ctx, current_user
from ..engine import network, qos
from ..engine.apply import target_ns

router = APIRouter(prefix="/api/qos", tags=["qos"])


@router.get("/status")
def status(target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    return qos.status(c.store.candidate(), c.data_dir, target, target_ns(target))


@router.get("/stats")
def stats(target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    return qos.stats(c.store.candidate(), c.data_dir, target, target_ns(target))


@router.get("/capabilities")
def capabilities(refresh: bool = False, u: str = Depends(current_user)):
    caps = network.kernel_caps(refresh)
    return {"qdiscs": {k[6:]: v for k, v in caps.items() if k.startswith("qdisc:")},
            "filters": {k[7:]: v for k, v in caps.items() if k.startswith("filter:")},
            "ifb": caps.get("ifb"), "mirred": caps.get("action:mirred"),
            "nft_priority": True}


@router.get("/plan")
def plan(caps: str = "detected", u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    p = svc.tc_plan(cfg, network.kernel_caps() if caps == "detected" else None)
    return {"caps": caps, "leaf": p["leaf"], "classifier": p["classifier"], "notes": p["notes"],
            "cleanup": [shlex.join(x) for x in p["cleanup"]], "commands": [shlex.join(x) for x in p["commands"]],
            "classes": [{"name": cl.name, "classid": svc.qos_classid(i)} for i, cl in enumerate(cfg.qos.classes)]}

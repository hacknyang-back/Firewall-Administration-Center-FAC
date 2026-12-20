"""Interfaces + static routes applier (NET-03/04/08).

Runs first (order 40): addresses must exist before nftables / services use them.
Joins the common confirm / auto-rollback window: ``snapshot`` stores
``ip -j -d addr`` and the proto-250 routes, ``restore`` reverts exactly the
interfaces this apply touched and all FAC routes.
"""
from __future__ import annotations

from ..engine import network
from ..engine.apply import Applier


class NetworkApplier(Applier):
    name = "network"
    order = 40
    sections = ("interfaces", "routes")

    def __init__(self):
        self._touched: dict[str, set[str]] = {}

    def validate(self, cfg, target, ns):
        st = network.read_state(ns)
        caps = network.kernel_caps() if any(i.vlan_parent for i in cfg.interfaces) else None
        if st["error"]:
            return {"errors": [f"cannot read the interface state: {st['error']}"], "warnings": []}
        return network.validate_against(cfg, st, caps, network.mgmt_ips() if target == "host" else None,
                                        cfg.settings.confirm_timeout_sec)

    def snapshot(self, target, ns, ctx):
        st = network.read_state(ns)
        if st["error"]:
            raise RuntimeError(st["error"])
        return st

    def apply(self, cfg, target, ns, ctx):
        st = network.read_state(ns)
        if st["error"]:
            return {"ok": False, "error": st["error"], "commands": []}
        ops = network.diff(cfg, st)
        names = {i.name for i in cfg.interfaces}
        if ctx.prev is not None:
            names |= {i.name for i in ctx.prev.interfaces}
        names |= {n for n, l in st["links"].items() if l.get("alias") == network.VLAN_ALIAS}
        self._touched[target] = names
        if not ops:
            return {"ok": True, "error": None, "commands": [], "detail": "no interface/route changes"}
        ok, results = network.run_ops(ops, ns)
        cmds = [r["cmd"] for r in results]
        if not ok:
            return {"ok": False, "error": results[-1]["err"] or "iproute2 command failed", "commands": cmds}
        checks = network.verify(cfg, ns)
        warn = [c for c in checks if not c["ok"]]
        return {"ok": True, "error": None, "commands": cmds, "verify": checks,
                "warnings": [f"{c['check']}: {c['detail']}" for c in warn]}

    def drifted(self, cfg, target, ns, ctx):
        return bool(network.diff(cfg, network.read_state(ns)))

    def restore(self, snap, target, ns, ctx):
        if not snap:
            return {"ok": True, "error": None}
        names = self._touched.pop(target, None)
        if names is None:
            names = {n for n, l in snap["links"].items() if l.get("alias") == network.VLAN_ALIAS}
        now = network.read_state(ns)
        names |= {n for n, l in now["links"].items() if l.get("alias") == network.VLAN_ALIAS}
        ops = network.restore_ops(snap, now, names)
        errs = []
        for o in ops:  # best effort: continue on errors so as much as possible is restored
            ok, res = network.run_ops([o], ns)
            if not ok:
                errs.append(res[-1]["cmd"] + ": " + res[-1]["err"])
        return {"ok": not errs, "error": "; ".join(errs) or None, "commands": [o["cmd"] for o in ops]}


APPLIER = NetworkApplier()

"""WireGuard applier (VPN-01): interface lifecycle (kernel or wireguard-go),
``wg syncconf``, addresses, peer routes; snapshot/restore for the confirm window.
Order 55: after nftables (input accept of the listen port), before DNS/QoS."""
from __future__ import annotations

from ..engine import vpn
from ..engine.apply import Applier


class VpnApplier(Applier):
    name = "vpn"
    order = 55
    sections = ("wireguard",)

    def validate(self, cfg, target, ns):
        return vpn.validate(cfg, target, ns)

    def snapshot(self, target, ns, ctx):
        cand = ctx.store.candidate() if ctx.store else None
        return vpn.snapshot(ctx.prev, cand, ctx.data_dir, target, ns)

    def apply(self, cfg, target, ns, ctx):
        return vpn.apply(cfg, ctx.data_dir, target, ns, ctx.prev, activate=not ctx.restoring)

    def restore(self, snap, target, ns, ctx):
        return vpn.restore(snap, ctx.data_dir, target, ns)

    def drifted(self, cfg, target, ns, ctx):
        return vpn.drifted(cfg, ctx.data_dir, target, ns, activate=not ctx.restoring)


APPLIER = VpnApplier()

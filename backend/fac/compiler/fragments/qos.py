"""QoS classification in nftables: ``meta priority set 1:<minor>`` (HTB uses
skb->priority as the class id, tc-htb(8)) plus optional DSCP re-marking.

Runs in a filter chain on the postrouting hook (priority mangle), i.e. after the
forward/output decision, for packets leaving the QoS interface. The first
matching class wins (``accept`` ends this chain only; NAT chains still run).
"""
from __future__ import annotations

from ...compiler.nft import AddressResolver, _q, _set
from ...compiler.services import qos_classid
from ...models import FacConfig


def _matches(cfg: FacConfig, c) -> list[str]:
    """One nft match fragment per alternative (OR); [] = no criteria."""
    svcs = {s.name: s for s in cfg.services}
    tcp, udp = [], []
    for n in c.match_service:
        s = svcs.get(n)
        if s and (s.protocol == "tcp" or s.protocol == "any" and s.ports):
            tcp += s.ports or ["1-65535"]
        if s and (s.protocol == "udp" or s.protocol == "any" and s.ports):
            udp += s.ports or ["1-65535"]
    svc = []
    if tcp:
        svc.append(f"meta l4proto tcp ct original proto-dst {_set(tcp)}")
    if udp:
        svc.append(f"meta l4proto udp ct original proto-dst {_set(udp)}")
    addr = []
    if c.match_address:
        exp = AddressResolver(cfg.addresses).expand(c.match_address)
        if exp is not None:
            for fam, elems in (("ip", exp[0]), ("ip6", exp[1])):
                if elems:
                    addr += [f"{fam} daddr {_set(elems)}", f"{fam} saddr {_set(elems)}"]
    dscp = [f"ip dscp {c.match_dscp}", f"ip6 dscp {c.match_dscp}"] if c.match_dscp else []
    groups = [g for g in (svc, addr, dscp) if g]
    if not groups:
        return []
    out = [""]
    for g in groups:  # AND between groups, OR inside a group
        out = [f"{a} {b}".strip() for a in out for b in g]
    # drop impossible combinations (an IPv4 address match AND an IPv6 dscp match)
    return [m for m in out if not (_fam(m, "ip") and _fam(m, "ip6"))]


def _fam(m: str, fam: str) -> bool:
    return (" " + m).count(f" {fam} ") > 0


def fragment(cfg: FacConfig) -> dict:
    q = cfg.qos
    if not q.enabled or not q.classes:
        return {}
    rules: list[str] = []
    for i, c in enumerate(q.classes):
        cid = qos_classid(i)
        for m in _matches(cfg, c):
            base = f"oifname {_q(q.interface)} {m}"
            if c.set_dscp:
                fams = ["ip", "ip6"]
                if "ip6 " in m:
                    fams = ["ip6"]
                elif "ip " in m:
                    fams = ["ip"]
                for fam in fams:
                    rules.append(f"{base} {fam} dscp set {c.set_dscp} meta priority set {cid} counter accept "
                                 f'comment "fac:qos:{c.name}"')
            else:
                rules.append(f'{base} meta priority set {cid} counter accept comment "fac:qos:{c.name}"')
    if not rules:
        return {"warnings": ["QoS classes have no match criteria; everything goes to the default class 1:99"]}
    body = "\n\t\t".join(["type filter hook postrouting priority mangle; policy accept;", *rules])
    return {"chains": [f"chain qos {{\n\t\t{body}\n\t}}"]}

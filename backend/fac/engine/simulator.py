"""Packet-flow simulator (educational "what would happen?" engine).

Walks a *new* connection through the same stages netfilter uses:

    ingress -> prerouting (DNAT) -> routing decision -> forward (policies)
            -> postrouting (SNAT / masquerade) -> egress

It evaluates the FAC configuration in pure Python, so it works without root and
explains *why*. The Lab "probe" sends the real packet so learners can compare
the prediction with the kernel's actual decision (tests assert both agree).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from ..compiler.nft import AddressResolver
from ..models import FacConfig, NatRule, Policy


@dataclass
class Packet:
    src: str
    dst: str
    proto: str = "tcp"  # tcp | udp | icmp
    sport: int = 40000
    dport: int | None = 80
    in_if: str = ""


def _in_set(ip: str, names: list[str], res: AddressResolver) -> bool:
    exp = res.expand(names)
    if exp is None:
        return True
    a = ipaddress.ip_address(ip)
    for e in exp[0] + exp[1]:
        if "-" in e:
            lo, hi = (ipaddress.ip_address(x) for x in e.split("-"))
            if lo.version == a.version and int(lo) <= int(a) <= int(hi):
                return True
        else:
            n = ipaddress.ip_network(e, strict=False)
            if n.version == a.version and a in n:
                return True
    return False


def _port_in(port: int | None, spec: str) -> bool:
    if port is None:
        return False
    if "-" in spec:
        lo, hi = spec.split("-")
        return int(lo) <= port <= int(hi)
    return port == int(spec)


def _svc_match(cfg: FacConfig, names: list[str], pkt: Packet) -> bool:
    if "any" in names:
        return True
    by = {s.name: s for s in cfg.services}
    icmp = "icmp" if ipaddress.ip_address(pkt.dst).version == 4 else "icmpv6"
    for n in names:
        s = by[n]
        if s.protocol == "any" and not s.ports:
            return True
        if s.protocol == icmp and pkt.proto == "icmp":
            return True
        if s.protocol in (pkt.proto, "any") and pkt.proto in ("tcp", "udp") and (not s.ports or any(_port_in(pkt.dport, p) for p in s.ports)):
            return True
    return False


def zone_of(cfg: FacConfig, ifname: str | None) -> str | None:
    for z in cfg.zones:
        if ifname in z.interfaces:
            return z.name
    return None


def _nat_match(n: NatRule, pkt: Packet, res: AddressResolver, iface: str | None) -> bool:
    if not n.enabled or ipaddress.ip_address(pkt.dst).version != 4:  # FAC translates IPv4 only
        return False
    if n.type == "dnat" and n.in_interface and n.in_interface != iface:
        return False
    if n.type != "dnat" and n.out_interface and n.out_interface != iface:
        return False
    if not _in_set(pkt.src, [n.src], res) or not _in_set(pkt.dst, [n.dst], res):
        return False
    if n.protocol not in ("any", pkt.proto):
        return False
    return not n.dport or pkt.proto in ("tcp", "udp") and _port_in(pkt.dport, n.dport)


def policy_matches(p: Policy, cfg: FacConfig, pkt: Packet, in_zone, out_zone, res) -> tuple[bool, str]:
    if not p.enabled:
        return False, "disabled"
    if p.src_zone != "any" and p.src_zone != in_zone:
        return False, f"source zone {in_zone} ≠ {p.src_zone}"
    if p.dst_zone != "any" and p.dst_zone != out_zone:
        return False, f"destination zone {out_zone} ≠ {p.dst_zone}"
    if not _in_set(pkt.src, p.src, res):
        return False, f"source {pkt.src} not in {p.src}"
    if not _in_set(pkt.dst, p.dst, res):
        return False, f"destination {pkt.dst} not in {p.dst}"
    if not _svc_match(cfg, p.service, pkt):
        return False, f"service {pkt.proto}/{pkt.dport} not in {p.service}"
    return True, "match"


def not_evaluated(cfg: FacConfig) -> list[str]:
    """Enabled features that can change the real result but that this prediction does not look at."""
    return [name for name, on in (
        ("app_control", cfg.app_control.enabled and (cfg.app_control.block_quic or any(
            r.enabled and r.action == "block" for r in cfg.app_control.rules))),
        ("dns_filter", cfg.dns_filter.enabled),
        ("inline_ips", cfg.ips.enabled and cfg.ips.mode == "ips" and (
            cfg.ips.inline_scope == "all" or any(p.ips and p.enabled for p in cfg.policies))),
    ) if on]


def simulate(cfg: FacConfig, pkt: Packet, route_lookup, iface_addr, own=(), blocked=None) -> dict:
    """route_lookup(dst) -> egress interface name or None;
    iface_addr(ifname) -> primary IPv4 of that interface (for masquerade);
    own: every address of the firewall itself; blocked(src, dst) -> comment of the quarantine rule that drops it, or None."""
    res = AddressResolver(cfg.addresses)
    steps: list[dict] = []
    cur = {"src": pkt.src, "dst": pkt.dst, "sport": pkt.sport, "dport": pkt.dport, "proto": pkt.proto}
    original = dict(cur)
    in_zone = zone_of(cfg, pkt.in_if)
    steps.append({"stage": "ingress", "hook": "-", "detail": f"packet arrives on {pkt.in_if or '?'} (zone {in_zone or 'none'})",
                  "packet": dict(cur)})

    steps.append({"stage": "conntrack", "hook": "prerouting", "detail": "no existing session -> state NEW",
                  "packet": dict(cur)})
    nat_d = None
    for n in cfg.nat:
        if n.type == "dnat" and _nat_match(n, pkt, res, pkt.in_if):
            nat_d = n
            break
    if nat_d:
        cur["dst"] = nat_d.to_address
        if nat_d.to_port:
            cur["dport"] = nat_d.to_port
        steps.append({"stage": "dnat", "hook": "prerouting", "rule": f"fac:nat:{nat_d.id}",
                      "detail": f"DNAT rule {nat_d.id} '{nat_d.name}': {original['dst']}:{original['dport']} -> {cur['dst']}:{cur['dport']}",
                      "packet": dict(cur), "changed": True})
    else:
        steps.append({"stage": "dnat", "hook": "prerouting", "detail": "no DNAT rule matched", "packet": dict(cur)})

    out_if = route_lookup(cur["dst"])
    out_zone = zone_of(cfg, out_if)
    if out_if is None:
        steps.append({"stage": "routing", "detail": f"no route to {cur['dst']}", "verdict": "drop"})
        return {"verdict": "drop", "reason": "no route", "steps": steps, "original": original, "final": cur}
    if cur["dst"] in own or iface_addr(out_if) == cur["dst"]:
        steps.append({"stage": "routing", "detail": f"{cur['dst']} is the firewall itself -> INPUT chain",
                      "packet": dict(cur)})
        if blocked and (q := blocked(cur["src"], cur["dst"])):
            steps.append({"stage": "filter", "hook": "input", "rule": q, "packet": dict(cur),
                          "detail": f"{cur['src']} is on the block list -> only the management ports of the firewall answer"})
        return {"verdict": "local", "reason": "destined to firewall (input chain)", "steps": steps,
                "original": original, "final": cur}
    steps.append({"stage": "routing", "detail": f"route lookup {cur['dst']} -> egress {out_if} (zone {out_zone or 'none'})",
                  "packet": dict(cur), "out_if": out_if})

    if q := blocked and blocked(cur["src"], cur["dst"]):
        steps.append({"stage": "filter", "hook": "forward", "rule": q, "packet": dict(cur), "verdict": "drop",
                      "detail": f"{cur['src']} or {cur['dst']} is on the block list -> DROP before any policy"})
        return {"verdict": "drop", "reason": steps[-1]["detail"], "steps": steps, "original": original, "final": cur}
    tmp = Packet(cur["src"], cur["dst"], cur["proto"], cur["sport"], cur["dport"], pkt.in_if)
    verdict = None
    evaluated = []
    for p in cfg.policies:
        ok, why = policy_matches(p, cfg, tmp, in_zone, out_zone, res)
        evaluated.append({"policy": p.id, "name": p.name, "match": ok, "why": why})
        if ok:
            verdict = p.action
            steps.append({"stage": "filter", "hook": "forward", "rule": f"fac:pol:{p.id}",
                          "detail": f"policy {p.id} '{p.name}' matched -> {p.action.upper()}" + (" (sent to IPS)" if p.ips else ""),
                          "packet": dict(cur), "evaluated": evaluated, "verdict": p.action})
            break
    if verdict is None:
        verdict = "drop" if cfg.settings.default_forward_policy == "drop" else "accept"
        steps.append({"stage": "filter", "hook": "forward", "rule": "fac:sys:fwd-default",
                      "detail": f"no policy matched -> default {verdict.upper()}", "packet": dict(cur),
                      "evaluated": evaluated, "verdict": verdict})
    if verdict != "accept":
        return {"verdict": verdict, "reason": steps[-1]["detail"], "steps": steps, "original": original, "final": cur}

    snat = None
    for n in cfg.nat:
        if n.type in ("snat", "masquerade") and _nat_match(n, tmp, res, out_if):
            snat = n
            break
    if snat:
        new_src = snat.to_address if snat.type == "snat" else iface_addr(out_if)
        steps.append({"stage": "snat", "hook": "postrouting", "rule": f"fac:nat:{snat.id}",
                      "detail": f"{snat.type.upper()} rule {snat.id} '{snat.name}': source {cur['src']} -> {new_src}",
                      "changed": True})
        cur["src"] = new_src or cur["src"]
        steps[-1]["packet"] = dict(cur)
    else:
        steps.append({"stage": "snat", "hook": "postrouting", "detail": "no SNAT rule matched", "packet": dict(cur)})
    steps.append({"stage": "egress", "detail": f"packet leaves via {out_if}", "packet": dict(cur)})
    return {"verdict": "accept", "reason": "allowed", "steps": steps, "original": original, "final": cur}

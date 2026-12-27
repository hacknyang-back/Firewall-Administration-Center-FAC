"""The answer sheet: what a FAC configuration *means* for one packet.

Written from the meaning of the fields as the GUI and the documents describe them, never from what the compiler
or the simulator do. Nothing of FAC is imported here: a shared mistake would grade itself as correct.

What the words mean (docs/RULES.md, part 1):

* policies   from top to bottom, the first enabled one that fits decides; none fits = the default. A zone without an
             interface fits nothing. An address object fits when the address is in any of its values, both ends included.
* services   tcp/udp with ports: these ports, both ends included; without ports: all of them. icmp is the ICMP of IPv4,
             icmpv6 that of IPv6. "any" is everything, "any" with ports is TCP or UDP to these ports.
* NAT        IPv4 only. Port forwards are looked at first, so policies see the inside address. Source NAT comes last and
             sees what the policy saw. The first enabled rule that fits wins. Protocol "any" with a port is TCP or UDP.
* apps       before the policies, from top to bottom: block = refused, monitor = goes on, allow = no later app rule counts.
             A schedule is the local time of the firewall from ``start`` up to, not including, ``end``; an end of 23:59 is
             midnight; an end before the start is the next morning, and the window belongs to the day it starts on.
* blocks     a quarantined address reaches nobody, whatever else is written.
* open       a connection that is open stays open when the policies change (blocks and app rules still end it).
             A TCP packet that opens nothing and belongs to nothing is dropped.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


@dataclass(frozen=True)
class Pkt:
    in_if: str
    src: str
    dst: str
    proto: str            # tcp | udp | icmp (of the family of the addresses)
    sport: int = 0        # for icmp: its id
    dport: int = 0
    opens: bool = True    # tcp: a SYN; False = a packet from the middle of a connection
    known: bool = False   # belongs to a connection that is already open


@dataclass(frozen=True)
class Answer:
    verdict: str                     # accept | drop | reject | local-accept | local-drop | no-route
    rule: str                        # comment of the rule that decides, e.g. fac:pol:10
    src: str = ""                    # as it leaves the firewall (accept)
    dst: str = ""
    dport: int = 0
    out_if: str | None = None
    dnat: int | None = None
    snat: int | None = None
    seen: tuple = field(default=())  # other rules that must have counted it (monitor)


class World:
    """The parts of the machine that are not in the configuration: own addresses and routes."""

    def __init__(self, own: dict[str, list[str]], routes: list[tuple[str, str]]):
        self.own = {i: [ip_address(a) for a in v] for i, v in own.items()}
        self.routes = [(ip_network(n), i) for n, i in routes]

    def is_own(self, ip) -> bool:
        return any(ip in v for v in self.own.values())

    def out(self, ip) -> str | None:
        fit = [(n.prefixlen, i) for n, i in self.routes if n.version == ip.version and ip in n]
        return max(fit)[1] if fit else None

    def first(self, ifname: str, version: int):
        return next((a for a in self.own.get(ifname, []) if a.version == version), None)


def _inside(ip, value: str) -> bool:
    if "-" in value:
        lo, hi = (ip_address(x.strip()) for x in value.split("-"))
        return lo.version == ip.version and lo <= ip <= hi
    net = ip_network(value, strict=False)
    return net.version == ip.version and net.network_address <= ip <= net.broadcast_address


def _addr(cfg: dict, ip, names: list[str]) -> bool:
    for n in names:
        if n == "any":
            return True
        o = next((a for a in cfg["addresses"] if a["name"] == n), None)
        if o is None:
            if _inside(ip, n):
                return True
        elif _addr(cfg, ip, o["value"]) if o["type"] == "group" else any(_inside(ip, v) for v in o["value"]):
            return True
    return False


def _port(port: int, specs: list[str]) -> bool:
    for s in specs:
        lo, _, hi = str(s).partition("-")
        if int(lo) <= port <= int(hi or lo):
            return True
    return False


def _service(cfg: dict, p: Pkt, version: int, names: list[str]) -> bool:
    for n in names:
        if n == "any":
            return True
        s = next(x for x in cfg["services"] if x["name"] == n)
        kind, ports = s["protocol"], s.get("ports") or []
        if kind == "icmp" and p.proto == "icmp" and version == 4 or kind == "icmpv6" and p.proto == "icmp" and version == 6:
            return True
        if kind in (p.proto, "any") and p.proto in ("tcp", "udp") and (not ports or _port(p.dport, ports)):
            return True
        if kind == "any" and not ports:
            return True
    return False


def _zone(cfg: dict, name: str, ifname: str | None) -> bool:
    return name == "any" or ifname in next(z["interfaces"] for z in cfg["zones"] if z["name"] == name)


def _nat(cfg: dict, p: Pkt, kinds: tuple, src, dst, ifname: str) -> dict | None:
    if src.version != 4:
        return None
    for n in cfg["nat"]:
        if not n.get("enabled", True) or n["type"] not in kinds:
            continue
        where = n.get("in_interface") if n["type"] == "dnat" else n.get("out_interface")
        if where and where != ifname:
            continue
        if not _addr(cfg, src, [n.get("src") or "any"]) or not _addr(cfg, dst, [n.get("dst") or "any"]):
            continue
        proto, dport = n.get("protocol") or "any", n.get("dport")
        if proto != "any" and proto != p.proto:
            continue
        if dport and (p.proto not in ("tcp", "udp") or not _port(p.dport, [dport])):
            continue
        return n
    return None


def in_window(schedule: dict | None, minute_of_week: int) -> bool:
    """``minute_of_week``: local time, 0 = Monday 00:00."""
    if not schedule:
        return True
    start, end = (int(schedule[k][:2]) * 60 + int(schedule[k][3:]) for k in ("start", "end"))
    if schedule["end"] == "23:59":
        end = 1440
    length = end - start if end > start else end + 1440 - start
    for d in schedule.get("days") or DAYS:
        if (minute_of_week - DAYS.index(d) * 1440 - start) % (7 * 1440) < length:
            return True
    return False


def _apps(cfg: dict, p: Pkt, src, dst, dport: int, minute: int) -> tuple[str | None, tuple]:
    ac = cfg.get("app_control") or {}
    if not ac.get("enabled"):
        return None, ()
    if ac.get("block_quic") and p.proto == "udp" and dport == 443:
        return "fac:app:quic", ()
    apps, seen = {a["id"]: a for a in ac.get("custom_apps", [])}, []
    for r in ac.get("rules", []):
        a = apps.get(r["app"])
        if not a or not r.get("enabled", True) or not _zone(cfg, r.get("src_zone", "any"), p.in_if):
            continue
        if not _addr(cfg, src, r.get("src") or ["any"]) or not in_window(r.get("schedule"), minute):
            continue
        ports = a.get(f"{p.proto}_ports") or []
        if not (any(_inside(dst, x) for x in a.get("ips", [])) or ports and _port(dport, ports)):
            continue
        if r["action"] == "block":
            return f"fac:app:{a['id']}", tuple(seen)
        seen.append(f"fac:app:{a['id']}")
        if r["action"] == "allow":
            break
    return None, tuple(seen)


def answer(cfg: dict, p: Pkt, world: World, blocked: tuple = (), minute: int = 0) -> Answer:
    src, dst, dport = ip_address(p.src), ip_address(p.dst), p.dport
    d = _nat(cfg, p, ("dnat",), src, dst, p.in_if)
    if d:
        dst, dport = ip_address(d["to_address"]), d.get("to_port") or dport
    did = d["id"] if d else None
    q = [ip_address(b) for b in blocked]
    if world.is_own(dst):
        return _own(cfg, p, src, dport, did, src in q)
    out = world.out(dst)
    if out is None:
        return Answer("no-route", "", dnat=did)
    if src in q or dst in q:
        return Answer("drop", "fac:ips:block-src" if src in q else "fac:ips:block-dst", dnat=did)
    app, seen = _apps(cfg, p, src, dst, dport, minute)
    if app:
        return Answer("reject", app, dnat=did, seen=seen)
    if p.known:
        verdict, rule = "accept", "fac:sys:est"
    elif p.proto == "tcp" and not p.opens:
        return Answer("drop", "fac:sys:no-syn", dnat=did, seen=seen)
    else:
        after = Pkt(p.in_if, str(src), str(dst), p.proto, p.sport, dport)
        for pol in cfg["policies"]:
            if pol.get("enabled", True) and _zone(cfg, pol.get("src_zone", "any"), p.in_if) and _zone(cfg, pol.get("dst_zone", "any"), out) \
                    and _addr(cfg, src, pol.get("src") or ["any"]) and _addr(cfg, dst, pol.get("dst") or ["any"]) \
                    and _service(cfg, after, src.version, pol.get("service") or ["any"]):
                verdict, rule = pol.get("action", "accept"), f"fac:pol:{pol['id']}"
                break
        else:
            verdict, rule = cfg["settings"].get("default_forward_policy", "drop"), "fac:sys:fwd-default"
    if verdict != "accept":
        return Answer(verdict, rule, dnat=did, seen=seen)
    s = _nat(cfg, Pkt(p.in_if, str(src), str(dst), p.proto, p.sport, dport), ("snat", "masquerade"), src, dst, out)
    if s:
        src = ip_address(s["to_address"]) if s["type"] == "snat" else world.first(out, 4)
    return Answer("accept", rule, str(src), str(dst), dport, out, did, s["id"] if s else None, seen)


def _own(cfg: dict, p: Pkt, src, dport: int, did, blocked: bool) -> Answer:
    """A packet for the firewall itself: management from the trusted side, ping, DNS and DHCP from the inside, nothing else."""
    st = cfg["settings"]
    ports = st.get("allow_mgmt_ports", [22, 8443])
    if blocked and not (p.proto == "tcp" and dport in ports):     # nobody can lock himself out
        return Answer("local-drop", "fac:ips:block-in", dnat=did)
    if p.proto == "icmp":
        return Answer("local-accept", "fac:sys:icmp" if src.version == 4 else "fac:sys:icmpv6", dnat=did)
    zone = next((z for z in cfg["zones"] if p.in_if in z["interfaces"]), None)
    role = zone["role"] if zone else None
    if p.proto == "tcp" and dport in ports:
        if st.get("mgmt_zone", "any") != "any":
            ok = bool(zone) and zone["name"] == st["mgmt_zone"]
        elif any(z["role"] == "wan" and z["interfaces"] for z in cfg["zones"]):
            ok = role != "wan"
        else:
            ok = role in ("mgmt", "lan")
        if ok:
            return Answer("local-accept", "fac:sys:mgmt", dnat=did)
    if p.proto in ("tcp", "udp") and dport in (53, 67) and role in ("lan", "dmz", "guest", "mgmt"):
        return Answer("local-accept", "fac:sys:dns-dhcp", dnat=did)
    return Answer("local-drop", "fac:sys:in-default", dnat=did)

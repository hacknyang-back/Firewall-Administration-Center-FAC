"""Made-up firewall configurations and the packets that sit on their edges. The same seed makes the same cases.

Everything is plain data (what the API would receive). The network is fixed: five interfaces, each with a peer behind which
whole address ranges live, so that also the first and the last address of a range is an ordinary host."""
from __future__ import annotations

import random
from ipaddress import ip_address, ip_network

from .oracle import Pkt, World

# interface -> (own IPv4, own IPv6, ranges behind it). The last one is in no zone.
LINKS = {
    "ens33": ("203.0.113.1", "2001:db8:f::1", ["0.0.0.0/0", "::/0"]),
    "ens34": ("100.64.1.1", "2001:db8:f1::1", ["192.168.0.0/16", "2001:db8:a::/48"]),
    "ens35": ("100.64.2.1", "2001:db8:f2::1", ["172.16.0.0/12", "2001:db8:d::/48"]),
    "ens36": ("100.64.3.1", "2001:db8:f3::1", ["10.0.0.0/8", "2001:db8:9::/48"]),
    "ens37": ("100.64.4.1", "2001:db8:f4::1", ["198.18.0.0/15", "2001:db8:7::/48"]),
}
WORLD = World({i: [a, b] for i, (a, b, _) in LINKS.items()},
              [(n, i) for i, (_, _, nets) in LINKS.items() for n in nets]
              + [(f"{a.rsplit('.', 1)[0]}.0/24", i) for i, (a, _, _) in LINKS.items()]
              + [(b[:-1] + "/64", i) for i, (_, b, _) in LINKS.items()])
HOME = {4: {"ens33": "198.51.100.0/24", "ens34": "192.168.0.0/16", "ens35": "172.16.0.0/12", "ens36": "10.0.0.0/8", "ens37": "198.18.0.0/15"},
        6: {"ens33": "2001:db8:c::/48", "ens34": "2001:db8:a::/48", "ens35": "2001:db8:d::/48", "ens36": "2001:db8:9::/48", "ens37": "2001:db8:7::/48"}}
PORTS = (1, 22, 53, 79, 80, 81, 443, 444, 1024, 7999, 8000, 8080, 8081, 65534, 65535)


def _nets(r: random.Random) -> list[str]:
    """A few ranges that touch or contain each other."""
    out = []
    for i in ("ens33", "ens34", "ens35", "ens36"):
        for v in (4, 6):
            base = ip_network(HOME[v][i])
            bits = r.choice((base.prefixlen, base.prefixlen + 2, 24, 25, 28, 30, 31, 32) if v == 4 else (48, 52, 64, 112, 127, 128))
            bits = max(bits, base.prefixlen)
            out.append(str(ip_network((int(base.network_address) + r.randrange(4) * (1 << (base.max_prefixlen - bits)), bits), strict=False)
                       if bits > base.prefixlen + 1 else base))
    return out


def config(r: random.Random, apps: bool = False) -> dict:
    nets = _nets(r)
    addresses = [{"name": f"N{i}", "type": "network", "value": [n]} for i, n in enumerate(nets)]
    for k in range(3):
        n = ip_network(r.choice(nets))
        lo = int(n.network_address) + r.randrange(min(8, n.num_addresses))
        hi = min(lo + r.choice((0, 1, 5, 300)), int(n.broadcast_address))
        addresses.append({"name": f"R{k}", "type": "range", "value": [f"{ip_address(lo) if n.version == 4 else _v6(lo)}-{ip_address(hi) if n.version == 4 else _v6(hi)}"]})
        addresses.append({"name": f"H{k}", "type": "host", "value": [str(ip_address(hi) if n.version == 4 else _v6(hi))]})
    addresses.append({"name": "MANY", "type": "network", "value": r.sample(nets, 3)})
    addresses.append({"name": "G0", "type": "group", "value": r.sample([a["name"] for a in addresses], 2)})
    addresses.append({"name": "G1", "type": "group", "value": ["G0", r.choice([a["name"] for a in addresses[:-1]])]})
    lo = r.choice(PORTS)
    services = [
        {"name": "WEB", "protocol": "tcp", "ports": ["80", "443"]}, {"name": "ALT", "protocol": "tcp", "ports": ["8000-8080"]},
        {"name": "OVER", "protocol": "tcp", "ports": ["79-81", "80"]}, {"name": "TOP", "protocol": r.choice(("tcp", "udp")), "ports": ["65535", f"{lo}-{r.choice([p for p in PORTS if p >= lo])}"]},
        {"name": "DNS", "protocol": "udp", "ports": ["53"]}, {"name": "UDPALL", "protocol": "udp", "ports": []}, {"name": "TCPALL", "protocol": "tcp", "ports": []},
        {"name": "PING", "protocol": "icmp", "ports": []}, {"name": "PING6", "protocol": "icmpv6", "ports": []}, {"name": "ALL", "protocol": "any", "ports": []},
        {"name": "ANYWEB", "protocol": "any", "ports": ["443"]}]
    zones = [{"name": "WAN", "role": "wan", "interfaces": ["ens33"]}, {"name": "LAN", "role": "lan", "interfaces": ["ens34"]},
             {"name": "DMZ", "role": "dmz", "interfaces": ["ens35"]}, {"name": "GUEST", "role": r.choice(("guest", "custom", "mgmt")), "interfaces": ["ens36"]},
             {"name": "EMPTY", "role": "custom", "interfaces": []}]
    if r.random() < .2:
        zones[1]["interfaces"], zones[3]["interfaces"] = ["ens34", "ens36"], []
    names, svcs, zn = [a["name"] for a in addresses], [s["name"] for s in services], ["any", "any", "WAN", "LAN", "DMZ", "GUEST", "EMPTY"]

    def some(pool, any_share):
        return ["any"] if r.random() < any_share else r.sample(pool, r.choice((1, 1, 2, 3)))
    policies = [{"id": n + 1, "name": f"P{n + 1}", "enabled": r.random() > .15, "src_zone": r.choice(zn), "dst_zone": r.choice(zn),
                 "src": some(names, .5), "dst": some(names, .4), "service": some(svcs, .25),
                 "action": r.choice(("accept", "accept", "drop", "reject")), "log": r.random() < .2} for n in range(r.randrange(1, 9))]
    r.shuffle(policies)
    v4 = [a["name"] for a in addresses if a["type"] != "group" and all(":" not in v for v in a["value"])]
    nat = []
    for n in range(r.randrange(0, 5)):
        kind = r.choice(("dnat", "dnat", "snat", "masquerade"))
        rule = {"id": 100 + n, "name": f"T{n}", "enabled": r.random() > .15, "type": kind, "src": r.choice(["any", "any", *v4]),
                "dst": r.choice(["any", *v4, "203.0.113.1", "198.51.100.7"]), "protocol": r.choice(("tcp", "tcp", "udp", "any"))}
        if kind == "dnat":
            rule.update(in_interface=r.choice(("ens33", "ens34", None)), to_address=r.choice(("172.16.0.10", "192.168.0.0", "10.255.255.255", "172.31.255.255")))
            if rule["protocol"] != "any":
                rule.update(dport=r.choice(("80", "8000-8080", "443", None)), to_port=r.choice((None, 8080, 65535)))
        else:
            rule.update(out_interface=r.choice(("ens33", "ens35", None)), dport=r.choice((None, None, "80", "79-81")),
                        **({"to_address": "203.0.113.99"} if kind == "snat" else {}))
        nat.append(rule)
    cfg = {"settings": {"default_forward_policy": "accept" if r.random() < .15 else "drop", "mgmt_zone": r.choice(("any", "any", "LAN", "DMZ")),
                        "allow_mgmt_ports": r.choice(([22, 8443], [22], [])), "log_denied": r.random() < .5},
           "zones": zones, "addresses": addresses, "services": services, "policies": policies, "nat": nat}
    if apps:
        cfg["app_control"] = {"enabled": True, "block_quic": r.random() < .3,
                              "custom_apps": [{"id": "one", "name": "one", "ips": (a := r.sample(nets, 2)) + ([a[0].split("/")[0]] if r.random() < .3 else [])}, {"id": "two", "name": "two", "tcp_ports": ["8000-8080", "443"] + r.choice(([], ["80-80"], ["1024-60000"])), "udp_ports": ["53"]},
                                              {"id": "three", "name": "three", "ips": [nets[0]], "tcp_ports": ["80"]}],
                              "rules": [{"app": r.choice(("one", "two", "three")), "action": r.choice(("block", "block", "monitor", "allow")), "enabled": r.random() > .1,
                                         "src_zone": r.choice(("any", "any", "LAN", "GUEST")), "src": some(names, .7)} for _ in range(r.randrange(1, 5))]}
    return cfg


def schedules(r: random.Random, cfg: dict, now: int):
    """Give the app rules windows whose edges are around ``now`` (local minute of the week), midnight included."""
    from .oracle import DAYS
    m = now % 1440
    near = sorted({(m + d) % 1440 for d in (-61, -1, 0, 1, 60)} | {0, 1, 1438, 1439})
    today = now // 1440
    for x in cfg["app_control"]["rules"]:
        start, end = r.sample(near, 2)
        days = [DAYS[(today + d) % 7] for d in r.sample((-1, 0, 1, 3), r.choice((1, 2)))]
        x["schedule"] = {"days": days if r.random() < .8 else [], "start": f"{start // 60:02d}:{start % 60:02d}", "end": f"{end // 60:02d}:{end % 60:02d}"}


def _v6(n: int):
    from ipaddress import IPv6Address
    return IPv6Address(n)


def _edges(cfg: dict, v: int) -> list:
    """First and last address of every range, and the one just outside."""
    out = []
    for a in cfg["addresses"]:
        for x in a["value"] if a["type"] != "group" else []:
            lo, hi = (ip_address(y) for y in x.split("-")) if "-" in x else (ip_network(x, strict=False)[0], ip_network(x, strict=False)[-1])
            if lo.version == v:
                for y in (int(lo) - 1, int(lo), int(hi), int(hi) + 1):
                    if 0 < y < 1 << lo.max_prefixlen:
                        out.append(type(lo)(y))
    return out


def _usable(ip) -> bool:
    """An address that a packet can carry through any router (not loopback, multicast, 0/8, ...)."""
    return not (ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local or WORLD.is_own(ip)
                or ip.version == 4 and (int(ip) >> 24 in (0, 127) or int(ip) >= 0xE0000000)
                or any(ip.version == 4 and str(ip).startswith(a.rsplit(".", 1)[0] + ".") for a, _, _ in LINKS.values()))


def packets(r: random.Random, cfg: dict, count: int) -> list[Pkt]:
    out = []
    edges = {v: [a for a in _edges(cfg, v) if _usable(a)] for v in (4, 6)}
    ports = set(PORTS)
    for s in cfg["services"] + [{"ports": [n["dport"]]} for n in cfg["nat"] if n.get("dport")]:
        for p in s["ports"]:
            lo, _, hi = p.partition("-")
            ports |= {int(lo) - 1, int(lo), int(hi or lo), int(hi or lo) + 1}
    ports = sorted(p for p in ports if 0 < p < 65536)
    while len(out) < count:
        v = 4 if r.random() < .7 else 6
        i = r.choice(list(LINKS))
        behind = [a for a in edges[v] if WORLD.out(a) == i] or [ip_network(HOME[v][i])[r.randrange(1, 200)]]
        src = r.choice(behind) if r.random() < .8 else ip_network(HOME[v][i])[r.randrange(1, 250)]
        what = r.random()
        if what < .12:
            dst = ip_address(LINKS[r.choice(list(LINKS)) if v == 4 or r.random() < .5 else i][0 if v == 4 else 1])       # the firewall itself
        elif what < .3 and v == 4 and cfg["nat"]:
            dst = ip_address(r.choice(("203.0.113.1", "198.51.100.7")))
        else:
            dst = r.choice(edges[v] or [ip_network(HOME[v]["ens33"])[9]])
        if not WORLD.is_own(dst) and WORLD.out(dst) == i and r.random() < .7:
            continue        # most traffic crosses the firewall
        if not _usable(src) or src == dst:
            continue
        proto = r.choice(("tcp", "tcp", "tcp", "udp", "udp", "icmp"))
        out.append(Pkt(i, str(src), str(dst), proto, 0, 0 if proto == "icmp" else r.choice(ports), opens=proto != "tcp" or r.random() > .05))
    return out

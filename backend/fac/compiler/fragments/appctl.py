"""Application control fragment (see ``engine/appctl.py``).

    set app_<id>_s4 { type ipv4_addr; flags interval; elements = {...} }   # catalogue/custom IPs
    set app_<id>_4  { type ipv4_addr; flags timeout; timeout 3600s; }      # dnsmasq nftset + active response
    chain app_control { <scope> <match> counter <verdict> comment "fac:app:<id>" }
    forward_pre: jump app_control

Verdicts: block -> reject (icmpx admin-prohibited: the client fails fast),
monitor -> counter only, allow -> return (exempts the scope from later app
rules; normal firewall policies still apply). Rules are evaluated in order.
Schedules use ``meta day`` / ``meta hour`` (firewall local time).
"""
from __future__ import annotations

from ...models import FacConfig

BLOCK = "reject with icmpx admin-prohibited"


def _q(s: str) -> str:
    return '"' + s.replace('"', "") + '"'


def _join(items: list[str]) -> str:
    items = list(dict.fromkeys(items))
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def _schedule(rule) -> list[str]:
    sc = rule.schedule
    if not sc:
        return [""]
    from ...engine.appctl import DAYS
    names = list(DAYS)

    def day(shift: int = 0) -> str:
        return f"meta day {_join([_q(DAYS[names[(names.index(d) + shift) % 7]]) for d in sc.days])} " if sc.days else ""
    end = "23:59:59" if sc.end == "23:59" else sc.end
    if sc.start == "00:00" and end == "23:59:59":
        return [day()]
    # Always a range with both ends: nft compares in UTC, so an open ">= 22:00" in UTC+9 also matches 00:00-09:00.
    if sc.start < sc.end:
        return [f'{day()}meta hour {_q(sc.start)}-{_q(end)} ']
    # overnight, e.g. Friday 22:00-06:00: Friday evening and Saturday morning
    return [f'{day()}meta hour {_q(sc.start)}-"23:59:59" ',
            *([f'{day(1)}meta hour "00:00"-{_q(sc.end)} '] if sc.end != "00:00" else [])]


def fragment(cfg: FacConfig) -> dict:
    from ...engine import appctl
    from ..nft import AddressResolver, CompileError

    ac = cfg.app_control
    if not ac.enabled:
        return {}
    idx = appctl.app_index(cfg)
    warnings = [f"app control rule for unknown application {r.app!r} ignored"
                for r in ac.rules if r.enabled and r.app not in idx]
    sets: list[str] = []
    declared: set[str] = set()
    for a in appctl.controlled_apps(cfg):
        v4 = [x for x in a["ips"] if ":" not in x]
        v6 = [x for x in a["ips"] if ":" in x]
        if v4:
            sets.append(f"set {appctl.set_name(a['id'], 4, True)} {{ type ipv4_addr; flags interval; elements = {{ {', '.join(v4)} }} }}")
        if v6:
            sets.append(f"set {appctl.set_name(a['id'], 6, True)} {{ type ipv6_addr; flags interval; elements = {{ {', '.join(v6)} }} }}")
        sets.append(f"set {appctl.set_name(a['id'], 4)} {{ type ipv4_addr; flags timeout; timeout {ac.learned_timeout_sec}s; }}")
        sets.append(f"set {appctl.set_name(a['id'], 6)} {{ type ipv6_addr; flags timeout; timeout {ac.learned_timeout_sec}s; }}")
        declared.add(a["id"])

    res = AddressResolver(cfg.addresses)
    zones = {z.name: z.interfaces for z in cfg.zones}
    body: list[str] = []
    if ac.block_quic:
        body.append(f'udp dport 443 counter {BLOCK} comment "fac:app:quic"')
    for r in appctl.active_rules(cfg):
        a = idx[r.app]
        scope = ""
        if r.src_zone != "any":
            ifs = zones.get(r.src_zone)
            if ifs is None:
                warnings.append(f"app rule {r.app}: unknown zone {r.src_zone}")
                continue
            if not ifs:
                continue
            scope += f"iifname {_join([_q(i) for i in ifs])} "
        try:
            exp = res.expand(r.src)
        except (CompileError, ValueError) as e:
            warnings.append(f"app rule {r.app}: {e}")
            continue
        src_v4 = src_v6 = ""
        if exp is not None:
            src_v4 = f"ip saddr {_join(exp[0])} " if exp[0] else None
            src_v6 = f"ip6 saddr {_join(exp[1])} " if exp[1] else None
        matches: list[str] = []
        if src_v4 is not None:
            if any(":" not in x for x in a["ips"]):
                matches.append(f"{src_v4}ip daddr @{appctl.set_name(a['id'], 4, True)}")
            matches.append(f"{src_v4}ip daddr @{appctl.set_name(a['id'], 4)}")
        if src_v6 is not None:
            if any(":" in x for x in a["ips"]):
                matches.append(f"{src_v6}ip6 daddr @{appctl.set_name(a['id'], 6, True)}")
            matches.append(f"{src_v6}ip6 daddr @{appctl.set_name(a['id'], 6)}")
        if a.get("port_exclusive"):
            src_any = "" if exp is None else None
            for proto, key in (("tcp", "tcp_ports"), ("udp", "udp_ports")):
                if not a[key]:
                    continue
                pm = f"{proto} dport {_join(a[key])}"
                if src_any is not None:
                    matches.append(pm)
                else:
                    if src_v4:
                        matches.append(f"{src_v4}{pm}")
                    if src_v6:
                        matches.append(f"{src_v6}{pm}")
        verdict = {"block": f"counter {BLOCK}", "monitor": "counter", "allow": "counter return"}[r.action]
        for when in _schedule(r):
            for m in matches:
                body.append(f'{scope}{when}{m} {verdict} comment "fac:app:{a["id"]}"')
    if not body:
        return {"sets": sets, "warnings": warnings}
    chain = "chain app_control {\n" + "\n".join(f"\t\t{b}" for b in body) + "\n\t}"
    return {"sets": sets, "chains": [chain], "forward_pre": ['jump app_control comment "fac:app:jump"'],
            "warnings": warnings}

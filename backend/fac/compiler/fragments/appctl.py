"""Application control fragment (see ``engine/appctl.py``).

    set app_<id>_s4 { type ipv4_addr; flags interval; elements = {...} }   # catalogue/custom IPs
    set app_<id>_4  { type ipv4_addr; flags timeout; timeout 3600s; }      # dnsmasq nftset + active response
    set app_<id>_c4 { type ipv4_addr . ipv4_addr . inet_proto . inet_service; ... }  # single connections (active response)
    chain app_control { <scope> <match> counter <verdict> comment "fac:app:<id>" }
    forward_pre: ct direction original jump app_control

The rules name the server side of a connection, so only packets on their way to it are looked at. An answer is not:
its destination is the client, whose address or port may be one that an application uses, too.

Verdicts: block -> reject (icmpx admin-prohibited: the client fails fast),
monitor -> counter only, allow -> return (exempts the scope from later app
rules; normal firewall policies still apply). Rules are evaluated in order.
Schedules use ``meta day`` / ``meta hour`` (firewall local time).
"""
from __future__ import annotations

from datetime import datetime

from ...compiler.nft import _q
from ...compiler.nft import _set as _join
from ...models import FacConfig

BLOCK = "reject with icmpx admin-prohibited"


def _schedule(rule, offset_min: int | None = None) -> list[str]:
    """nft conditions for the rule's local time window; ``offset_min`` = minutes east of UTC (default: this machine now)."""
    sc = rule.schedule
    if not sc or (not sc.days and sc.start == "00:00" and sc.end == "23:59"):
        return [""]
    from ...engine.appctl import DAYS
    names = list(DAYS)
    if offset_min is None:
        offset_min = int(datetime.now().astimezone().utcoffset().total_seconds() // 60)
    start, end = (int(x[:2]) * 60 + int(x[3:]) for x in (sc.start, sc.end))
    if sc.end == "23:59":
        end = 1440
    if end <= start:
        end += 1440  # overnight: the window belongs to the day it starts on

    def clock(sec: int) -> str:
        return _q(f"{sec // 3600 % 24:02d}:{sec // 60 % 60:02d}:{sec % 60:02d}")
    # nft turns "meta hour" from local time into UTC, but the kernel reads "meta day" as the UTC weekday:
    # cut the window at UTC midnight and name the UTC day of each part.
    # shortcut: UTC offset of the moment of apply, kernel clock in UTC; re-apply on a DST change (or read sys_tz) when such hosts matter
    out, a, b = [], start - offset_min, end - offset_min
    while a < b:
        day, cut = a // 1440, min(b, (a // 1440 + 1) * 1440)
        days = f"meta day {_join([_q(DAYS[names[(names.index(d) + day) % 7]]) for d in sc.days])} " if sc.days else ""
        out.append(f"{days}meta hour {clock((a + offset_min) * 60)}-{clock((cut + offset_min) * 60 - 1)} ")
        a = cut
    return out


def fragment(cfg: FacConfig) -> dict:
    from ...engine import appctl
    from ..nft import AddressResolver, CompileError, merged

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
            sets.append(f"set {appctl.set_name(a['id'], 4, 's')} {{ type ipv4_addr; flags interval; elements = {{ {', '.join(merged(v4))} }} }}")
        if v6:
            sets.append(f"set {appctl.set_name(a['id'], 6, 's')} {{ type ipv6_addr; flags interval; elements = {{ {', '.join(merged(v6))} }} }}")
        sets.append(f"set {appctl.set_name(a['id'], 4)} {{ type ipv4_addr; flags timeout; timeout {ac.learned_timeout_sec}s; }}")
        sets.append(f"set {appctl.set_name(a['id'], 6)} {{ type ipv6_addr; flags timeout; timeout {ac.learned_timeout_sec}s; }}")
        for fam in (4, 6):
            sets.append(f"set {appctl.set_name(a['id'], fam, 'c')} {{ type ipv{fam}_addr . ipv{fam}_addr . inet_proto . inet_service; "
                        f"flags timeout; timeout {ac.learned_timeout_sec}s; }}")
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
                matches.append(f"{src_v4}ip daddr @{appctl.set_name(a['id'], 4, 's')}")
            matches.append(f"{src_v4}ip daddr @{appctl.set_name(a['id'], 4)}")
            matches.append(f"{src_v4}ip saddr . ip daddr . meta l4proto . th dport @{appctl.set_name(a['id'], 4, 'c')}")
        if src_v6 is not None:
            if any(":" in x for x in a["ips"]):
                matches.append(f"{src_v6}ip6 daddr @{appctl.set_name(a['id'], 6, 's')}")
            matches.append(f"{src_v6}ip6 daddr @{appctl.set_name(a['id'], 6)}")
            matches.append(f"{src_v6}ip6 saddr . ip6 daddr . meta l4proto . th dport @{appctl.set_name(a['id'], 6, 'c')}")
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
    return {"sets": sets, "chains": [chain], "forward_pre": ['ct direction original jump app_control comment "fac:app:jump"'],
            "warnings": warnings}

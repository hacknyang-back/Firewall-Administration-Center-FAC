"""Compile a FacConfig into an nftables ruleset.

Design notes
------------
* FAC owns exactly one table: ``table inet fac``. Other tables (docker, libvirt,
  distro defaults) are never flushed. The script starts with the idiom
  ``table inet fac`` / ``delete table inet fac`` so the replacement is one atomic
  netlink transaction (see nft(8), "atomic rule replacement").
* Every generated rule carries ``comment "fac:<kind>:<id>"`` so that live
  counters from ``nft -j list ruleset`` can be mapped back to policies.
* Policies are first-match, top-down, inside the ``forward`` chain.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from ..models import AddressObject, FacConfig, NatRule, Policy, ServiceObject, _net

TABLE = "fac"
IPS_MARK = "0x00000001"
LOG_LIMIT = "limit rate 10/second burst 20 packets"


@dataclass
class CompiledRule:
    kind: str  # pol | nat | sys
    ref: int | str
    chain: str
    text: str


@dataclass
class CompileResult:
    script: str
    rules: list[CompiledRule] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class CompileError(ValueError):
    pass


def _q(name: str) -> str:
    return '"' + name.replace('"', "") + '"'


def _set(items: list[str]) -> str:
    # nft refuses a range from x to x, although it means just x (interface names are quoted, so none looks like one)
    items = list(dict.fromkeys(a if b and a == b else x for x in items for a, _, b in (x.partition("-"),)))
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def merged(nets: list[str]) -> list[str]:
    """Networks of one family for a named set: nft refuses elements that contain each other."""
    return [str(n[0]) if n.num_addresses == 1 else str(n)
            for n in ipaddress.collapse_addresses(ipaddress.ip_network(n, strict=False) for n in nets)]


class AddressResolver:
    def __init__(self, objects: list[AddressObject]):
        self.by_name = {o.name: o for o in objects}
        self._known: dict[tuple, tuple | None] = {}     # a large rule set names the same few objects again and again

    def expand(self, names: list[str], _depth: int = 0) -> tuple[list[str], list[str]] | None:
        """Return (ipv4_elems, ipv6_elems); None means 'any'."""
        key = tuple(names)
        if key not in self._known:
            self._known[key] = self._expand(names, _depth)
        r = self._known[key]
        return r and (list(r[0]), list(r[1]))

    def _expand(self, names: list[str], _depth: int) -> tuple[list[str], list[str]] | None:
        if _depth > 8:
            raise CompileError("address group nesting too deep")
        if "any" in names:
            return None
        v4: list[str] = []
        v6: list[str] = []
        for n in names:
            o = self.by_name.get(n)
            if o is None:
                try:  # a plain address or CIDR (NAT rules, QoS classes, application rules)
                    net = ipaddress.ip_network(_net(n))
                except ValueError:
                    raise CompileError(f"unknown address {n[:60]!r}")
                (v4 if net.version == 4 else v6).append(str(net))
                continue
            if o.type == "group":
                sub = self.expand(o.value, _depth + 1)
                if sub is None:
                    return None
                v4 += sub[0]
                v6 += sub[1]
                continue
            for val in o.value:
                if o.type == "range":
                    a, _, b = val.partition("-")
                    ver = ipaddress.ip_address(a.strip()).version
                    a, b = (str(ipaddress.ip_address(x.strip())) for x in (a, b))
                    (v4 if ver == 4 else v6).append(f"{a}-{b}")
                else:
                    net = ipaddress.ip_network(val, strict=False)
                    s = str(net.network_address) if net.num_addresses == 1 else str(net)
                    (v4 if net.version == 4 else v6).append(s)
        return v4, v6


def _zone_ifaces(cfg: FacConfig, zone: str) -> list[str] | None:
    if zone == "any":
        return None
    for z in cfg.zones:
        if z.name == zone:
            return z.interfaces
    raise CompileError(f"unknown zone {zone}")


def _service_matches(by: dict[str, ServiceObject], names: list[str]) -> list[str]:
    """Return a list of L4 match fragments (one rule per fragment). [''] = any. ``by``: the services by name."""
    if "any" in names:
        return [""]
    tcp: list[str] = []
    udp: list[str] = []
    frags: list[str] = []
    for n in names:
        s = by[n]
        if s.protocol == "any":
            if not s.ports:
                return [""]
            tcp += s.ports  # "any" with ports: TCP or UDP to these ports, not everything
            udp += s.ports
        elif s.protocol == "icmp":
            frags.append("meta l4proto icmp")
        elif s.protocol == "icmpv6":
            frags.append("meta l4proto ipv6-icmp")
        elif s.protocol == "tcp":
            tcp += s.ports or ["1-65535"]
        elif s.protocol == "udp":
            udp += s.ports or ["1-65535"]
    if tcp:
        frags.insert(0, f"tcp dport {_set(tcp)}")
    if udp:
        frags.insert(len(frags) if not tcp else 1, f"udp dport {_set(udp)}")
    return list(dict.fromkeys(frags))


def _verdict(p: Policy, cfg: FacConfig) -> str:
    if p.action == "accept":
        if p.ips:
            # Mark the connection; the "ips" chain (forward, priority filter+10)
            # queues *every* packet of marked connections to Suricata, including
            # replies that the established rule accepts early in this chain.
            return f"ct mark set ct mark or {IPS_MARK} accept"
        return "accept"
    if p.action == "reject":
        return "reject with icmpx admin-prohibited"
    return "drop"


def compile_policy(p: Policy, cfg: FacConfig, res: AddressResolver, services: dict[str, ServiceObject]) -> list[str]:
    if not p.enabled:
        return []
    base: list[str] = []
    inz = _zone_ifaces(cfg, p.src_zone)
    outz = _zone_ifaces(cfg, p.dst_zone)
    if inz is not None:
        if not inz:
            return []  # zone without interfaces never matches
        base.append(f"iifname {_set([_q(i) for i in inz])}")
    if outz is not None:
        if not outz:
            return []
        base.append(f"oifname {_set([_q(i) for i in outz])}")
    src = res.expand(p.src)
    dst = res.expand(p.dst)
    fams: list[tuple[str, list[str]]] = []
    for fam, idx in (("ip", 0), ("ip6", 1)):
        parts: list[str] = []
        ok = True
        for direction, exp in (("saddr", src), ("daddr", dst)):
            if exp is None:
                continue
            elems = exp[idx]
            if not elems:
                ok = False
                break
            parts.append(f"{fam} {direction} {_set(elems)}")
        if ok:
            fams.append((fam, parts))
    if src is None and dst is None:
        fams = [("", [])]
    rules: list[str] = []
    svc = _service_matches(services, p.service)
    verdict = _verdict(p, cfg)
    for fam, addr in fams:
        for frag in svc:
            if fam == "ip" and "ipv6-icmp" in frag:
                continue
            if fam == "ip6" and frag == "meta l4proto icmp":
                continue
            m = base + addr + ([frag] if frag else [])
            if p.log:
                # separate, rate-limited log rule: a "limit" in the verdict rule would
                # make packets above the limit skip the verdict.
                rules.append(" ".join(m + [LOG_LIMIT, f'log prefix "FAC:P{p.id}:{p.action[0].upper()} "',
                                           f'comment "fac:log:{p.id}"']))
            rules.append(" ".join(m + ["counter", verdict, f'comment "fac:pol:{p.id}"']))
    return rules


def _nat_addr(res: AddressResolver, name: str) -> str | None:
    exp = res.expand([name])
    if exp is None:
        return None
    if exp[1]:
        raise CompileError("IPv6 NAT is not supported by FAC yet")
    return _set(exp[0])


def compile_nat(n: NatRule, res: AddressResolver) -> tuple[str, str] | None:
    if not n.enabled:
        return None
    m: list[str] = ["meta nfproto ipv4"]
    if n.type == "dnat":
        if n.in_interface:
            m.append(f"iifname {_q(n.in_interface)}")
    elif n.out_interface:
        m.append(f"oifname {_q(n.out_interface)}")
    s = _nat_addr(res, n.src)
    d = _nat_addr(res, n.dst)
    if s:
        m.append(f"ip saddr {s}")
    if d:
        m.append(f"ip daddr {d}")
    if n.dport:
        lo, _, hi = n.dport.partition("-")
        if not 1 <= int(lo) <= int(hi or lo) <= 65535:
            raise CompileError(f"NAT rule {n.id}: {n.dport} is not a port or a range from low to high")
    if n.protocol != "any":
        m.append(f"meta l4proto {n.protocol}")
    elif n.dport:  # any protocol that has ports
        m.append("meta l4proto { tcp, udp }")
    if n.dport:
        m.append(f"th dport {_set([n.dport])}")
    if n.type == "masquerade":
        act = "masquerade"
        chain = "postrouting"
    elif n.type == "snat":
        act = f"snat ip to {n.to_address}"
        chain = "postrouting"
    else:
        tgt = n.to_address + (f":{n.to_port}" if n.to_port else "")
        act = f"dnat ip to {tgt}"
        chain = "prerouting"
    return chain, " ".join(m + ["counter", act, f'comment "fac:nat:{n.id}"'])


FRAGMENT_KEYS = ("sets", "chains", "input_pre", "input", "forward_pre", "forward_post", "prerouting",
                 "postrouting", "warnings")


def collect_fragments(cfg: FacConfig) -> dict:
    """Merge the outputs of every provider in ``compiler/fragments``."""
    import importlib
    import pkgutil

    from . import fragments as pkg
    merged: dict[str, list[str]] = {k: [] for k in FRAGMENT_KEYS}
    for m in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
        if m.name.startswith("_"):
            continue
        mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
        f = getattr(mod, "fragment", None)
        if not f:
            continue
        d = f(cfg) or {}
        for k in FRAGMENT_KEYS:
            merged[k] += list(d.get(k, []))
    return merged


def trusted_ifaces(cfg: FacConfig) -> list[str]:
    """Interfaces that count as trusted management access: the chosen management zone, else every
    zone with the role mgmt or lan (never wan, dmz or guest)."""
    if cfg.settings.mgmt_zone != "any":
        return _zone_ifaces(cfg, cfg.settings.mgmt_zone) or []
    return [i for z in cfg.zones if z.role in ("mgmt", "lan") for i in z.interfaces]


def _mgmt_scope(cfg: FacConfig) -> tuple[bool, list[str]]:
    """(negated, interfaces) of the management-port rule."""
    wan = [i for z in cfg.zones if z.role == "wan" for i in z.interfaces]
    if cfg.settings.mgmt_zone == "any" and wan:
        return True, wan
    # no known WAN: "everything except the WAN" would mean everything, so name the trusted side instead
    return False, trusted_ifaces(cfg)


def mgmt_access(cfg: FacConfig, iface: str, port: int) -> bool:
    """Would the compiled input chain accept a *new* connection to this management port from ``iface``?"""
    negated, ifs = _mgmt_scope(cfg)
    return port in cfg.settings.allow_mgmt_ports and (iface in ifs) != negated


def compile_lockdown(cfg: FacConfig | None) -> str:
    """Ruleset used while the confirmed one is not (yet) loaded: nothing is forwarded and only trusted
    management interfaces reach the management ports. Same table as the real ruleset, so loading the
    confirmed configuration replaces it. ``None`` = fixed minimum (deploy/fallback-min.nft), console only."""
    inp = ['ct state established,related accept', 'iifname "lo" accept', 'meta l4proto ipv6-icmp accept',
           'udp sport 67 udp dport 68 accept', 'udp sport 547 udp dport 546 accept']
    if cfg is not None and (ifs := trusted_ifaces(cfg)):
        iif = f"iifname {_set([_q(i) for i in ifs])}"
        inp.append(f"{iif} udp dport 67 accept")
        if cfg.settings.allow_mgmt_ports:
            inp.append(f"{iif} tcp dport {_set([str(p) for p in cfg.settings.allow_mgmt_ports])} counter accept "
                       'comment "fac:sys:mgmt"')
    nl = "\n\t\t"
    return (f"""# HackNyang FAC lockdown: the confirmed ruleset is not loaded. Generated - do not edit by hand.
# Console recovery: nft delete table inet {TABLE}   (this host then routes WITHOUT any FAC filter)
table inet {TABLE}
delete table inet {TABLE}
table inet {TABLE} {{
\tchain input {{
\t\ttype filter hook input priority filter; policy drop;
\t\t{nl.join(inp)}
\t\tcounter drop comment "fac:sys:lockdown"
\t}}
\tchain forward {{
\t\ttype filter hook forward priority filter; policy drop;
\t\tcounter drop comment "fac:sys:lockdown"
\t}}
\tchain output {{
\t\ttype filter hook output priority filter; policy accept;
\t}}
}}
""")


def for_target(script: str, target: str) -> str:
    """The Practice Lab and the host write to the same kernel log: the Lab signs its lines
    (``FAC:P90:D LAB IN=...``), so nobody takes a practice attack for a real one."""
    return re.sub(r'(log prefix "FAC:\w+:[ADR]) "', r'\1 LAB "', script) if target == "lab" else script


def compile_config(cfg: FacConfig) -> CompileResult:
    res = AddressResolver(cfg.addresses)
    out = CompileResult(script="")
    st = cfg.settings

    fwd: list[str] = []
    services = {s.name: s for s in cfg.services}
    for p in cfg.policies:
        rules = compile_policy(p, cfg, res, services)
        for r in rules:
            fwd.append(r)
            out.rules.append(CompiledRule("log" if '"fac:log:' in r else "pol", p.id, "forward", r))
        if p.enabled and p.schedule:
            out.warnings.append(f"policy {p.id} ({p.name}): a schedule is not supported for policies, the policy is always active")
        if p.enabled and not rules:
            out.warnings.append(f"policy {p.id} ({p.name}) compiles to no rule (empty zone or family mismatch)")

    pre: list[str] = []
    post: list[str] = []
    for n in cfg.nat:
        r = compile_nat(n, res)
        if r is None:
            continue
        unused = [k for k in (("out_interface",) if n.type == "dnat" else ("in_interface", "to_port")) if getattr(n, k)]
        if unused:
            out.warnings.append(f"NAT rule {n.id} ({n.name}): {' and '.join(unused)} has no meaning for {n.type} and is not used")
        (pre if r[0] == "prerouting" else post).append(r[1])
        out.rules.append(CompiledRule("nat", n.id, r[0], r[1]))

    # DNAT'ed traffic still has to pass a forward policy; warn if none could match.
    if any(n.type == "dnat" and n.enabled for n in cfg.nat) and not cfg.policies:
        out.warnings.append("DNAT rules exist but no forward policy accepts the translated traffic")

    inp = [
        'ct state established,related counter accept comment "fac:sys:in-est"',
        'ct state invalid counter drop comment "fac:sys:in-invalid"',
        'iifname "lo" accept comment "fac:sys:lo"',
        "meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded } counter accept comment \"fac:sys:icmp\"",
        "meta l4proto ipv6-icmp counter accept comment \"fac:sys:icmpv6\"",
    ]
    if st.allow_mgmt_ports:
        ports = _set([str(p) for p in st.allow_mgmt_ports])
        negated, ifs = _mgmt_scope(cfg)
        if ifs:
            op = "!= " if negated else ""
            inp.append(f'iifname {op}{_set([_q(i) for i in ifs])} tcp dport {ports} counter accept comment "fac:sys:mgmt"')
        else:
            out.warnings.append("no WAN, LAN or management interface is assigned: the management ports stay closed on every interface")
        if negated:
            out.warnings.append("management ports are reachable from every non-WAN interface; set settings.mgmt_zone to restrict further")
    lan_ifs = [i for z in cfg.zones if z.role in ("lan", "dmz", "guest", "mgmt") for i in z.interfaces]
    if lan_ifs:
        inp.append(f'iifname {_set([_q(i) for i in lan_ifs])} meta l4proto {{ tcp, udp }} th dport {{ 53, 67 }} counter accept comment "fac:sys:dns-dhcp"')
    if cfg.wireguard.enabled:
        inp.append(f'udp dport {cfg.wireguard.listen_port} counter accept comment "fac:sys:wireguard"')
    if st.log_denied:
        inp.append(f'{LOG_LIMIT} log prefix "FAC:IN:D " comment "fac:log:in-default"')
    inp.append('counter drop comment "fac:sys:in-default"')

    fwd_head = [
        'ct state established,related counter accept comment "fac:sys:est"',
        'ct state invalid counter drop comment "fac:sys:invalid"',
        # conntrack also calls a packet from the middle of an unknown TCP connection "new". A connection starts
        # with a SYN: one that was closed here (session killed, client quarantined, reboot) has to start again.
        'ct state new tcp flags & (fin | syn | rst | ack) != syn counter drop comment "fac:sys:no-syn"',
    ]
    fwd_tail = []
    if st.default_forward_policy == "drop":
        if st.log_denied:
            fwd_tail.append(f'{LOG_LIMIT} log prefix "FAC:FWD:D " comment "fac:log:fwd-default"')
        fwd_tail.append('counter drop comment "fac:sys:fwd-default"')
    else:
        fwd_tail.append('counter accept comment "fac:sys:fwd-default"')

    # The NFQUEUE "ips" chain (forward, priority filter + 10) and its capability
    # check live in compiler/fragments/ips.py (security engine).
    if cfg.wireguard.enabled and not any(cfg.wireguard.interface in z.interfaces for z in cfg.zones):
        out.warnings.append(f"WireGuard interface {cfg.wireguard.interface} is in no zone; VPN traffic will hit the default drop")

    fr = collect_fragments(cfg)
    out.warnings += fr["warnings"]

    def chain(name: str, hook: str, prio: str, policy: str, body: list[str], ctype: str = "filter") -> str:
        lines = [f"\tchain {name} {{", f"\t\ttype {ctype} hook {hook} priority {prio}; policy {policy};"]
        lines += [f"\t\t{r}" for r in body]
        lines.append("\t}")
        return "\n".join(lines)

    parts = [
        "#!/usr/sbin/nft -f",
        "# Generated by HackNyang FAC - do not edit by hand",
        f"table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        *[f"\t{x}" for x in fr["sets"]],
        chain("input", "input", "filter", "drop", fr["input_pre"] + inp[:-1] + fr["input"] + inp[-1:]),
        chain("forward", "forward", "filter", "drop",
              fr["forward_pre"] + fwd_head + fwd + fr["forward_post"] + fwd_tail),
        chain("output", "output", "filter", "accept", []),
        chain("prerouting", "prerouting", "dstnat", "accept", fr["prerouting"] + pre, "nat"),
        chain("postrouting", "postrouting", "srcnat", "accept", fr["postrouting"] + post, "nat"),
        *[f"\t{x}" for x in fr["chains"]],
        "}",
        "",
    ]
    out.script = "\n".join(parts)
    return out

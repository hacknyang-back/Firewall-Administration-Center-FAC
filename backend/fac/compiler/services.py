"""Generators for the supporting engines: tc (QoS), dnsmasq (DNS filter),
WireGuard and Suricata. Each returns plain text/argv so it can be reviewed in
the GUI ("show me the CLI") before it is applied. All functions are pure; the
engines (``engine/qos.py``, ``engine/dnsfilter.py``, ``engine/vpn.py``) feed in
detected kernel capabilities and file paths.

References
* tc-htb(8)  https://man7.org/linux/man-pages/man8/tc-htb.8.html
* tc-u32(8)  https://man7.org/linux/man-pages/man8/tc-u32.8.html
* tc-flower(8) https://man7.org/linux/man-pages/man8/tc-flower.8.html
* tc-mirred(8) / IFB https://man7.org/linux/man-pages/man8/tc-mirred.8.html
* dnsmasq(8) https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html
* wg(8)      https://man7.org/linux/man-pages/man8/wg.8.html
"""
from __future__ import annotations

import ipaddress

from ..models import FacConfig

# ------------------------------------------------------------------ QoS / tc

DEFAULT_MINOR = "99"   # tc minor ids are hexadecimal: "1:99" is 0x99 (ENGINE_RESEARCH F-20)
IDEAL_CAPS = {"qdisc:htb": True, "qdisc:fq_codel": True, "qdisc:sfq": True, "qdisc:pfifo": True,
              "filter:flower": True, "filter:u32": True, "ifb": True, "qdisc:ingress": True, "action:mirred": True}


def qos_classid(index: int) -> str:
    """Class i (0-based) -> "1:a", "1:b", ... (decimal 10+i written in hex, as v0.1)."""
    return f"1:{10 + index:x}"


def ifb_name(dev: str) -> str:
    return ("ifb" + dev)[:15]


def choose_leaf(cfg: FacConfig, caps: dict | None) -> tuple[str, list[str]]:
    """Leaf qdisc per class: fq_codel -> sfq -> pfifo (first one the kernel has)."""
    caps = IDEAL_CAPS if caps is None else caps
    order = ["fq_codel", "sfq", "pfifo"]
    want = cfg.qos.leaf_qdisc
    notes: list[str] = []
    if want != "auto":
        if caps.get(f"qdisc:{want}"):
            return want, notes
        notes.append(f"leaf qdisc {want} is not available in this kernel; falling back")
        order = order[order.index(want) + 1:] if want in order else order
    for q in order:
        if caps.get(f"qdisc:{q}"):
            if q != "fq_codel" and want == "auto":
                notes.append(f"fq_codel is not available; using {q} as leaf qdisc")
            return q, notes
    return "pfifo", notes + ["no tested leaf qdisc available; trying pfifo"]


def choose_classifier(caps: dict | None) -> str | None:
    caps = IDEAL_CAPS if caps is None else caps
    if caps.get("filter:flower"):
        return "flower"
    if caps.get("filter:u32"):
        return "u32"
    return None


def _mbit(v: float) -> str:
    return f"{v:g}mbit"


def _quantum(rate_mbit: float) -> str:
    # tc-htb: quantum should be >= MTU; avoid the "quantum ... is big" warning (F-19)
    return str(int(max(1514, min(rate_mbit * 1e6 / 8 / 10, 200000))))


def _class_ports(cfg: FacConfig, c) -> list[tuple[str, str]]:
    svcs = {s.name: s for s in cfg.services}
    out = []
    for sname in c.match_service:
        s = svcs.get(sname)
        if not s or s.protocol not in ("tcp", "udp", "any"):
            continue
        for p in s.ports or []:
            out += [(proto, p) for proto in (("tcp", "udp") if s.protocol == "any" else (s.protocol,))]
    return out


def _class_nets(cfg: FacConfig, c) -> list[str]:
    from .nft import AddressResolver  # local import: nft imports nothing from here
    if not c.match_address:
        return []
    exp = AddressResolver(cfg.addresses).expand(c.match_address)
    if exp is None:
        return []
    out = []
    for e in exp[0] + exp[1]:
        if "-" in e:
            continue  # ranges are classified by nft only
        out.append(str(ipaddress.ip_network(e, strict=False)))
    return out


_DSCP_VAL = {"cs0": 0, "cs1": 8, "cs2": 16, "cs3": 24, "cs4": 32, "cs5": 40, "cs6": 48, "cs7": 56, "af11": 10,
             "af12": 12, "af13": 14, "af21": 18, "af22": 20, "af23": 22, "af31": 26, "af32": 28, "af33": 30,
             "af41": 34, "af42": 36, "af43": 38, "ef": 46, "le": 1}


def _filters(dev: str, parent: str, classid: str, ports, nets, dscp, classifier: str | None,
             direction: str) -> tuple[list[list[str]], list[str]]:
    """tc filters for one class. direction 'egress' matches dst (client->server
    on the uplink) *and* src ports so both directions of a service are caught;
    'ingress' (IFB) does the same. Returns (cmds, notes)."""
    cmds: list[list[str]] = []
    notes: list[str] = []
    if classifier is None:
        return cmds, ["no tc classifier available; egress relies on nft 'meta priority'"]
    base = ["tc", "filter", "add", "dev", dev, "parent", parent]
    for proto, port in ports:
        for fam, prio in (("ip", "1"), ("ipv6", "2")):
            for side in ("dst_port", "src_port"):
                if classifier == "flower":
                    cmds.append(base + ["protocol", fam, "prio", prio, "flower", "ip_proto", proto, side, port,
                                        "classid", classid])
                else:
                    if "-" in port:
                        notes.append(f"u32 cannot match port range {port}; handled by nft only")
                        break
                    num = "6" if proto == "tcp" else "17"
                    pf = "ip" if fam == "ip" else "ip6"
                    cmds.append(base + ["protocol", fam, "prio", prio, "u32", "match", pf, "protocol", num, "0xff",
                                        "match", pf, "dport" if side == "dst_port" else "sport", port, "0xffff",
                                        "flowid", classid])
    for net in nets:
        n = ipaddress.ip_network(net)
        fam, prio = ("ip", "3") if n.version == 4 else ("ipv6", "5")    # one priority holds one protocol (tc refuses a second one)
        for side in ("dst", "src"):
            if classifier == "flower":
                cmds.append(base + ["protocol", fam, "prio", prio, "flower", f"{side}_ip", net, "classid", classid])
            else:
                pf = "ip" if n.version == 4 else "ip6"
                cmds.append(base + ["protocol", fam, "prio", prio, "u32", "match", pf, side, net, "flowid", classid])
    if dscp:
        tos = _DSCP_VAL[dscp] << 2
        for fam, prio, match in (("ip", "4", ["ip", "tos"]), ("ipv6", "6", ["ip6", "priority"])):
            if classifier == "flower":
                cmds.append(base + ["protocol", fam, "prio", prio, "flower", "ip_tos", f"{tos:#x}/0xfc", "classid", classid])
            else:
                cmds.append(base + ["protocol", fam, "prio", prio, "u32", "match", *match, f"{tos:#x}", "0xfc", "flowid", classid])
    return cmds, notes


def _htb_tree(cfg: FacConfig, dev: str, total: float, leaf: str, classifier, direction: str):
    q = cfg.qos
    cmds: list[list[str]] = [
        ["tc", "qdisc", "add", "dev", dev, "root", "handle", "1:", "htb", "default", DEFAULT_MINOR],
        ["tc", "class", "add", "dev", dev, "parent", "1:", "classid", "1:1", "htb", "rate", _mbit(total),
         "ceil", _mbit(total), "quantum", _quantum(total)],
    ]
    notes: list[str] = []
    leaf_args = ["limit", "1000"] if leaf == "pfifo" else (["perturb", "10"] if leaf == "sfq" else [])
    for i, c in enumerate(q.classes):
        cid = qos_classid(i)
        rate = min(c.rate_mbit, total)
        ceil = min(c.ceil_mbit or total, total)
        cmds.append(["tc", "class", "add", "dev", dev, "parent", "1:1", "classid", cid, "htb", "rate", _mbit(rate),
                     "ceil", _mbit(ceil), "prio", str(c.priority), "quantum", _quantum(rate)])
        cmds.append(["tc", "qdisc", "add", "dev", dev, "parent", cid, "handle", f"{10 + i:x}:", leaf, *leaf_args])
        f, n = _filters(dev, "1:", cid, _class_ports(cfg, c), _class_nets(cfg, c), c.match_dscp, classifier,
                        direction)
        cmds += f
        notes += n
    drate = min(q.default_rate_mbit, total)
    cmds.append(["tc", "class", "add", "dev", dev, "parent", "1:1", "classid", f"1:{DEFAULT_MINOR}", "htb", "rate",
                 _mbit(drate), "ceil", _mbit(total), "prio", "7", "quantum", _quantum(drate)])
    cmds.append(["tc", "qdisc", "add", "dev", dev, "parent", f"1:{DEFAULT_MINOR}", "handle", f"{DEFAULT_MINOR}:",
                 leaf, *leaf_args])
    return cmds, notes


def tc_plan(cfg: FacConfig, caps: dict | None = None) -> dict:
    """Full QoS plan: {"cleanup": [...], "commands": [...], "leaf", "classifier", "notes", "ifb"}.
    ``caps`` None = a stock Ubuntu kernel (fq_codel + flower). Cleanup commands may
    fail harmlessly when nothing is installed (F-16)."""
    q = cfg.qos
    dev = q.interface
    ifb = ifb_name(dev)
    cleanup = [["tc", "qdisc", "del", "dev", dev, "root"], ["tc", "qdisc", "del", "dev", dev, "ingress"],
               ["ip", "link", "del", "dev", ifb]]
    leaf, notes = choose_leaf(cfg, caps)
    classifier = choose_classifier(caps)
    if not q.enabled:
        return {"cleanup": cleanup, "commands": [], "leaf": None, "classifier": None, "notes": [], "ifb": None}
    cmds, n = _htb_tree(cfg, dev, q.bandwidth_mbit, leaf, classifier, "egress")
    notes += n
    use_ifb = None
    if q.ingress_enabled:
        use_ifb = ifb
        cmds += [["ip", "link", "add", ifb, "type", "ifb"], ["ip", "link", "set", "dev", ifb, "up"],
                 ["tc", "qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"],
                 ["tc", "filter", "add", "dev", dev, "parent", "ffff:", "protocol", "all", "prio", "10", "u32",
                  "match", "u32", "0", "0", "action", "mirred", "egress", "redirect", "dev", ifb]]
        icmds, n = _htb_tree(cfg, ifb, q.ingress_mbit or q.bandwidth_mbit, leaf,
                             classifier or "u32", "ingress")
        cmds += icmds
        notes += n
    return {"cleanup": cleanup, "commands": cmds, "leaf": leaf, "classifier": classifier or "nft-only",
            "notes": list(dict.fromkeys(notes)), "ifb": use_ifb}


def tc_commands(cfg: FacConfig, caps: dict | None = None) -> list[list[str]]:
    """Preview list (v0.1 API): root delete + the HTB tree (see ``tc_plan``)."""
    p = tc_plan(cfg, caps)
    return [p["cleanup"][0]] + p["commands"]


# ------------------------------------------------------------------ DNS filter

def dns_listen_interfaces(cfg: FacConfig) -> list[str]:
    """Interfaces of the zones the DNS filter serves (default: lan/dmz/guest/mgmt roles)."""
    d = cfg.dns_filter
    if d.zones:
        return [i for z in cfg.zones if z.name in d.zones for i in z.interfaces]
    return [i for z in cfg.zones if z.role in ("lan", "dmz", "guest", "mgmt") for i in z.interfaces]


def _appctl_lines(cfg: FacConfig) -> list[str]:
    """Contract with the security engine: extra dnsmasq lines (nftset=...) for App Control."""
    try:
        from ..engine import appctl  # type: ignore
        fn = getattr(appctl, "dnsmasq_nftset_lines", None)
        if not appctl.dnsmasq_nftset_supported():
            return []  # dnsmasq built without nftset: DNS learning off, IP/SNI layers still apply
        return [str(x) for x in (fn(cfg) or [])] if fn else []
    except Exception:
        return []


def blocklist_lines(domains: list[str], mode: str = "nxdomain") -> list[str]:
    """``address=/d/`` = NXDOMAIN for d and every sub-domain; ``address=/d/#`` = 0.0.0.0 / ::."""
    suffix = "#" if mode == "null" else ""
    return [f"address=/{d}/{suffix}" for d in domains]


def dnsmasq_conf(cfg: FacConfig, *, upstream: list[str] | None = None, interfaces: list[str] | None = None,
                 log_path: str = "/var/log/fac/dnsmasq.log", pid_path: str | None = None,
                 blocklist_path: str | None = None, addn_hosts: str | None = None,
                 cnames: list[str] | None = None) -> str:
    d = cfg.dns_filter
    lines = ["# Generated by HackNyang FAC - do not edit by hand", "no-resolv", "no-hosts", "domain-needed",
             "bogus-priv", f"cache-size={d.cache_size}", "bind-dynamic"]
    if pid_path:
        lines.append(f"pid-file={pid_path}")
    if d.log_queries:
        lines += ["log-queries=extra", f"log-facility={log_path}"]
    lines += [f"server={u}" for u in (upstream if upstream is not None else d.upstream)]
    ifs = dns_listen_interfaces(cfg) if interfaces is None else interfaces
    lines += [f"interface={i}" for i in ifs]
    lines += [f"no-dhcp-interface={i}" for i in ifs]
    if d.enabled:
        allowed = set(d.allowed_domains)
        # allowlist: a more specific --server beats a broader --address (dnsmasq(8))
        lines += [f"server=/{a}/#" for a in d.allowed_domains]
        if blocklist_path:
            lines.append(f"conf-file={blocklist_path}")
        else:
            lines += blocklist_lines([x for x in d.blocked_domains if x not in allowed], d.block_mode)
        if addn_hosts:
            lines.append(f"addn-hosts={addn_hosts}")
        lines += [f"cname={c}" for c in (cnames or [])]
    extra = _appctl_lines(cfg)
    if extra:
        lines.append("# App Control (fac.engine.appctl)")
        lines += extra
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ WireGuard

def wireguard_conf(cfg: FacConfig, private_key: str | None = None, psk_paths: dict | None = None) -> str:
    """``wg setconf`` format (no Address/DNS: those are wg-quick keys, F-26)."""
    w = cfg.wireguard
    key = private_key or w.private_key or "<generated by FAC on apply: wg genkey>"
    lines = ["[Interface]", f"# {w.interface} - generated by HackNyang FAC", f"ListenPort = {w.listen_port}",
             f"PrivateKey = {key}"]
    for p in w.peers:
        if not p.enabled:
            continue
        lines += ["", "[Peer]", f"# {p.name}", f"PublicKey = {p.public_key}", f"AllowedIPs = {', '.join(p.allowed_ips)}"]
        if p.endpoint:
            lines.append(f"Endpoint = {p.endpoint}")
        if p.keepalive:
            lines.append(f"PersistentKeepalive = {p.keepalive}")
    return "\n".join(lines) + "\n"


def wireguard_commands(cfg: FacConfig, conf_path: str) -> list[list[str]]:
    w = cfg.wireguard
    return [
        ["ip", "link", "add", w.interface, "type", "wireguard"],
        ["wg", "setconf", w.interface, conf_path],
        ["ip", "address", "replace", w.address, "dev", w.interface],
        ["ip", "link", "set", "dev", w.interface, "mtu", str(w.mtu)],
        ["ip", "link", "set", w.interface, "up"],
    ]


def wireguard_client_conf(cfg: FacConfig, peer_name: str, server_public_key: str,
                          client_private_key: str | None = None, endpoint: str | None = None,
                          lan_networks: list[str] | None = None) -> str:
    """wg-quick(8) style client configuration for a road-warrior peer."""
    w = cfg.wireguard
    p = next(x for x in w.peers if x.name == peer_name)
    net = ipaddress.ip_interface(w.address).network
    routes = list(w.client_allowed_ips)
    if not routes:
        routes = [str(net)] + list(lan_networks or [])
        for z in cfg.zones:
            if z.role in ("lan", "dmz"):
                for i in cfg.interfaces:
                    if i.name in z.interfaces:
                        routes += [str(ipaddress.ip_interface(a).network) for a in i.addresses]
    host = endpoint or (f"{w.endpoint_host}:{w.listen_port}" if w.endpoint_host else f"<firewall-public-ip>:{w.listen_port}")
    lines = ["[Interface]", f"# {p.name} - generated by HackNyang FAC",
             f"PrivateKey = {client_private_key or '<the private key generated for this peer>'}",
             f"Address = {', '.join(p.allowed_ips)}"]
    if w.client_dns:
        lines.append(f"DNS = {w.client_dns}")
    lines += ["", "[Peer]", f"PublicKey = {server_public_key}", f"Endpoint = {host}",
              f"AllowedIPs = {', '.join(dict.fromkeys(routes))}", "PersistentKeepalive = 25"]
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------------ Suricata (IPS)

def suricata_nfq_snippet(cfg: FacConfig) -> str:
    q = cfg.settings.ips_queue
    return (
        "# /etc/suricata/suricata.yaml excerpt for FAC inline IPS\n"
        "nfq:\n"
        "  mode: accept\n"
        f"  fail-open: {'yes' if cfg.settings.ips_fail_open else 'no'}\n"
        "exception-policy: ignore      # Suricata 7 default 'auto' drops flows on internal errors\n"
        "stream:\n"
        "  midstream: true             # keep existing flows alive across Suricata restarts\n"
        "# start: suricata -c /etc/suricata/suricata.yaml -q " + str(q) + "\n"
        "# FAC policies with 'IPS' enabled send traffic to NFQUEUE " + str(q) +
        (" with 'bypass' (traffic passes if Suricata is not running)\n" if cfg.settings.ips_fail_open else "\n")
    )

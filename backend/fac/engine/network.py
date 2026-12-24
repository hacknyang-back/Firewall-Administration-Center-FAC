"""Interface (VLAN, address, MTU, up/down) and static-route management via iproute2,
with *diff-based* apply, validation, snapshot/restore and post-apply verification.

Ownership rules (what FAC changes, nothing else):

* Interfaces listed in ``cfg.interfaces``. ``addresses`` non-empty means "exactly
  these addresses" (missing ones are added, others removed); an empty list
  means "do not manage addresses" (only MTU / up-down / VLAN).
* VLAN sub-interfaces created by FAC carry the link alias ``fac:vlan`` so they
  can be removed again when they disappear from the config.
* Static routes are tagged with routing protocol ``250`` ("fac") so they can be
  listed and replaced without touching DHCP/kernel/other routes
  (ip-route(8) ``protocol RTPROTO``). WireGuard peer routes use ``251``.

Pure functions (``diff``, ``validate_against``, ``parse_*``) take a *state*
dict (from ``read_state``) so they are unit-testable without a kernel.

References: ip-address(8), ip-link(8), ip-route(8)
https://man7.org/linux/man-pages/man8/ip-address.8.html
https://man7.org/linux/man-pages/man8/ip-link.8.html
https://man7.org/linux/man-pages/man8/ip-route.8.html
"""
from __future__ import annotations

import ipaddress
import json
import os
import shlex
import threading
import time

from ..models import FacConfig
from . import runner

FAC_RTPROTO = "250"
VPN_RTPROTO = "251"
VLAN_ALIAS = "fac:vlan"
OTHER_ENGINE_PREFIXES = ("wg", "ifb", "fac-ifb")  # interfaces owned by the VPN / QoS engines


# ---------------------------------------------------------------- legacy preview

def plan(cfg: FacConfig) -> list[list[str]]:
    """Full (non-diff) command list for preview ("show me the CLI")."""
    cmds: list[list[str]] = []
    for i in cfg.interfaces:
        if i.vlan_parent:
            cmds.append(["ip", "link", "add", "link", i.vlan_parent, "name", i.name, "type", "vlan", "id",
                         str(i.vlan_id)])
        if i.mtu:
            cmds.append(["ip", "link", "set", "dev", i.name, "mtu", str(i.mtu)])
        for a in i.addresses:
            cmds.append(["ip", "address", "replace", a, "dev", i.name])
        cmds.append(["ip", "link", "set", "dev", i.name, "up" if i.enabled else "down"])
    cmds.append(["ip", "route", "flush", "proto", FAC_RTPROTO])
    for r in cfg.routes:
        if r.enabled:
            cmds.append(route_cmd("replace", r.destination, r.gateway, r.interface, r.metric))
    return cmds


def route_cmd(verb: str, dst: str, gw: str | None, dev: str | None, metric: int | None,
              proto: str = FAC_RTPROTO) -> list[str]:
    c = ["ip", "route", verb, dst]
    if gw:
        c += ["via", gw]
    if dev:
        c += ["dev", dev]
    if metric is not None:
        c += ["metric", str(metric)]
    return c + ["proto", proto]


# ---------------------------------------------------------------- state readers

def parse_links(addr_json: list) -> dict:
    """``ip -j -d addr show`` -> {ifname: {addresses, mtu, up, kind, vlan_id, parent, alias}}."""
    out: dict = {}
    for l in addr_json or []:
        li = l.get("linkinfo") or {}
        info = li.get("info_data") or {}
        name = l.get("ifname")
        addrs = [f"{a['local']}/{a['prefixlen']}" for a in l.get("addr_info", [])
                 if a.get("family") in ("inet", "inet6") and a.get("scope") != "link" and "local" in a]
        out[name] = {
            "name": name,
            "addresses": addrs,
            "mtu": l.get("mtu"),
            "up": "UP" in (l.get("flags") or []),
            "oper": l.get("operstate"),
            "kind": li.get("info_kind"),
            "vlan_id": info.get("id") if li.get("info_kind") == "vlan" else None,
            "parent": l.get("link"),
            "alias": l.get("ifalias"),
        }
    return out


def parse_routes(route_json: list) -> list[dict]:
    out = []
    for r in route_json or []:
        dst = r.get("dst", "")
        if dst == "default":
            dst = "0.0.0.0/0"
        elif "/" not in dst and dst:
            dst = dst + ("/128" if ":" in dst else "/32")
        out.append({"destination": str(ipaddress.ip_network(dst, strict=False)) if dst else dst,
                    "gateway": r.get("gateway"), "interface": r.get("dev"), "metric": r.get("metric", 0)})
    return out


def read_state(ns: str | None) -> dict:
    a = runner.run(["ip", "-j", "-d", "addr", "show"], ns=ns, record=False)
    r = runner.run(["ip", "-j", "route", "show", "proto", FAC_RTPROTO], ns=ns, record=False)
    m = runner.run(["ip", "-j", "route", "show", "table", "main"], ns=ns, record=False)
    try:
        links = parse_links(json.loads(a.stdout or "[]"))
    except ValueError:
        links = {}
    try:
        routes = parse_routes(json.loads(r.stdout or "[]"))
    except ValueError:
        routes = []
    try:
        main = json.loads(m.stdout or "[]")
    except ValueError:
        main = []
    err = next((x.stderr.strip() or f"{' '.join(x.argv)} exited {x.rc}" for x in (a, r, m) if not x.ok), None)
    return {"links": links, "routes": routes, "main": main, "time": time.time(), "error": err}


# ---------------------------------------------------------------- capabilities

_CAPS: dict = {}
_CAPS_LOCK = threading.Lock()


def wireguard_go_bin() -> str | None:
    """Ubuntu 22.04's wireguard-go package installs the binary as ``wireguard``."""
    return next((b for b in ("wireguard-go", "wireguard") if runner.which(b)), None)


def kernel_caps(refresh: bool = False) -> dict:
    """Probe kernel features once (in a throw-away network namespace so nothing
    on the host changes). Modules are kernel-wide, so the answer holds for
    every namespace. Keys: vlan, wireguard, ifb, qdisc:<kind>, filter:<kind>,
    action:mirred."""
    with _CAPS_LOCK:
        if _CAPS and not refresh and time.time() - _CAPS.get("_time", 0) < 3600:
            return dict(_CAPS)
        ns = f"facprobe-{os.getpid()}"
        caps: dict = {"_time": time.time()}
        if runner.run(["ip", "netns", "add", ns], record=False).ok:
            try:
                def ok(argv):
                    return runner.run(argv, ns=ns, record=False).ok
                ok(["ip", "link", "add", "p0", "type", "veth", "peer", "name", "p1"])
                ok(["ip", "link", "set", "p0", "up"])
                caps["vlan"] = ok(["ip", "link", "add", "link", "p0", "name", "p0.9", "type", "vlan", "id", "9"])
                caps["wireguard"] = ok(["ip", "link", "add", "wgprobe", "type", "wireguard"])
                caps["ifb"] = ok(["ip", "link", "add", "ifbprobe", "type", "ifb"])
                for q in ("fq_codel", "sfq", "cake", "pfifo", "tbf"):
                    args = ["rate", "1mbit", "burst", "10k", "latency", "50ms"] if q == "tbf" else []
                    caps[f"qdisc:{q}"] = ok(["tc", "qdisc", "add", "dev", "p0", "root", q, *args])
                    ok(["tc", "qdisc", "del", "dev", "p0", "root"])
                caps["qdisc:htb"] = ok(["tc", "qdisc", "add", "dev", "p0", "root", "handle", "1:", "htb"])
                for f, args in (("flower", ["ip_proto", "tcp", "dst_port", "80"]),
                                ("u32", ["match", "ip", "dport", "80", "0xffff"])):
                    caps[f"filter:{f}"] = ok(["tc", "filter", "add", "dev", "p0", "parent", "1:", "protocol", "ip",
                                              "prio", "1" if f == "flower" else "2", f, *args, "flowid", "1:1"])
                caps["qdisc:ingress"] = ok(["tc", "qdisc", "add", "dev", "p1", "handle", "ffff:", "ingress"])
                caps["action:mirred"] = bool(caps.get("ifb")) and ok(
                    ["tc", "filter", "add", "dev", "p1", "parent", "ffff:", "protocol", "all", "u32", "match", "u32",
                     "0", "0", "action", "mirred", "egress", "redirect", "dev", "ifbprobe"])
            finally:
                runner.run(["ip", "netns", "del", ns], record=False)
        caps["wireguard_go"] = bool(wireguard_go_bin())
        caps["wg_tool"] = bool(runner.which("wg"))
        caps["dnsmasq"] = bool(runner.which("dnsmasq"))
        _CAPS.clear()
        _CAPS.update(caps)
        return dict(caps)


# ---------------------------------------------------------------- validation

def _connected(state: dict, cfg: FacConfig) -> list[tuple[str, ipaddress._BaseNetwork]]:
    """(ifname, network) pairs that will be connected after apply."""
    managed = {i.name: i for i in cfg.interfaces}
    out = []
    for name, l in state["links"].items():
        if name in managed and managed[name].addresses:
            continue
        for a in l["addresses"]:
            out.append((name, ipaddress.ip_interface(a).network))
    for i in cfg.interfaces:
        if i.enabled:
            for a in i.addresses:
                out.append((i.name, ipaddress.ip_interface(a).network))
    return out


def removed_addresses(cfg: FacConfig, state: dict) -> list[tuple[str, str]]:
    out = []
    for i in cfg.interfaces:
        cur = state["links"].get(i.name)
        if not cur:
            continue
        if not i.enabled:
            out += [(i.name, a) for a in cur["addresses"]]
        elif i.addresses:
            want = {_norm_if(a) for a in i.addresses}
            out += [(i.name, a) for a in cur["addresses"] if _norm_if(a) not in want]
    return out


def _norm_if(a: str) -> str:
    return str(ipaddress.ip_interface(a))


def validate_against(cfg: FacConfig, state: dict, caps: dict | None = None, mgmt_ips: list[str] | None = None,
                     confirm_timeout: int | None = None) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    links = state["links"]
    names = [i.name for i in cfg.interfaces]
    for n in {x for x in names if names.count(x) > 1}:
        errors.append(f"interface {n} is listed twice")
    for i in cfg.interfaces:
        if i.vlan_parent:
            if i.vlan_parent not in links and i.vlan_parent not in names:
                errors.append(f"{i.name}: VLAN parent {i.vlan_parent} does not exist")
            ex = links.get(i.name)
            if ex and ex.get("kind") == "vlan" and (ex.get("vlan_id") != i.vlan_id or ex.get("parent") != i.vlan_parent):
                warnings.append(f"{i.name}: existing VLAN {ex.get('parent')}.{ex.get('vlan_id')} will be re-created "
                                f"as {i.vlan_parent}.{i.vlan_id}")
            if ex and ex.get("kind") not in (None, "vlan"):
                errors.append(f"{i.name}: exists and is a {ex.get('kind')} interface, not a VLAN")
            if caps is not None and caps.get("vlan") is False and not ex:
                errors.append(f"{i.name}: the kernel has no 802.1Q VLAN support (module 8021q missing)")
        elif i.name not in links:
            errors.append(f"interface {i.name} does not exist")
        if i.mtu and i.vlan_parent:
            pm = (links.get(i.vlan_parent) or {}).get("mtu")
            if pm and i.mtu > pm:
                warnings.append(f"{i.name}: MTU {i.mtu} is larger than parent {i.vlan_parent} MTU {pm}")
    # address conflicts: same IP twice or overlapping subnets on different interfaces
    mine: list[tuple[str, ipaddress._BaseAddress, ipaddress._BaseNetwork]] = []
    for i in cfg.interfaces:
        for a in i.addresses:
            ia = ipaddress.ip_interface(a)
            mine.append((i.name, ia.ip, ia.network))
    for idx, (n1, ip1, net1) in enumerate(mine):
        for n2, ip2, net2 in mine[idx + 1:]:
            if ip1 == ip2:
                errors.append(f"address {ip1} is configured on both {n1} and {n2}")
            elif n1 != n2 and net1.version == net2.version and net1.overlaps(net2):
                warnings.append(f"subnets {net1} ({n1}) and {net2} ({n2}) overlap")
    managed = {i.name for i in cfg.interfaces if i.addresses}
    for name, l in links.items():
        if name in managed or name == "lo":
            continue
        for a in l["addresses"]:
            ia = ipaddress.ip_interface(a)
            for n1, ip1, net1 in mine:
                if n1 == name:
                    continue
                if ip1 == ia.ip:
                    errors.append(f"address {ip1} ({n1}) is already used by {name}")
                elif net1.version == ia.network.version and net1.overlaps(ia.network) and n1 != name:
                    warnings.append(f"subnet {net1} on {n1} overlaps {ia.network} on {name}")
    # routes
    conn = _connected(state, cfg)
    for r in cfg.routes:
        if not r.enabled:
            continue
        dst = ipaddress.ip_network(r.destination)
        if r.interface and r.interface not in links and r.interface not in names:
            errors.append(f"route {r.destination}: interface {r.interface} does not exist")
        if r.gateway:
            gw = ipaddress.ip_address(r.gateway)
            hits = [n for n, net in conn if net.version == gw.version and gw in net]
            if not hits:
                errors.append(f"route {r.destination}: gateway {gw} is not on a connected subnet")
            elif r.interface and r.interface not in hits:
                warnings.append(f"route {r.destination}: gateway {gw} is reached via {hits[0]}, not {r.interface}")
            if any(gw == ipaddress.ip_interface(a).ip for l in links.values() for a in l["addresses"]):
                errors.append(f"route {r.destination}: gateway {gw} is an address of this firewall")
        for n, net in conn:
            if net.version == dst.version and net == dst:
                warnings.append(f"route {r.destination} duplicates the connected subnet on {n}")
        if dst.prefixlen == 0:
            warnings.append(f"route {r.destination} replaces the default route (proto 250, metric {r.metric})")
    dests = [(r.destination, r.metric) for r in cfg.routes if r.enabled]
    for d in {x for x in dests if dests.count(x) > 1}:
        errors.append(f"route {d[0]} metric {d[1]} defined twice")
    # management access protection
    rem = removed_addresses(cfg, state)
    for name, a in rem:
        ip = str(ipaddress.ip_interface(a).ip)
        if mgmt_ips and ip in mgmt_ips:
            msg = (f"{name}: removing {a} which is the address this GUI session is connected to - "
                   "you will lose access until auto-rollback")
            if confirm_timeout == 0:
                errors.append(msg + " (confirm timeout is 0, so there would be no auto-rollback)")
            else:
                warnings.append(msg)
        else:
            warnings.append(f"{name}: address {a} will be removed")
    for i in cfg.interfaces:
        if not i.enabled and i.name in links:
            for a in links[i.name]["addresses"]:
                if mgmt_ips and str(ipaddress.ip_interface(a).ip) in mgmt_ips:
                    errors.append(f"{i.name}: setting the management interface down is refused")
    return {"errors": errors, "warnings": list(dict.fromkeys(warnings))}


# ---------------------------------------------------------------- diff

def diff(cfg: FacConfig, state: dict) -> list[dict]:
    """Minimal list of operations that turns ``state`` into ``cfg``.
    Each op: {"op", "argv", "why", "benign"}."""
    ops: list[dict] = []
    links = state["links"]

    def add(op, argv, why, benign=None):
        ops.append({"op": op, "argv": argv, "cmd": shlex.join(argv), "why": why, "benign": benign})

    wanted = {i.name for i in cfg.interfaces}
    # FAC VLANs that are no longer configured
    for name, l in links.items():
        if l.get("alias") == VLAN_ALIAS and l.get("kind") == "vlan" and name not in wanted:
            add("vlan-del", ["ip", "link", "del", "dev", name], "VLAN removed from configuration")
    for i in cfg.interfaces:
        cur = links.get(i.name)
        if i.vlan_parent:
            if cur and (cur.get("vlan_id") != i.vlan_id or cur.get("parent") != i.vlan_parent):
                add("vlan-del", ["ip", "link", "del", "dev", i.name], "VLAN id/parent changed")
                cur = None
            if not cur:
                add("vlan-add", ["ip", "link", "add", "link", i.vlan_parent, "name", i.name, "type", "vlan", "id",
                                 str(i.vlan_id)], f"create 802.1Q VLAN {i.vlan_id} on {i.vlan_parent}",
                    benign="File exists")
                add("alias", ["ip", "link", "set", "dev", i.name, "alias", VLAN_ALIAS], "mark as FAC-managed")
        cur_addrs = {_norm_if(a) for a in (cur or {}).get("addresses", [])}
        if i.mtu and (not cur or cur.get("mtu") != i.mtu):
            add("mtu", ["ip", "link", "set", "dev", i.name, "mtu", str(i.mtu)],
                f"MTU {(cur or {}).get('mtu')} -> {i.mtu}")
        if i.enabled:
            want = [_norm_if(a) for a in i.addresses]
            if i.addresses:
                for a in sorted(cur_addrs - set(want)):
                    add("addr-del", ["ip", "address", "del", a, "dev", i.name], "address not in configuration")
            for a in want:
                if a not in cur_addrs:
                    add("addr-add", ["ip", "address", "add", a, "dev", i.name], "address added",
                        benign="File exists")
            if not cur or not cur.get("up"):
                add("up", ["ip", "link", "set", "dev", i.name, "up"], "interface enabled")
        else:
            if not cur or cur.get("up"):
                add("down", ["ip", "link", "set", "dev", i.name, "down"], "interface disabled")
    # routes (proto 250 only)
    cur_routes = {(r["destination"], int(r.get("metric") or 0)): r for r in state["routes"]}
    want_routes = {(r.destination, r.metric): r for r in cfg.routes if r.enabled}
    for k, r in cur_routes.items():
        w = want_routes.get(k)
        if not w:
            add("route-del", route_cmd("del", k[0], None, None, k[1]), "route not in configuration")
    for k, r in want_routes.items():
        c = cur_routes.get(k)
        if c and c.get("gateway") == r.gateway and (not r.interface or c.get("interface") == r.interface):
            continue
        add("route-add", route_cmd("replace", r.destination, r.gateway, r.interface, r.metric),
            "route changed" if c else "route added")
    return ops


def run_ops(ops: list[dict], ns: str | None) -> tuple[bool, list[dict]]:
    out = []
    for o in ops:
        r = runner.run(o["argv"], ns=ns)
        benign = (not r.ok) and o.get("benign") and o["benign"] in r.stderr
        ok = r.ok or bool(benign)
        out.append({"cmd": r.cmdline, "ok": ok, "err": r.stderr.strip()[:300], "why": o.get("why")})
        if not ok:
            return False, out
    return True, out


# ---------------------------------------------------------------- restore

def restore_ops(snap: dict, now: dict, names: set[str]) -> list[dict]:
    """Ops that bring interfaces in ``names`` and all proto-250 routes back to ``snap``."""
    ops: list[dict] = []

    def add(argv, why, benign=None):
        ops.append({"argv": argv, "cmd": shlex.join(argv), "why": why, "benign": benign})

    old, cur = snap["links"], now["links"]
    for n in sorted(names):
        o, c = old.get(n), cur.get(n)
        if c and not o:
            if c.get("kind") == "vlan":
                add(["ip", "link", "del", "dev", n], "created by the rolled-back apply")
            continue
        if not o:
            continue
        if o.get("kind") == "vlan" and (not c or c.get("vlan_id") != o.get("vlan_id")):
            if c:
                add(["ip", "link", "del", "dev", n], "VLAN changed")
            add(["ip", "link", "add", "link", o["parent"], "name", n, "type", "vlan", "id", str(o["vlan_id"])],
                "re-create VLAN")
            if o.get("alias"):
                add(["ip", "link", "set", "dev", n, "alias", o["alias"]], "restore alias")
            c = {"addresses": [], "mtu": None, "up": False}
        if o.get("mtu") and c.get("mtu") != o["mtu"]:
            add(["ip", "link", "set", "dev", n, "mtu", str(o["mtu"])], "restore MTU")
        oa = {_norm_if(a) for a in o["addresses"]}
        ca = {_norm_if(a) for a in c.get("addresses", [])}
        for a in sorted(ca - oa):
            add(["ip", "address", "del", a, "dev", n], "restore addresses")
        for a in o["addresses"]:
            if _norm_if(a) not in ca:
                add(["ip", "address", "add", a, "dev", n], "restore addresses", benign="File exists")
        if bool(o.get("up")) != bool(c.get("up")):
            add(["ip", "link", "set", "dev", n, "up" if o.get("up") else "down"], "restore link state")
    add(["ip", "route", "flush", "proto", FAC_RTPROTO], "restore static routes")
    for r in snap["routes"]:
        add(route_cmd("replace", r["destination"], r.get("gateway"), r.get("interface"), r.get("metric")),
            "restore static route", benign="File exists")
    return ops


# ---------------------------------------------------------------- verification

def verify(cfg: FacConfig, ns: str | None) -> list[dict]:
    """Post-apply checks: managed interfaces carry their addresses and are up,
    route gateways answer (ARP/ping), routes are installed."""
    st = read_state(ns)
    if st["error"]:
        # an unreadable target must not pass as "all checks ok" (there are no checks without interfaces/routes)
        return [{"check": "read interface/route state", "ok": False, "detail": st["error"][:300]}]
    out = []
    for i in cfg.interfaces:
        l = st["links"].get(i.name)
        if not l:
            out.append({"check": f"link {i.name}", "ok": False, "detail": "missing"})
            continue
        have = {_norm_if(a) for a in l["addresses"]}
        miss = [a for a in i.addresses if _norm_if(a) not in have]
        out.append({"check": f"link {i.name}", "ok": not miss and l["up"] == i.enabled,
                    "detail": f"state={'up' if l['up'] else 'down'} oper={l.get('oper')} mtu={l.get('mtu')}"
                              + (f" missing={miss}" if miss else "")})
    installed = {(r["destination"], int(r.get("metric") or 0)) for r in st["routes"]}
    for r in cfg.routes:
        if not r.enabled:
            continue
        ok = (r.destination, r.metric) in installed
        detail = "installed" if ok else "not in routing table"
        reach = None
        if r.gateway:
            p = runner.run(["ping", "-c", "1", "-W", "1", r.gateway], ns=ns, timeout=4, record=False)
            n = runner.run(["ip", "-j", "neigh", "show", r.gateway], ns=ns, record=False)
            try:
                nstate = (json.loads(n.stdout or "[]") or [{}])[0].get("state", [])
            except ValueError:
                nstate = []
            reach = p.ok or any(s in ("REACHABLE", "STALE", "DELAY", "PERMANENT") for s in nstate)
            detail += f"; gateway {r.gateway} " + ("reachable" if reach else "NOT reachable (no ARP/ping reply)")
        out.append({"check": f"route {r.destination}", "ok": ok and reach is not False, "detail": detail})
    return out


# ---------------------------------------------------------------- management address hint

_MGMT: dict[str, float] = {}


def note_mgmt_ip(ip: str | None) -> None:
    """Remember the local address a logged-in GUI/API session reaches this machine through (deps.current_user):
    an apply must not take it away."""
    if ip:
        try:
            _MGMT[str(ipaddress.ip_address(ip))] = time.time()
        except ValueError:
            pass


_CLIENTS: dict[str, float] = {}


def note_mgmt_client(ip: str | None) -> None:
    """Remember the remote address of an *authenticated* GUI/API session so
    IDS active response never quarantines the operator (deps.current_user)."""
    if not ip:
        return
    try:
        _CLIENTS[str(ipaddress.ip_address(ip))] = time.time()
    except ValueError:
        return
    if len(_CLIENTS) > 64:
        for k, _t in sorted(_CLIENTS.items(), key=lambda kv: kv[1])[:len(_CLIENTS) - 64]:
            _CLIENTS.pop(k, None)


def mgmt_clients(max_age: float = 8 * 3600) -> list[str]:
    now = time.time()
    return [ip for ip, t in list(_CLIENTS.items()) if now - t < max_age]


def mgmt_ips(max_age: float = 3600) -> list[str]:
    now = time.time()
    return [ip for ip, t in list(_MGMT.items()) if now - t < max_age]


def missing_zone_nics(cfg: FacConfig) -> list[str]:
    """Host zones must name interfaces that exist or that this configuration creates (VLAN,
    WireGuard); otherwise policies match nothing and "not the WAN" matches the real WAN."""
    st = read_state(None)
    if st["error"]:
        return [f"cannot read the interfaces of this machine: {st['error']}"]
    known = set(st["links"]) | {i.name for i in cfg.interfaces if i.vlan_parent} | {cfg.wireguard.interface}
    have = ", ".join(sorted(n for n in st["links"] if n != "lo"))
    return [f"zone {z.name}: interface {i} does not exist on this machine (available: {have}); "
            "assign the real interfaces under Network > Zones" for z in cfg.zones for i in z.interfaces if i not in known]

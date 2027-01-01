"""Practice Lab: a complete WAN/LAN/DMZ network built from Linux network
namespaces on the FAC machine itself. No extra VMs required.

        fac-lan (192.168.10.10)          fac-dmz (172.16.10.10 :8080 web)
               | eth0                          | eth0
          ens34| 192.168.10.1          ens35   | 172.16.10.1
               +--------- fac-fw (FAC firewall) +
                          ens33 | 203.0.113.1
                                | eth0
                         fac-wan (203.0.113.50 "Internet" :80 :443 udp/53)

Interface names inside ``fac-fw`` intentionally match the VMware default
layout (ens33/34/35) so the *same* configuration works in the Lab and on the
real VM.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from . import procs, runner, system

FW = "fac-fw"
HOSTS = {
    "fac-wan": {"label": "Internet host", "ip": "203.0.113.50/24", "gw": None, "fw_if": "ens33",
                "fw_ip": "203.0.113.1/24", "serve": "tcp:80,tcp:443,tcp:22,tcp:8080,dns:53"},
    "fac-lan": {"label": "LAN client", "ip": "192.168.10.10/24", "gw": "192.168.10.1", "fw_if": "ens34",
                "fw_ip": "192.168.10.1/24", "serve": "tcp:22"},
    "fac-dmz": {"label": "DMZ web server", "ip": "172.16.10.10/24", "gw": "172.16.10.1", "fw_if": "ens35",
                "fw_ip": "172.16.10.1/24", "serve": "tcp:8080,tcp:22"},
}
AGENT = str(Path(__file__).with_name("lab_agent.py"))

# Extra addresses on fac-wan that play "Internet sites" (see lab_agent.ZONE)
SITES = {
    "203.0.113.60": {"name": "www.example.com", "category": "web"},
    "203.0.113.61": {"name": "ads.tracker.example", "category": "ads"},
    "203.0.113.62": {"name": "video.streamcat.example", "category": "video"},
    "203.0.113.63": {"name": "chat.meowtalk.example", "category": "messenger"},
    "203.0.113.64": {"name": "files.p2pshare.example", "category": "p2p"},
    "203.0.113.65": {"name": "update.catos.example", "category": "update"},
    "203.0.113.66": {"name": "malware.badcat.example", "category": "malware"},
}
LAB_DNS = "203.0.113.50"  # authoritative lab DNS on fac-wan

# Extra hosts that are not directly attached to the firewall. "fac-road" is a
# remote (road-warrior) VPN user on the Internet side: it hangs off fac-wan via
# its own veth and shares the 203.0.113.0/24 WAN segment through proxy ARP, so
# the firewall sees it as just another Internet host (no firewall changes).
ROAD = "fac-road"
EXTRA_HOSTS = {
    ROAD: {"label": "Remote VPN user", "ip": "203.0.113.80/24", "gw": LAB_DNS, "via": "fac-wan",
           "via_if": "road0", "serve": "tcp:22"},
}
ROAD_WG_IF = "wgroad"


def _netns_list() -> list[str]:
    r = runner.run(["ip", "netns", "list"], record=False)
    return [l.split()[0] for l in r.stdout.splitlines() if l.strip()]


def _exists(logical: str, names: list[str] | None = None) -> bool:
    return runner.labns(logical) in (names if names is not None else _netns_list())


def _member(name: str, pid: int) -> bool:
    """A recycled PID is not proof of ownership."""
    try:
        return Path(f"/proc/{pid}/ns/net").samefile("/run/netns/" + runner.labns(name))
    except OSError:
        return False


def _owns(data_dir: Path, names: list[str], pids: dict) -> bool:
    try:
        marker = json.loads((Path(data_dir) / "lab-owner.json").read_text())
        return marker["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip() and all(
            marker["net"].get(n) == Path("/run/netns", n).stat().st_ino for n in names)
    except FileNotFoundError:
        # An existing v0.7 Lab has agent PIDs but no ownership marker.
        return all(_member(k, pids.get(k, 0)) for k in HOSTS)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def _names(ns):
    return [runner.labns(n) for n in [FW, *HOSTS, *EXTRA_HOSTS] if _exists(n, ns)]


def status(data_dir: Path) -> dict:
    ns = _netns_list()
    up = _exists(FW, ns) and all(_exists(h, ns) for h in HOSTS)
    pids = _read_pids(data_dir)
    alive = {k: _alive(v) and _member(k, v) for k, v in pids.items() if k in HOSTS or k in EXTRA_HOSTS}
    present = _names(ns)
    return {
        "up": up,
        "owned": _owns(data_dir, present, pids) if present else None,
        "lab_prefix": __import__("os").environ.get("FAC_LAB_PREFIX", "fac"),
        "namespaces": [n for n in ns if n.startswith(runner.labns("fac-x")[:-1])],
        "servers": alive,                       # every lab agent (core hosts + extra hosts such as fac-road)
        "core_servers": {k: v for k, v in alive.items() if k in HOSTS},  # the three LAN/WAN/DMZ hosts
        "topology": topology(),
    }


def topology() -> dict:
    nodes = [{"id": FW, "label": "FAC Firewall", "role": "firewall",
              "interfaces": [{"name": h["fw_if"], "ip": h["fw_ip"], "peer": n} for n, h in HOSTS.items()]}]
    for n, h in HOSTS.items():
        nodes.append({"id": n, "label": h["label"], "role": n.split("-")[1], "ip": h["ip"].split("/")[0],
                      "gw": h["gw"], "services": h["serve"].split(",")})
    nodes.append({"id": "sites", "label": "Internet sites", "role": "sites",
                  "sites": [{"ip": ip, **v} for ip, v in SITES.items()], "dns": LAB_DNS})
    for n, h in EXTRA_HOSTS.items():
        nodes.append({"id": n, "label": h["label"], "role": n.split("-")[1], "ip": h["ip"].split("/")[0],
                      "gw": h["gw"], "services": h["serve"].split(","), "via": h["via"]})
    links = [{"from": FW, "from_if": h["fw_if"], "to": n, "to_if": "eth0"} for n, h in HOSTS.items()]
    links += [{"from": h["via"], "from_if": h["via_if"], "to": n, "to_if": "eth0"} for n, h in EXTRA_HOSTS.items()]
    return {"nodes": nodes, "links": links}


def _pidfile(data_dir: Path) -> Path:
    return Path(data_dir) / "lab-pids.json"


def _read_pids(data_dir: Path) -> dict:
    # no exists() check: a concurrent Lab destroy can remove the file in between (SA-13)
    try:
        return json.loads(_pidfile(data_dir).read_text())
    except (FileNotFoundError, ValueError):
        return {}


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


_lifecycle = threading.RLock()


def create(data_dir: Path) -> dict:
    with _lifecycle:
        names = _netns_list()
        if _names(names):
            st = status(data_dir)
            if st["up"] and st["owned"] and all(st["servers"].get(n) for n in [*HOSTS, *EXTRA_HOSTS]):
                return {"ok": True, "reused": True, "status": st, "steps": []}
            err = "Practice Lab already exists or is incomplete. Check its owner before removing it."
            return {"ok": False, "error": err, "steps": [{"cmd": "ip netns list", "ok": False, "err": err}]}
        return _create(data_dir)


def _create(data_dir: Path) -> dict:
    steps = []

    created = {}

    def do(argv, ns=None):
        r = runner.run(argv, ns=ns)
        if r.ok and argv[:3] == ["ip", "netns", "add"]:
            created[argv[3]] = Path("/run/netns", argv[3]).stat().st_ino
            marker = {"net": created, "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
            (Path(data_dir) / "lab-owner.json").write_text(json.dumps(marker))
        steps.append({"cmd": r.cmdline, "ok": r.ok, "err": r.stderr.strip()[:200]})
        return r

    for n in [FW, *HOSTS]:
        if not do(["ip", "netns", "add", runner.labns(n)]).ok:
            return {"ok": False, "steps": steps}
        do(["ip", "link", "set", "lo", "up"], ns=n)
    for n, h in HOSTS.items():
        do(["ip", "link", "add", h["fw_if"], "netns", runner.labns(FW), "type", "veth", "peer", "name", "eth0",
            "netns", runner.labns(n)])
        do(["ip", "addr", "add", h["fw_ip"], "dev", h["fw_if"]], ns=FW)
        do(["ip", "link", "set", h["fw_if"], "up"], ns=FW)
        do(["ip", "addr", "add", h["ip"], "dev", "eth0"], ns=n)
        do(["ip", "link", "set", "eth0", "up"], ns=n)
        if h["gw"]:
            do(["ip", "route", "add", "default", "via", h["gw"]], ns=n)
    for ip in SITES:
        do(["ip", "addr", "add", f"{ip}/24", "dev", "eth0"], ns="fac-wan")
    for n, h in EXTRA_HOSTS.items():
        if not _create_extra(n, h, do):
            return {"ok": False, "steps": steps}
    do(["sysctl", "-w", "net.ipv4.ip_forward=1"], ns=FW)
    # per-flow byte/packet accounting (per network namespace, default off)
    runner.run(["sysctl", "-w", "net.netfilter.nf_conntrack_acct=1"], ns=FW)
    # make nft "log" statements inside namespaces reach the kernel log
    runner.run(["sysctl", "-w", "net.netfilter.nf_log_all_netns=1"])
    pids = {}
    for n, h in {**HOSTS, **EXTRA_HOSTS}.items():
        p = subprocess.Popen(["ip", "netns", "exec", runner.labns(n), sys.executable, AGENT, "serve", n, h["serve"]],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        pids[n] = p.pid
        procs.track(p)
    _pidfile(data_dir).write_text(json.dumps(pids))
    time.sleep(0.4)
    ok = all(s["ok"] for s in steps)
    return {"ok": ok, "steps": steps, "status": status(data_dir)}


def destroy(data_dir: Path) -> dict:
    with _lifecycle:
        names = _names(_netns_list())
        if names and not _owns(data_dir, names, _read_pids(data_dir)):
            return {"ok": False, "error": "Cannot establish Lab ownership. Use its original FAC instance."}
        return _destroy(data_dir)


def _destroy(data_dir: Path) -> dict:
    from . import other_table
    other_table.forget_timer()                  # the table goes with the namespace; its timer must not meet the next Lab
    for host, pid in _read_pids(data_dir).items():
        if host not in (*HOSTS, *EXTRA_HOSTS) or not _member(host, pid):
            continue
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            pass
    _pidfile(data_dir).unlink(missing_ok=True)
    try:
        road_vpn_down(data_dir)
    except Exception:
        pass
    _stop_lab_processes(data_dir)
    names = _netns_list()
    for n in [*EXTRA_HOSTS, *HOSTS, FW]:
        if _exists(n, names):
            _kill_ns_pids(runner.labns(n))
            runner.run(["ip", "netns", "del", runner.labns(n)])
        shutil.rmtree(runner.wg_sock_dir(runner.labns(n)), ignore_errors=True)
    procs.reap()
    if _names(_netns_list()):
        return {"ok": False, "error": "Lab namespace removal incomplete."}
    (Path(data_dir) / "lab-owner.json").unlink(missing_ok=True)
    return {"ok": True}


def _kill_ns_pids(real_ns: str) -> None:
    """Kill every process still living in a lab namespace (agents left over from
    a previous FAC run or another data dir, engines started by hand). Without
    this, ``ip netns del`` only removes the name and the processes keep the
    namespace alive (leaked lab agents)."""
    r = runner.run(["ip", "netns", "pids", real_ns], record=False, timeout=5)
    pids = [int(x) for x in r.stdout.split() if x.isdigit() and int(x) != os.getpid()]
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in pids:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        t0 = time.time()
        while pids and time.time() - t0 < 1.5:
            pids = [p for p in pids if _alive(p) and not _zombie(p)]
            if pids:
                time.sleep(0.05)
        if not pids:
            break
    procs.reap()


def _zombie(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        return True


def _stop_lab_processes(data_dir: Path) -> None:
    """Stop engine processes (dnsmasq, wireguard-go, ...) that FAC's process
    supervisor started inside lab namespaces, so none outlive the lab."""
    from . import procs
    run = Path(data_dir) / "run"
    if not run.exists():
        return
    names = {runner.labns(n) for n in [FW, *HOSTS, *EXTRA_HOSTS]}
    for m in run.glob("*@*.json"):
        name, _, ns = m.stem.rpartition("@")
        if ns in names:
            procs.stop(data_dir, name, ns)


def _create_extra(n: str, h: dict, do) -> bool:
    """Attach an extra host behind ``h['via']`` and publish it on that segment
    with proxy ARP (ip-sysctl: proxy_arp)."""
    via = h["via"]
    ip = h["ip"].split("/")[0]
    if not do(["ip", "netns", "add", runner.labns(n)]).ok:
        return False
    do(["ip", "link", "set", "lo", "up"], ns=n)
    do(["ip", "link", "add", h["via_if"], "netns", runner.labns(via), "type", "veth", "peer", "name", "eth0",
        "netns", runner.labns(n)])
    do(["ip", "addr", "add", h["ip"], "dev", "eth0"], ns=n)
    do(["ip", "link", "set", "eth0", "up"], ns=n)
    do(["ip", "route", "add", "default", "via", h["gw"]], ns=n)
    do(["ip", "link", "set", h["via_if"], "up"], ns=via)
    do(["ip", "route", "add", f"{ip}/32", "dev", h["via_if"]], ns=via)
    for i in ("eth0", h["via_if"]):
        runner.run(["sysctl", "-w", f"net.ipv4.conf.{i}.proxy_arp=1"], ns=via)
    runner.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], ns=via)
    return True


def host_ip(src: str) -> str:
    h = HOSTS.get(src) or EXTRA_HOSTS.get(src)
    if not h:
        raise ValueError("unknown lab host")
    return h["ip"].split("/")[0]


def _observe(src: str, dst: str, fn) -> dict:
    """Run fn() and report which FAC rules counted packets meanwhile and the
    matching conntrack entries in the firewall namespace."""
    before = system.get_counters(FW)["counters"]
    res, cmd = fn()
    after = system.get_counters(FW)["counters"]
    hits = []
    for k, v in after.items():
        d = v["packets"] - before.get(k, {}).get("packets", 0)
        if d > 0:
            hits.append({"rule": k, "chain": v["chain"], "packets": d})
    src_ip = host_ip(src)
    sessions = [s for s in system.get_sessions(FW, 1_000_000)["sessions"]
                if s["orig"].get("dst") == dst or s["reply"].get("src") == dst or s["orig"].get("src") == src_ip]
    # conntrack -L is in hash order: after many earlier labs this connection's own entry
    # must not fall outside the first 10 (it did, and the GUI said "no conntrack entry")
    sport = str(res["local"][1]) if isinstance(res, dict) and res.get("local") else None
    sessions.sort(key=lambda s: (str(s["orig"].get("sport")) != sport,
                                 not (s["orig"].get("src") == src_ip and s["orig"].get("dst") == dst)))
    return {"result": res, "command": cmd, "rule_hits": hits, "conntrack": sessions[:10]}


def run_agent(src: str, args: list[str], timeout: float = 10) -> dict:
    if src not in HOSTS and src not in EXTRA_HOSTS:
        raise ValueError("unknown lab host")
    r = runner.run([sys.executable, AGENT, *[str(a) for a in args]], ns=src, timeout=timeout)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "error": r.stderr.strip()[-300:] or "agent failed"}


def http_probe(src: str, ip: str, port: int = 80, host: str | None = None, path: str = "/",
               ua: str = "FAC-Lab/1.0", timeout: float = 3.0) -> dict:
    def fn():
        res = run_agent(src, ["http", ip, port, host or ip, path, ua, timeout], timeout + 4)
        return res, f"ip netns exec {runner.labns(src)} curl -A '{ua}' -H 'Host: {host or ip}' http://{ip}:{port}{path}"
    return _observe(src, ip, fn)


def dns_probe(src: str, name: str, server: str | None = None, timeout: float = 2.0) -> dict:
    if not server:
        gw = (HOSTS.get(src) or EXTRA_HOSTS.get(src) or {}).get("gw")
        # use the firewall resolver only when something listens on udp/53 there (DNS filter on)
        ss = runner.run(["ss", "-lnu"], ns=FW, record=False).stdout if gw else ""
        server = gw if gw and re.search(r":53\s", ss) else LAB_DNS
    def fn():
        res = run_agent(src, ["dns", server, name, timeout], timeout + 4)
        return res, f"ip netns exec {runner.labns(src)} dig @{server} {name} A"
    return _observe(src, server, fn)


def tls_probe(src: str, ip: str, sni: str, port: int = 443, timeout: float = 3.0) -> dict:
    def fn():
        res = run_agent(src, ["tls", ip, port, sni, timeout], timeout + 4)
        return res, f"ip netns exec {runner.labns(src)} openssl s_client -connect {ip}:{port} -servername {sni}"
    return _observe(src, ip, fn)


def bulk_probe(src: str, ip: str, port: int = 80, seconds: float = 3.0) -> dict:
    def fn():
        res = run_agent(src, ["bulk", ip, port, seconds], seconds + 8)
        return res, f"ip netns exec {runner.labns(src)} curl -o /dev/null http://{ip}:{port}/bulk (for {seconds}s)"
    return _observe(src, ip, fn)


def probe(src: str, proto: str, dst: str, port: int | None, timeout: float = 2.0) -> dict:
    """Send real traffic from a lab host and explain what the firewall did."""
    if src not in HOSTS and src not in EXTRA_HOSTS:
        raise ValueError("unknown lab host")

    def fn():
        if proto == "icmp":
            r = runner.run(["ping", "-c", "1", "-W", str(int(max(1, timeout))), dst], ns=src, timeout=timeout + 3)
            res = {"proto": "icmp", "dst": dst, "ok": r.ok, "error": None if r.ok else "no reply",
                   "reply": r.stdout.strip().splitlines()[1] if r.ok and len(r.stdout.splitlines()) > 1 else None}
            return res, r.cmdline
        res = run_agent(src, ["probe", proto, dst, port, timeout], timeout + 3)
        return res, f"ip netns exec {runner.labns(src)} {proto}-connect {dst}:{port}"
    return _observe(src, dst, fn)


# ------------------------------------------------------------------ road-warrior VPN client (fac-road)

def parse_wg_quick(text: str) -> dict:
    """Split a wg-quick style config into the wg(8) part and Address/DNS/routes."""
    wg_lines: list[str] = []
    addresses: list[str] = []
    allowed: list[str] = []
    section = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("["):
            section = line.strip("[]").lower()
            wg_lines.append(line)
            continue
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = (x.strip() for x in line.partition("="))
        if section == "interface" and k.lower() in ("address", "dns", "mtu", "table", "preup", "postup",
                                                     "predown", "postdown", "saveconfig"):
            if k.lower() == "address":
                addresses += [a.strip() for a in v.split(",") if a.strip()]
            continue
        if section == "peer" and k.lower() == "allowedips":
            allowed += [a.strip() for a in v.split(",") if a.strip()]
        wg_lines.append(f"{k} = {v}")
    return {"wg": "\n".join(wg_lines) + "\n", "addresses": addresses, "allowed_ips": allowed}


def road_vpn_up(data_dir: Path, client_conf: str) -> dict:
    """Bring up the WireGuard client in ``fac-road`` (userspace or kernel) from a
    wg-quick style config, e.g. the one FAC generates for a peer."""
    from . import vpn
    if not _exists(ROAD):
        return {"ok": False, "error": "lab is not running"}
    p = parse_wg_quick(client_conf)
    road_vpn_down(data_dir)
    link = vpn.ensure_link(ROAD_WG_IF, ROAD, data_dir)
    if not link["ok"]:
        return link
    import ipaddress
    routes = [str(ipaddress.ip_network(a, strict=False)) for a in p["allowed_ips"]
              if ipaddress.ip_network(a, strict=False).prefixlen > 0]
    res = vpn.configure(ROAD_WG_IF, p["wg"], p["addresses"][0] if p["addresses"] else None, 1420, routes, ROAD,
                        data_dir, "lab", sync=False)
    res["commands"] = link["commands"] + res["commands"]
    res["mode"] = link.get("mode")
    res["interface"] = ROAD_WG_IF
    return res


def road_vpn_down(data_dir: Path) -> dict:
    from . import vpn
    if not _exists(ROAD):
        return {"ok": True, "commands": []}
    return {"ok": True, "commands": vpn.teardown(ROAD_WG_IF, ROAD, data_dir)}


def road_vpn_status(data_dir: Path) -> dict:
    from . import vpn
    if not _exists(ROAD):
        return {"up": False}
    r = runner.run(["wg", "show", ROAD_WG_IF, "dump"], ns=ROAD, record=False)
    d = vpn.parse_dump(r.stdout) if r.ok else {"interface": None, "peers": []}
    return {"up": r.ok, "interface": ROAD_WG_IF, "peers": d["peers"],
            "public_key": (d["interface"] or {}).get("public_key")}

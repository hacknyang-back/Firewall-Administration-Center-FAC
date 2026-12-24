"""Read live state from the Linux kernel: links, addresses, routes, conntrack
sessions, nftables counters, interface throughput, kernel firewall log and the
availability of optional engines.

All parsers are pure functions (``parse_*``) so they are unit-tested with
captured sample output; the ``get_*`` wrappers execute the real commands.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time

from . import runner

# ---------------------------------------------------------------- interfaces

def get_links(ns: str | None = None) -> list[dict]:
    r = runner.run(["ip", "-j", "-d", "addr", "show"], ns=ns, record=False)
    if not r.ok:
        return []
    stats = parse_proc_net_dev(runner.run(["cat", "/proc/net/dev"], ns=ns, record=False).stdout)
    out = []
    for l in json.loads(r.stdout or "[]"):
        name = l.get("ifname")
        info = l.get("linkinfo", {})
        out.append({
            "name": name,
            "index": l.get("ifindex"),
            "state": l.get("operstate"),
            "flags": l.get("flags", []),
            "mtu": l.get("mtu"),
            "mac": l.get("address"),
            "kind": info.get("info_kind", "ethernet" if l.get("link_type") == "ether" else l.get("link_type")),
            "vlan_id": info.get("info_data", {}).get("id") if info.get("info_kind") == "vlan" else None,
            "parent": l.get("link"),
            "addresses": [f"{a['local']}/{a['prefixlen']}" for a in l.get("addr_info", []) if a.get("scope") != "link"],
            "stats": stats.get(name, {}),
        })
    return out


def parse_proc_net_dev(text: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for line in text.splitlines()[2:]:
        if ":" not in line:
            continue
        name, rest = line.split(":", 1)
        f = rest.split()
        if len(f) < 16:
            continue
        out[name.strip()] = {"rx_bytes": int(f[0]), "rx_packets": int(f[1]), "rx_errors": int(f[2]),
                             "rx_dropped": int(f[3]), "tx_bytes": int(f[8]), "tx_packets": int(f[9]),
                             "tx_errors": int(f[10]), "tx_dropped": int(f[11])}
    return out


_last_sample: dict[str, tuple[float, dict]] = {}


def get_throughput(ns: str | None = None) -> dict:
    """Per-interface bit/s and packet/s computed against the previous sample."""
    key = ns or "host"
    now = time.time()
    cur = parse_proc_net_dev(runner.run(["cat", "/proc/net/dev"], ns=ns, record=False).stdout)
    prev = _last_sample.get(key)
    _last_sample[key] = (now, cur)
    rates = {}
    if prev:
        dt = max(now - prev[0], 0.001)
        for name, s in cur.items():
            p = prev[1].get(name)
            if not p:
                continue
            rates[name] = {
                "rx_bps": max(0, (s["rx_bytes"] - p["rx_bytes"]) * 8 / dt),
                "tx_bps": max(0, (s["tx_bytes"] - p["tx_bytes"]) * 8 / dt),
                "rx_pps": max(0, (s["rx_packets"] - p["rx_packets"]) / dt),
                "tx_pps": max(0, (s["tx_packets"] - p["tx_packets"]) / dt),
            }
    return {"time": now, "rates": rates, "totals": cur}


def get_routes(ns: str | None = None) -> list[dict]:
    r = runner.run(["ip", "-j", "route", "show", "table", "all"], ns=ns, record=False)
    if not r.ok:
        return []
    out = []
    for x in json.loads(r.stdout or "[]"):
        if x.get("table") in ("local",):
            continue
        out.append({"dst": x.get("dst"), "gateway": x.get("gateway"), "dev": x.get("dev"),
                    "protocol": x.get("protocol"), "metric": x.get("metric"), "scope": x.get("scope"),
                    "prefsrc": x.get("prefsrc"), "table": x.get("table", "main")})
    return out


def route_get(dst: str, ns: str | None = None) -> dict | None:
    r = runner.run(["ip", "-j", "route", "get", dst], ns=ns, record=False)
    if not r.ok:
        return None
    d = json.loads(r.stdout or "[]")
    return d[0] if d else None


# ---------------------------------------------------------------- conntrack
_KV = re.compile(r"(\w+)=(\S+)")


def parse_conntrack(text: str) -> list[dict]:
    sessions = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("conntrack v") or "flow entries" in line:
            continue
        toks = line.split()
        # optional "ipv4 2" prefix (/proc/net/nf_conntrack and -o extended)
        if toks and toks[0] in ("ipv4", "ipv6"):
            family = toks[0]
            toks = toks[2:]
        else:
            family = "ipv4"
        if len(toks) < 3:
            continue
        proto = toks[0]
        try:
            ttl = int(toks[2])
        except ValueError:
            continue
        state = toks[3] if len(toks) > 3 and "=" not in toks[3] else ""
        orig: dict = {}
        reply: dict = {}
        counters = {"packets": 0, "bytes": 0}
        for k, v in _KV.findall(line):
            if k in ("src", "dst", "sport", "dport", "type", "code", "id"):
                tgt = orig if k not in orig else reply
                tgt[k] = v
            elif k in ("packets", "bytes"):
                counters[k] += int(v)
            elif k == "mark":
                counters["mark"] = int(v)
        flags = re.findall(r"\[(\w+)\]", line)
        snat = bool(reply) and reply.get("dst") != orig.get("src")
        dnat = bool(reply) and reply.get("src") != orig.get("dst")
        sessions.append({
            "family": family, "proto": proto, "ttl": ttl, "state": state, "orig": orig, "reply": reply,
            "flags": flags, "assured": "ASSURED" in flags, "unreplied": "UNREPLIED" in flags,
            "snat": snat, "dnat": dnat, **counters,
        })
    return sessions


def get_sessions(ns: str | None = None, limit: int = 2000) -> dict:
    if runner.which("conntrack"):
        # conntrack -L lists only IPv4 unless a family is given
        r = runner.run(["conntrack", "-L", "-o", "extended", "-f", "ipv4"], ns=ns, record=False)
        r6 = runner.run(["conntrack", "-L", "-o", "extended", "-f", "ipv6"], ns=ns, record=False)
        src = "conntrack"
        text = r.stdout + "\n" + r6.stdout
    else:
        r = runner.run(["cat", "/proc/net/nf_conntrack"], ns=ns, record=False)
        src = "/proc/net/nf_conntrack"
        text = r.stdout
    s = parse_conntrack(text)
    if len(s) > limit:  # a cut list keeps the sessions that matter most; "count" stays the real number
        s_top = sorted(s, key=lambda x: x["bytes"], reverse=True)[:limit]
        return {"source": src, "count": len(s), "sessions": s_top, "error": None if r.ok else r.stderr.strip()}
    return {"source": src, "count": len(s), "sessions": s[:limit], "error": None if r.ok else r.stderr.strip()}


def kill_session(proto: str, src: str, dst: str, sport: str | None, dport: str | None, ns: str | None = None) -> dict:
    argv = ["conntrack", "-D", "-p", proto, "-s", src, "-d", dst]
    if sport and proto in ("tcp", "udp"):
        argv += ["--sport", str(sport)]
    if dport and proto in ("tcp", "udp"):
        argv += ["--dport", str(dport)]
    r = runner.run(argv, ns=ns)
    return {"ok": r.ok, "command": r.cmdline, "output": (r.stdout + r.stderr).strip()}


# ---------------------------------------------------------------- nft counters

def parse_nft_counters(js: str) -> dict:
    """Map ``fac:<kind>:<id>`` comments to summed packet/byte counters."""
    data = json.loads(js or "{}")
    out: dict[str, dict] = {}
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        key = rule.get("comment") or f"handle:{rule.get('handle')}"
        pk = by = 0
        for e in rule.get("expr", []):
            c = e.get("counter") if isinstance(e, dict) else None
            if isinstance(c, dict):
                pk += c.get("packets", 0)
                by += c.get("bytes", 0)
        agg = out.setdefault(key, {"packets": 0, "bytes": 0, "chain": rule.get("chain"), "rules": 0})
        agg["packets"] += pk
        agg["bytes"] += by
        agg["rules"] += 1
    return out


def get_counters(ns: str | None = None) -> dict:
    r = runner.run(["nft", "-j", "list", "table", "inet", "fac"], ns=ns, record=False)
    if not r.ok:
        return {"loaded": False, "counters": {}, "error": r.stderr.strip()}
    return {"loaded": True, "counters": parse_nft_counters(r.stdout)}


def get_ruleset(ns: str | None = None) -> dict:
    """The loaded ``inet fac`` table. ``loaded`` False with ``error`` None means the
    table does not exist; any other failure (no root, missing namespace) is an error,
    so the GUI never reports "no ruleset" when it simply could not read one."""
    r = runner.run(["nft", "list", "table", "inet", "fac"], ns=ns)
    if r.ok:
        return {"text": r.stdout, "loaded": True, "error": None}
    err = r.stderr.strip()
    return {"text": "", "loaded": False, "error": None if ruleset_absent(err) else (err or f"nft exited {r.rc}")}


def table_state(ns: str | None = None) -> dict:
    """What the kernel really holds: loaded | lockdown | changed (not FAC's input chain any more) |
    absent | unknown (could not be read). One short chain, so it can be polled."""
    r = runner.run(["nft", "list", "chain", "inet", "fac", "input"], ns=ns, record=False)
    if r.ok:
        state = "lockdown" if "fac:sys:lockdown" in r.stdout else "loaded" if "fac:sys:in-default" in r.stdout else "changed"
        return {"state": state, "error": None}
    err = r.stderr.strip()
    return {"state": "absent", "error": None} if ruleset_absent(err) else \
        {"state": "unknown", "error": err or f"nft exited {r.rc}"}


def gui_port() -> int:
    try:
        return int(os.environ.get("FAC_PORT", "8443"))
    except ValueError:
        return 8443


def ruleset_absent(stderr: str) -> bool:
    # nft's own answer for a missing table; "Cannot open network namespace ...: No such file" is not one
    return stderr.startswith("Error:") and "No such file or directory" in stderr


# ---------------------------------------------------------------- kernel log
_LOG_RE = re.compile(r"FAC:(?P<tag>[A-Z0-9]+):(?P<act>[ADR])\s(?P<lab>LAB\s)?")


def _addr(text: str | None) -> str | None:
    """One spelling for an address: the kernel writes 2001:0db8:0000:..., everybody else 2001:db8::."""
    try:
        return str(ipaddress.ip_address(text or ""))
    except ValueError:
        return text


def parse_fw_log(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        m = _LOG_RE.search(line)
        if not m:
            continue
        kv = dict(re.findall(r"\b([A-Z]+)=(\S*)", line))
        tag = m.group("tag")
        out.append({
            "raw": line[-400:],
            "target": "lab" if m.group("lab") else "host",
            "rule": tag,
            "policy_id": int(tag[1:]) if tag.startswith("P") and tag[1:].isdigit() else None,
            "action": {"A": "accept", "D": "drop", "R": "reject"}[m.group("act")],
            "in": kv.get("IN"), "out": kv.get("OUT"), "src": _addr(kv.get("SRC")), "dst": _addr(kv.get("DST")),
            "proto": kv.get("PROTO"), "spt": kv.get("SPT"), "dpt": kv.get("DPT"), "len": kv.get("LEN"),
            "time": line[:32].split(" kernel")[0].strip() if "kernel" in line else "",
        })
    return out


def get_fw_log(limit: int = 300, target: str | None = None) -> dict:
    def pick(text: str) -> list[dict]:
        return [e for e in parse_fw_log(text.splitlines()) if target in (None, e["target"])]
    if runner.which("journalctl"):
        r = runner.run(["journalctl", "-k", "--no-pager", "-o", "short-iso", "-n", "5000", "--grep", "FAC:"],
                       record=False, timeout=10)
        entries = pick(r.stdout)
        if entries or "FAC:" in r.stdout:
            return {"source": "journalctl -k", "entries": entries[-limit:][::-1]}
    r = runner.run(["dmesg", "--time-format", "iso"], record=False)
    if r.ok:
        return {"source": "dmesg", "entries": pick(r.stdout)[-limit:][::-1]}
    return {"source": None, "entries": [], "error": "kernel log not readable (journalctl/dmesg unavailable)"}


# ---------------------------------------------------------------- engines
ENGINES = [
    ("nftables", "nft", ["nft", "--version"], "core"),
    ("conntrack-tools", "conntrack", ["conntrack", "--version"], "core"),
    ("iproute2", "ip", ["ip", "-V"], "core"),
    ("tc (traffic control)", "tc", ["tc", "-V"], "core"),
    ("tcpdump", "tcpdump", ["tcpdump", "--version"], "tools"),
    ("TShark", "tshark", ["tshark", "--version"], "tools"),
    ("Suricata", "suricata", ["suricata", "-V"], "security"),
    ("Zeek", "zeek", ["zeek", "--version"], "security"),
    ("ntopng", "ntopng", ["ntopng", "--version"], "visibility"),
    ("dnsmasq", "dnsmasq", ["dnsmasq", "--version"], "services"),
    ("Unbound", "unbound", ["unbound", "-V"], "services"),
    ("WireGuard tools", "wg", ["wg", "--version"], "vpn"),
]


def get_engines() -> list[dict]:
    out = []
    for name, binary, argv, group in ENGINES:
        path = runner.which(binary)
        ver = ""
        if path:
            r = runner.run(argv, record=False, timeout=5)
            ver = (r.stdout or r.stderr).strip().splitlines()[0][:120] if (r.stdout or r.stderr).strip() else ""
        out.append({"name": name, "binary": binary, "installed": bool(path), "path": path, "version": ver,
                    "group": group})
    return out


def system_info() -> dict:
    def read(p: str) -> str:
        try:
            with open(p) as f:
                return f.read()
        except OSError:
            return ""
    up = read("/proc/uptime").split()
    load = read("/proc/loadavg").split()
    mem = {k: int(v.split()[0]) for k, v in (l.split(":", 1) for l in read("/proc/meminfo").splitlines() if ":" in l)}
    osr = dict(l.split("=", 1) for l in read("/etc/os-release").splitlines() if "=" in l)
    ct_max = read("/proc/sys/net/netfilter/nf_conntrack_max").strip()
    ct_cnt = read("/proc/sys/net/netfilter/nf_conntrack_count").strip()
    return {
        "hostname": read("/proc/sys/kernel/hostname").strip(),
        "kernel": read("/proc/sys/kernel/osrelease").strip(),
        "os": osr.get("PRETTY_NAME", "").strip('"'),
        "uptime_sec": float(up[0]) if up else 0,
        "load": [float(x) for x in load[:3]] if load else [],
        "mem_total_kb": mem.get("MemTotal", 0),
        "mem_avail_kb": mem.get("MemAvailable", 0),
        "cpu_count": read("/proc/cpuinfo").count("processor\t:"),
        "ip_forward": read("/proc/sys/net/ipv4/ip_forward").strip() == "1",
        "conntrack_count": int(ct_cnt) if ct_cnt.isdigit() else None,
        "conntrack_max": int(ct_max) if ct_max.isdigit() else None,
    }

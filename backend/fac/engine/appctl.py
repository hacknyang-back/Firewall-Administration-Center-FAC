"""Application control (SEC-07) and application visibility (MON-07).

Enforcement layers, all generated from one catalogue (``content/apps.json``)
plus ``cfg.app_control.custom_apps``:

a) L3/L4 in nftables (``compiler/fragments/appctl.py``):
   * static address sets ``app_<id>_s4/_s6`` (catalogue/custom IPs),
   * dynamic sets ``app_<id>_4/_6`` (flags timeout) filled by dnsmasq
     ``--nftset`` (domain learning) and by Suricata active response,
   * distinctive ports (``port_exclusive``), optional QUIC block.
b) DNS: :func:`dnsmasq_nftset_lines` for the dnsmasq owner (network engines).
c) Suricata: per-app TLS SNI / HTTP host / DNS query signatures
   (:func:`suricata_rules`, classtype ``fac-app``) → visibility always,
   blocking via active response (IDS) or ``drop`` (inline IPS).

Visibility (:func:`classify`, :func:`app_stats_from_events`) maps Suricata EVE
``tls.sni`` / ``http.hostname`` / ``dns.rrname`` / ``app_proto`` and flow bytes to
applications; :func:`conntrack_app_stats` is the fallback that only needs
conntrack (IP sets + ports). :func:`ndpi_report` runs ``ndpiReader`` on a
short capture for an offline DPI report.

References: dnsmasq(8) ``--nftset`` (thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html),
nftables sets (wiki.nftables.org/wiki-nftables/index.php/Sets, Element_timeouts),
nft meta hour/day (man nft, "META EXPRESSIONS"), Suricata transforms
``dotprefix`` (docs.suricata.io/en/suricata-7.0.x/rules/transforms.html).
"""
from __future__ import annotations

import csv
import functools
import io
import ipaddress
import json
import time
from pathlib import Path

from ..models import APP_SID_BASE as SID_BASE  # + num*10 + k: the first three domains and the protocol rule
from ..models import APP_SID_MORE as SID_MORE  # + num*100_000 + k: all further domains
from ..models import FacConfig, sid_app_num  # noqa: F401

CATALOG = Path(__file__).resolve().parents[1] / "content" / "apps.json"
DAYS = {"mon": "Monday", "tue": "Tuesday", "wed": "Wednesday", "thu": "Thursday", "fri": "Friday",
        "sat": "Saturday", "sun": "Sunday"}
WELL_KNOWN = {("tcp", 80): "http", ("tcp", 443): "https", ("udp", 443): "quic", ("udp", 53): "dns",
              ("tcp", 53): "dns", ("tcp", 22): "ssh", ("tcp", 25): "smtp", ("tcp", 853): "dot",
              ("udp", 123): "ntp", ("tcp", 3389): "rdp", ("udp", 67): "dhcp", ("tcp", 8080): "http-alt",
              ("tcp", 21): "ftp", ("tcp", 23): "telnet", ("tcp", 110): "pop3", ("tcp", 143): "imap",
              ("tcp", 993): "imaps", ("tcp", 995): "pop3s", ("tcp", 587): "submission", ("udp", 51820): "wireguard",
              ("udp", 1194): "openvpn", ("tcp", 3306): "mysql", ("tcp", 5432): "postgres"}


@functools.lru_cache(maxsize=1)
def _catalog_raw() -> dict:
    return json.loads(CATALOG.read_text())


def categories() -> dict:
    return dict(_catalog_raw()["categories"])


def catalog(cfg: FacConfig | None = None) -> list[dict]:
    """Built-in apps + custom apps of ``cfg`` (custom ids override built-ins)."""
    apps = {a["id"]: dict(a, custom=False) for a in _catalog_raw()["apps"]}
    if cfg is not None:
        for c in cfg.app_control.custom_apps:
            apps[c.id] = {"id": c.id, "name": c.name or c.id, "category": c.category or "custom", "num": c.num,
                          "domains": list(c.domains), "tcp_ports": list(c.tcp_ports), "udp_ports": list(c.udp_ports),
                          "port_exclusive": bool(c.tcp_ports or c.udp_ports), "ips": list(c.ips), "app_proto": None,
                          "risk": 1, "lab": False, "description": "", "custom": True}
    return list(apps.values())


def app_index(cfg: FacConfig | None = None) -> dict[str, dict]:
    return {a["id"]: a for a in catalog(cfg)}


def validate_catalog(apps: list[dict]) -> list[str]:
    """Consistency checks used by tests and by the applier."""
    errs = []
    ids = [a["id"] for a in apps]
    nums = [a["num"] for a in apps]
    if len(set(ids)) != len(ids):
        errs.append("duplicate app ids")
    if len(set(nums)) != len(nums):
        errs.append("duplicate app nums")
    cats = set(categories())
    for a in apps:
        if a["category"] not in cats:
            errs.append(f"{a['id']}: unknown category {a['category']}")
        for d in a["domains"]:
            if d != d.lower() or d.startswith(".") or "*" in d or " " in d:
                errs.append(f"{a['id']}: bad domain {d}")
        for ip in a["ips"]:
            try:
                ipaddress.ip_network(ip, strict=False)
            except ValueError:
                errs.append(f"{a['id']}: bad ip {ip}")
        if not (a["domains"] or a["tcp_ports"] or a["udp_ports"] or a["ips"] or a.get("app_proto")):
            errs.append(f"{a['id']}: no way to identify it")
    return errs


# ------------------------------------------------------------------ names

def set_name(app_id: str, fam: int, kind: str = "") -> str:
    """kind: "" learned server addresses | "s" static addresses | "c" single connections (client . server . proto . port)"""
    return f"app_{app_id}_{kind}{fam}"


def active_rules(cfg: FacConfig) -> list:
    """Enabled app rules whose app exists, first rule per (app, scope) kept."""
    if not cfg.app_control.enabled:
        return []
    idx = app_index(cfg)
    return [r for r in cfg.app_control.rules if r.enabled and r.app in idx]


def controlled_apps(cfg: FacConfig) -> list[dict]:
    idx = app_index(cfg)
    seen: dict[str, dict] = {}
    for r in active_rules(cfg):
        seen.setdefault(r.app, idx[r.app])
    return list(seen.values())


def app_action(cfg: FacConfig, app_id: str) -> str | None:
    """``block`` when any rule blocks the app (who is blocked is decided by the ordered rules in nftables)"""
    actions = [r.action for r in active_rules(cfg) if r.app == app_id]
    return "block" if "block" in actions else actions[0] if actions else None


def names_app(cfg: FacConfig, app_id: str, name: str | None) -> bool:
    """Is ``name`` one of the domains of this app (or below one)?"""
    a = app_index(cfg).get(app_id)
    return bool(a) and match_domain(name, {d: app_id for d in a["domains"]}) is not None


# ------------------------------------------------------------------ dnsmasq

@functools.lru_cache(maxsize=1)
def dnsmasq_nftset_supported() -> bool:
    """False when the installed dnsmasq reports ``no-nftset`` (Ubuntu 22.04/24.04 builds)."""
    from . import runner
    if not runner.which("dnsmasq"):
        return True  # unknown: keep the generated config complete
    r = runner.run(["dnsmasq", "--version"], record=False)
    return "no-nftset" not in r.stdout


def dnsmasq_nftset_lines(cfg: FacConfig) -> list[str]:
    """``nftset=/dom1/dom2/4#inet#fac#app_x_4,6#inet#fac#app_x_6`` for every
    controlled app with domains. dnsmasq adds each resolved address to the
    sets, so domain-based blocking also covers CDNs/changing IPs. Only for
    apps with an active rule (the sets exist only then)."""
    if not cfg.app_control.enabled or not cfg.app_control.dns_learning:
        return []
    out = []
    for a in controlled_apps(cfg):
        if not a["domains"]:
            continue
        doms = "/".join(a["domains"])
        out.append(f"nftset=/{doms}/4#inet#fac#{set_name(a['id'], 4)},6#inet#fac#{set_name(a['id'], 6)}")
    return out


def blocked_domains(cfg: FacConfig) -> list[str]:
    """Domains of apps whose action is ``block`` (unscoped, no schedule): a DNS
    filter may answer NXDOMAIN for them (optional, used by the dnsmasq owner)."""
    out: list[str] = []
    idx = app_index(cfg)
    for r in active_rules(cfg):
        if r.action == "block" and r.src_zone == "any" and r.src == ["any"] and not r.schedule:
            out += idx[r.app]["domains"]
    return sorted(set(out))


# ------------------------------------------------------------------ suricata rules

def _content(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;")


def suricata_rules(cfg: FacConfig) -> list[str]:
    """Per-app detection rules (classtype fac-app, metadata fac_app <id>).

    Visibility rules are generated for every controlled app (any action);
    ``block`` apps carry ``fac_action block`` so active response cuts the
    connection, or adds the server address to the app's nft set when FAC's own
    resolver confirmed the name (``ids.decide_block``). ``target`` marks the
    client as the protected side. The protocol rule waits for the answer of the
    server: what a client sends does not show what the server is."""
    out = []
    for a in controlled_apps(cfg):
        act = app_action(cfg, a["id"])
        meta = f"fac_app {a['id']}" + (", fac_action block" if act == "block" else "")
        base = a["num"] * 10 + SID_BASE
        for k, d in enumerate(a["domains"]):
            c = _content("." + d)
            sid = base + k * 3 if k < 3 else SID_MORE + a["num"] * 100_000 + (k - 3) * 3
            out.append(f'alert tls any any -> any any (msg:"FAC APP {a["name"]} TLS SNI {d}"; flow:established,to_server; '
                       f'tls.sni; dotprefix; content:"{c}"; endswith; nocase; classtype:fac-app; target:src_ip; '
                       f'metadata:{meta}; sid:{sid}; rev:1;)')
            out.append(f'alert http any any -> any any (msg:"FAC APP {a["name"]} HTTP host {d}"; flow:established,to_server; '
                       f'http.host; dotprefix; content:"{c}"; endswith; classtype:fac-app; target:src_ip; '
                       f'metadata:{meta}; sid:{sid + 1}; rev:1;)')
            out.append(f'alert dns any any -> any any (msg:"FAC APP {a["name"]} DNS query {d}"; dns.query; dotprefix; '
                       f'content:"{c}"; endswith; nocase; classtype:fac-app; metadata:fac_app {a["id"]}; '
                       f'sid:{sid + 2}; rev:1;)')
        if a.get("app_proto"):
            out.append(f'alert ip any any -> any any (msg:"FAC APP {a["name"]} protocol {a["app_proto"]}"; '
                       f'app-layer-protocol:{a["app_proto"]}; flow:to_client; flowbits:isnotset,fac_{a["id"]}; '
                       f'flowbits:set,fac_{a["id"]}; classtype:fac-app; target:dest_ip; metadata:{meta}; sid:{base + 9}; rev:2;)')
    return out


# ------------------------------------------------------------------ visibility

def _suffix_index(apps: list[dict]) -> dict[str, str]:
    return {d: a["id"] for a in apps for d in a["domains"]}


def match_domain(name: str | None, suffixes: dict[str, str]) -> str | None:
    if not name:
        return None
    n = name.lower().rstrip(".")
    parts = n.split(".")
    for i in range(len(parts)):
        app = suffixes.get(".".join(parts[i:]))
        if app:
            return app
    return None


def _ip_index(apps: list[dict]) -> list[tuple]:
    out = []
    for a in apps:
        for ip in a["ips"]:
            out.append((ipaddress.ip_network(ip, strict=False), a["id"]))
    return out


def _port_index(apps: list[dict]) -> dict[tuple, str]:
    out = {}
    for a in apps:
        if not a.get("port_exclusive"):
            continue
        for proto, key in (("tcp", "tcp_ports"), ("udp", "udp_ports")):
            for p in a[key]:
                lo, _, hi = p.partition("-")
                for n in range(int(lo), int(hi or lo) + 1):
                    out.setdefault((proto, n), a["id"])
    return out


class Classifier:
    """Maps names / addresses / ports to application ids."""

    def __init__(self, cfg: FacConfig | None = None):
        apps = catalog(cfg)
        self.apps = {a["id"]: a for a in apps}
        self.suffix = _suffix_index(apps)
        self.ips = _ip_index(apps)
        self.ports = _port_index(apps)
        self.protos = {a["app_proto"]: a["id"] for a in apps if a.get("app_proto")}

    def by_name(self, name: str | None) -> str | None:
        return match_domain(name, self.suffix)

    def by_ip(self, ip: str | None) -> str | None:
        if not ip:
            return None
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, app in self.ips:
            if a.version == net.version and a in net:
                return app
        return None

    def by_port(self, proto: str | None, port) -> str | None:
        try:
            return self.ports.get(((proto or "").lower(), int(port)))
        except (TypeError, ValueError):
            return None

    def flow(self, proto, dst, dport, app_proto=None, name=None) -> str | None:
        return (self.by_name(name) or self.by_ip(dst) or self.protos.get(app_proto or "")
                or self.by_port(proto, dport))


def service_name(proto: str | None, port) -> str:
    try:
        return WELL_KNOWN.get(((proto or "").lower(), int(port)), f"{(proto or '?').lower()}/{port}")
    except (TypeError, ValueError):
        return (proto or "other").lower()


def app_stats_from_events(events: list[dict], cfg: FacConfig | None = None) -> dict:
    """Aggregate per-app bytes/flows/hits from parsed EVE events
    (``ids.parse_event`` output). Flows are attributed to an app by their
    flow_id when a dns/tls/http event of the same flow named one."""
    cl = Classifier(cfg)
    flow_app: dict = {}
    hits: dict[str, dict] = {}

    def bump(app, field, n=1):
        h = hits.setdefault(app, {"app": app, "flows": 0, "bytes": 0, "packets": 0, "hits": 0, "names": set(),
                                  "clients": set()})
        h[field] += n
        return h

    for e in events:
        t = e.get("type")
        name = e.get("sni") or e.get("host") or e.get("rrname")
        if t in ("tls", "http", "dns") and name:
            app = cl.by_name(name)
            if app:
                h = bump(app, "hits")
                h["names"].add(name.lower())
                if e.get("src"):
                    h["clients"].add(e["src"])
                if e.get("flow_id") and t != "dns":
                    flow_app[e["flow_id"]] = app
        elif t == "alert" and e.get("app_id"):
            bump(e["app_id"], "hits")
    for e in events:
        if e.get("type") != "flow":
            continue
        app = flow_app.get(e.get("flow_id")) or cl.flow(e.get("proto"), e.get("dst"), e.get("dport"), e.get("app_proto"))
        if not app:
            app = "unknown:" + (e.get("app_proto") or service_name(e.get("proto"), e.get("dport")))
        h = bump(app, "flows")
        h["bytes"] += int(e.get("bytes") or 0)
        h["packets"] += int(e.get("packets") or 0)
        if e.get("src"):
            h["clients"].add(e["src"])
    out = []
    for app, h in hits.items():
        meta = cl.apps.get(app, {})
        out.append({**h, "names": sorted(h["names"])[:10], "clients": len(h["clients"]),
                    "name": meta.get("name", app), "category": meta.get("category", "unknown"),
                    "risk": meta.get("risk", 0), "known": app in cl.apps,
                    "action": app_action(cfg, app) if cfg else None})
    out.sort(key=lambda x: (x["bytes"], x["hits"]), reverse=True)
    cats: dict[str, dict] = {}
    for a in out:
        c = cats.setdefault(a["category"], {"category": a["category"], "bytes": 0, "flows": 0, "apps": 0})
        c["bytes"] += a["bytes"]
        c["flows"] += a["flows"]
        c["apps"] += 1
    return {"apps": out, "categories": sorted(cats.values(), key=lambda c: c["bytes"], reverse=True)}


def conntrack_app_stats(sessions: list[dict], cfg: FacConfig | None = None) -> dict:
    """Fallback without Suricata: classify live conntrack entries by address
    sets and exclusive ports; others by well-known service."""
    cl = Classifier(cfg)
    agg: dict[str, dict] = {}
    for s in sessions:
        o = s.get("orig", {})
        app = cl.flow(s.get("proto"), o.get("dst"), o.get("dport"))
        key = app or "unknown:" + service_name(s.get("proto"), o.get("dport"))
        a = agg.setdefault(key, {"app": key, "sessions": 0, "bytes": 0, "packets": 0, "clients": set()})
        a["sessions"] += 1
        a["bytes"] += int(s.get("bytes") or 0)
        a["packets"] += int(s.get("packets") or 0)
        if o.get("src"):
            a["clients"].add(o["src"])
    out = []
    for k, a in agg.items():
        meta = cl.apps.get(k, {})
        out.append({**a, "clients": len(a["clients"]), "name": meta.get("name", k),
                    "category": meta.get("category", "unknown"), "known": k in cl.apps})
    out.sort(key=lambda x: x["bytes"], reverse=True)
    return {"apps": out, "source": "conntrack"}


# ------------------------------------------------------------------ nDPI offline report

def parse_ndpi_csv(text: str) -> dict:
    """Parse ``ndpiReader -C out.csv`` (one row per flow) into per-protocol totals."""
    rows = list(csv.DictReader(io.StringIO(text.lstrip("#"))))
    agg: dict[str, dict] = {}
    for r in rows:
        r = {(k or "").strip().lstrip("#"): (v or "").strip() for k, v in r.items()}
        proto = r.get("ndpi_proto") or r.get("proto_name") or r.get("protocol") or "Unknown"
        b = 0
        for k in ("c_to_s_bytes", "s_to_c_bytes", "src2dst_bytes", "dst2src_bytes"):
            try:
                b += int(r.get(k) or 0)
            except ValueError:
                pass
        a = agg.setdefault(proto, {"protocol": proto, "flows": 0, "bytes": 0, "hosts": set(), "clients": set()})
        a["flows"] += 1
        a["bytes"] += b
        sni = r.get("server_name_sni") or r.get("server_name") or r.get("host_server_name")
        if sni:
            a["hosts"].add(sni)
        if r.get("src_ip"):
            a["clients"].add(r["src_ip"])
    out = [{**a, "hosts": sorted(a["hosts"])[:10], "clients": len(a["clients"])} for a in agg.values()]
    out.sort(key=lambda x: (x["bytes"], x["flows"]), reverse=True)
    return {"flows": len(rows), "protocols": out}


NDPI_MAX_PACKETS = 200000   # per capture (full packets: bounded disk use)
NDPI_KEEP = 5                # newest nDPI pcaps kept for download, older ones deleted


def _prune_ndpi(d: Path, keep: int = NDPI_KEEP) -> None:
    caps = sorted(d.glob("ndpi-*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True)
    for p in caps[keep:]:
        p.unlink(missing_ok=True)


def ndpi_report(data_dir, ns: str | None, iface: str = "any", seconds: int = 10) -> dict:
    """Capture ``seconds`` of traffic with tcpdump inside ``ns`` and classify it
    with ndpiReader (offline DPI; nDPI 4.2 in Ubuntu 24.04 is LGPL-3.0)."""
    from . import runner
    if not runner.which("ndpiReader"):
        return {"ok": False, "error": "ndpiReader not installed (apt install libndpi-bin)"}
    if not runner.which("tcpdump"):
        return {"ok": False, "error": "tcpdump not installed"}
    seconds = max(2, min(int(seconds), 60))
    d = Path(data_dir) / "captures"
    d.mkdir(parents=True, exist_ok=True)
    stamp = int(time.time() * 1000)
    pcap, out = d / f"ndpi-{stamp}.pcap", d / f"ndpi-{stamp}.csv"
    cap = runner.run(["timeout", str(seconds), "tcpdump", "-i", iface, "-n", "-s", "0", "-U", "-Z", "root",
                      "-c", str(NDPI_MAX_PACKETS), "-w", str(pcap)], ns=ns, timeout=seconds + 10)
    if not pcap.exists():
        return {"ok": False, "error": (cap.stderr.strip() or "capture failed")[-300:]}
    try:
        r = runner.run(["ndpiReader", "-i", str(pcap), "-C", str(out), "-q"], timeout=120)
        try:
            text = out.read_text(errors="replace")
        except OSError:
            pcap.unlink(missing_ok=True)
            return {"ok": False, "error": (r.stderr.strip() or "ndpiReader failed")[-300:]}
        res = parse_ndpi_csv(text)
    finally:
        out.unlink(missing_ok=True)
        _prune_ndpi(d)
    return {"ok": True, "seconds": seconds, "interface": iface, "pcap": str(pcap), **res}

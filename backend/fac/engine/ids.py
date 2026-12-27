"""Suricata EVE ingestion, alert statistics and active response (IPS-style blocking).

* :func:`parse_event` normalises one EVE JSON record (alert, flow, dns, http,
  tls, anomaly, drop, stats, ssh) into a flat dict.
* :class:`EveMonitor` tails ``<data_dir>/suricata/<target>/log/eve.json``
  incrementally (offset + inode persisted, follows rotation/truncation),
  stores alerts in the analytics DB (``events`` table), keeps recent
  app-layer/flow records in memory, and runs **active response**:
  alerts that match ``ips.active_response`` (rule ``metadata: fac_action
  block``, SID list, severity threshold, categories) or an application with
  action ``block`` put the attacker address into an nft set with a timeout:
  ``fac_block4/6`` (global quarantine, dropped at the top of forward/input) or
  ``app_<id>_4/6`` (app server, rejected by the app_control chain). When only
  the client's words point at a server, just that client's connection is cut
  (``fac_cut4/6``, ``app_<id>_c4/6``); see :func:`decide_block`.
* :class:`BlockManager` owns manual/automatic blocks, their history and the
  re-population after each apply (the FAC table is replaced atomically, which
  empties dynamic sets).

The legacy helpers :func:`status` and :func:`alerts` (used by ``app.py``) are
kept and now prefer FAC's own EVE files.

Refs: docs.suricata.io/en/suricata-7.0.x/output/eve/eve-json-format.html,
rules/meta.html#target, wiki.nftables.org "Element timeouts".
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shlex
import threading
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

from ..models import FacConfig
from . import runner

EVE_PATHS = ["/var/log/suricata/eve.json"]
APP_LAYER = ("dns", "http", "tls", "ssh")
DATA_CHARS = 1000  # longest text of an event (URL, user agent) that is kept in the database


# ------------------------------------------------------------------ parsing

def _ts(s: str | None) -> float:
    if not s:
        return time.time()
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
    except ValueError:
        try:
            return datetime.fromisoformat(s).timestamp()
        except ValueError:
            return time.time()


def _addr(ip: str | None) -> str | None:
    """Suricata writes IPv6 addresses in full; nft, conntrack and the block list use the short form."""
    try:
        return str(ipaddress.ip_address(ip)) if ip and ":" in ip else ip
    except ValueError:
        return ip


def _flat_meta(m) -> dict:
    out = {}
    if isinstance(m, dict):
        for k, v in m.items():
            out[k] = v[0] if isinstance(v, list) and v else v
    return out


def _dns_name(d: dict) -> tuple[str | None, str | None]:
    if not isinstance(d, dict):
        return None, None
    if d.get("rrname"):
        return d.get("rrname"), d.get("rrtype")
    q = d.get("query") or d.get("queries")
    if isinstance(q, list) and q and isinstance(q[0], dict):
        return q[0].get("rrname"), q[0].get("rrtype")
    return None, None


def parse_event(e: dict) -> dict | None:
    """Normalise one EVE record; returns None for unknown/irrelevant types."""
    t = e.get("event_type")
    if not t:
        return None
    base = {"type": t, "time": e.get("timestamp"), "ts": _ts(e.get("timestamp")), "flow_id": e.get("flow_id"),
            "src": _addr(e.get("src_ip")), "sport": e.get("src_port"), "dst": _addr(e.get("dest_ip")), "dport": e.get("dest_port"),
            "proto": (e.get("proto") or "").lower() or None, "app_proto": e.get("app_proto"),
            "iface": e.get("in_iface")}
    if t == "alert":
        a = e.get("alert", {})
        meta = _flat_meta(a.get("metadata"))
        rr, _ = _dns_name(e.get("dns", {}))
        base.update({
            "sid": a.get("signature_id"), "gid": a.get("gid"), "rev": a.get("rev"), "signature": a.get("signature"),
            "category": a.get("category"), "severity": a.get("severity"), "action": a.get("action"),
            "metadata": meta, "app_id": meta.get("fac_app"), "fac_action": meta.get("fac_action"),
            "source_ip": _addr((a.get("source") or {}).get("ip")), "target_ip": _addr((a.get("target") or {}).get("ip")),
            "host": (e.get("http") or {}).get("hostname"), "url": (e.get("http") or {}).get("url"),
            "user_agent": (e.get("http") or {}).get("http_user_agent"), "sni": (e.get("tls") or {}).get("sni"),
            "rrname": rr})
        return base
    if t == "flow":
        f = e.get("flow", {})
        base.update({
            "packets": int(f.get("pkts_toserver", 0)) + int(f.get("pkts_toclient", 0)),
            "bytes": int(f.get("bytes_toserver", 0)) + int(f.get("bytes_toclient", 0)),
            "bytes_toserver": f.get("bytes_toserver", 0), "bytes_toclient": f.get("bytes_toclient", 0),
            "start": f.get("start"), "end": f.get("end"), "age": f.get("age"), "state": f.get("state"),
            "reason": f.get("reason"), "alerted": bool(f.get("alerted"))})
        return base
    if t == "dns":
        d = e.get("dns", {})
        rr, rt = _dns_name(d)
        answers = [a.get("rdata") for a in d.get("answers", []) if isinstance(a, dict) and a.get("rdata")]
        if not answers and isinstance(d.get("grouped"), dict):
            for v in d["grouped"].values():
                answers += [x for x in v if isinstance(x, str)]
        base.update({"dns_type": d.get("type"), "rrname": rr, "rrtype": rt, "rcode": d.get("rcode"),
                     "answers": answers[:8]})
        return base
    if t == "http":
        h = e.get("http", {})
        base.update({"host": h.get("hostname"), "url": h.get("url"), "method": h.get("http_method"),
                     "status": h.get("status"), "user_agent": h.get("http_user_agent"), "length": h.get("length")})
        return base
    if t == "tls":
        s = e.get("tls", {})
        base.update({"sni": s.get("sni"), "version": s.get("version"), "subject": s.get("subject"),
                     "ja3": (s.get("ja3") or {}).get("hash")})
        return base
    if t == "ssh":
        s = e.get("ssh", {})
        base.update({"client": (s.get("client") or {}).get("software_version"),
                     "server": (s.get("server") or {}).get("software_version")})
        return base
    if t == "anomaly":
        a = e.get("anomaly", {})
        base.update({"anomaly_type": a.get("type"), "event": a.get("event"), "layer": a.get("layer")})
        return base
    if t == "drop":
        base.update({"drop": e.get("drop", {})})
        return base
    if t == "stats":
        return {"type": "stats", "time": e.get("timestamp"), "ts": _ts(e.get("timestamp")),
                "stats": summarize_stats(e.get("stats", {}))}
    return None


def summarize_stats(s: dict) -> dict:
    """Pick the engine counters the GUI shows from an EVE ``stats`` record."""
    cap = s.get("capture", {})
    dec = s.get("decoder", {})
    det = s.get("detect", {})
    flow = s.get("flow", {})
    ips = s.get("ips", {})
    app = s.get("app_layer", {}).get("flow", {})
    return {
        "uptime": s.get("uptime"),
        "kernel_packets": cap.get("kernel_packets"), "kernel_drops": cap.get("kernel_drops"),
        "kernel_ifdrops": cap.get("kernel_ifdrops"),
        "nfq_accepted": ips.get("accepted"), "nfq_blocked": ips.get("blocked"), "nfq_rejected": ips.get("rejected"),
        "decoder_packets": dec.get("pkts"), "decoder_bytes": dec.get("bytes"), "decoder_invalid": dec.get("invalid"),
        "ipv4": dec.get("ipv4"), "ipv6": dec.get("ipv6"), "tcp": dec.get("tcp"), "udp": dec.get("udp"),
        "alerts": det.get("alert"), "alert_queue_overflow": det.get("alert_queue_overflow"),
        "rules_loaded": (det.get("engines") or [{}])[0].get("rules_loaded") if det.get("engines") else None,
        "rules_failed": (det.get("engines") or [{}])[0].get("rules_failed") if det.get("engines") else None,
        "flows_active": flow.get("active"), "flows_total": (flow.get("tcp") or 0) + (flow.get("udp") or 0) + (flow.get("icmpv4") or 0),
        "app_layer": {k: v for k, v in app.items() if isinstance(v, int) and v},
        "memuse": {"flow": flow.get("memuse"), "tcp": s.get("tcp", {}).get("memuse"),
                   "reassembly": s.get("tcp", {}).get("reassembly_memuse")},
    }


def parse_eve(lines: list[str], limit: int = 500) -> list[dict]:
    """Legacy helper: alerts only, newest first (fields of v0.1 kept)."""
    out = []
    for line in lines:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event_type") != "alert":
            continue
        a = e.get("alert", {})
        out.append({
            "time": e.get("timestamp"), "src": e.get("src_ip"), "sport": e.get("src_port"),
            "dst": e.get("dest_ip"), "dport": e.get("dest_port"), "proto": e.get("proto"),
            "app": e.get("app_proto"), "action": a.get("action"), "sid": a.get("signature_id"),
            "signature": a.get("signature"), "category": a.get("category"), "severity": a.get("severity"),
        })
    return out[-limit:][::-1]


# ------------------------------------------------------------------ active response (pure decision)

def _in(ip: str, nets: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for n in nets:
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if a.version == net.version and a in net:
            return True
    return False


log = logging.getLogger("fac")


def block_reason(alert: dict, cfg: FacConfig) -> str | None:
    """Why this alert should block, or None."""
    from . import appctl
    if alert.get("app_id") and cfg.app_control.enabled and appctl.app_action(cfg, alert["app_id"]) == "block":
        return f"app:{alert['app_id']}"
    ar = cfg.ips.active_response
    if not (cfg.ips.enabled and ar.enabled):
        return None
    if alert.get("app_id"):
        return None  # app-control visibility rules never quarantine hosts
    sid = alert.get("sid")
    if sid in ar.sids or sid in cfg.ips.drop_sids:
        return "sid"
    if ar.rule_metadata and alert.get("fac_action") == "block":
        return "rule-metadata"
    sev = alert.get("severity")
    if ar.severity_threshold and isinstance(sev, int) and sev <= ar.severity_threshold:
        return f"severity<={ar.severity_threshold}"
    if alert.get("category") and alert["category"] in ar.categories:
        return "category"
    return None


def attacker_ip(alert: dict, cfg: FacConfig) -> str | None:
    mode = cfg.ips.active_response.target
    if mode == "src":
        return alert.get("src")
    if mode == "dst":
        return alert.get("dst")
    # auto: the rule's 'target' keyword names the victim; Suricata then reports
    # alert.source = attacker. Without it the classic choice is the source.
    if alert.get("source_ip"):
        return alert["source_ip"]
    if alert.get("target_ip"):
        return alert["dst"] if alert["target_ip"] == alert.get("src") else alert.get("src")
    return alert.get("src")


class Evidence:
    """What the firewall itself knows about the connection behind an alert. An alert repeats what a packet
    said, and anyone on the network can send a packet: with another sender address, from the middle of a
    connection that never existed, or with the name of a server it does not go to. Read once per poll."""

    def __init__(self, data_dir, target: str):
        self.data_dir, self.target = data_dir, target
        self._conns: dict[tuple, dict] | None = None
        self._names: dict[str, set[str]] | None = None

    def connection(self, alert: dict) -> dict | None:
        """The real ends of the alert's connection (client before SNAT, server after DNAT) if both sides took
        part: TCP finished its handshake, UDP was answered. None = no proof."""
        if self._conns is None:
            self._conns = self._read_conns()
        p, a, b = alert.get("proto"), (alert.get("src"), str(alert.get("sport"))), (alert.get("dst"), str(alert.get("dport")))
        return self._conns.get((p, a, b)) or self._conns.get((p, b, a))

    def _read_conns(self) -> dict[tuple, dict]:
        from . import system
        out = {}
        for s in system.get_sessions(_ns(self.target), 1_000_000)["sessions"]:
            o, r = s["orig"], s["reply"]
            if s["proto"] not in ("tcp", "udp") or not r.get("sport") or s["unreplied"] or (s["proto"] == "tcp" and not s["assured"]):
                continue
            c = {"client": o["src"], "server": r["src"], "proto": s["proto"], "port": int(r["sport"])}
            for cl in ((o["src"], o["sport"]), (r["dst"], r["dport"])):  # as seen inside / outside of the NAT
                for sv in ((o["dst"], o["dport"]), (r["src"], r["sport"])):
                    out[(s["proto"], cl, sv)] = c
        return out

    def resolved(self, name: str, ip: str) -> bool:
        """Did FAC's own resolver answer ``name`` with this address? (its query log, ``dns_filter.log_queries``)"""
        from . import dnsfilter
        if self._names is None:
            self._names = dnsfilter.answers(self.target, self.data_dir)
        return ip in self._names.get(name.lower().rstrip("."), ())


def _blockable(ip: str, never: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local or _in(ip, never))


def decide_block(alert: dict, cfg: FacConfig, protected: list[str] | None = None, evidence=None) -> dict | None:
    """Pure: return {"ip", "set", "conn", "reason", "timeout", "app"} or None (alert only).

    ``evidence`` (:class:`Evidence`) says what the firewall itself saw:

    * without a two-way connection nothing is blocked. Exception: an alert about connection attempts whose
      SID the administrator put on the block list (``active_response.sids`` / ``drop_sids``);
    * the client side of a TCP connection is quarantined for everyone (``fac_block``);
    * the server side is quarantined, or learned as a server of the app, only when the rule matched its
      *name* and FAC's own resolver gave that name this address. Otherwise only this client loses this
      server (``conn``; ``fac_cut`` = the pair, ``app_<id>_c`` = the pair with protocol and port)."""
    from . import appctl
    reason = block_reason(alert, cfg)
    if not reason or alert.get("app_proto") == "dns":  # a question about a name says nothing against the DNS server
        return None
    ar = cfg.ips.active_response
    never = list(ar.never_block)
    fixed = never + list(protected or [])
    app = alert.get("app_id") if reason.startswith("app:") else None
    timeout = cfg.app_control.learned_timeout_sec if app else ar.block_timeout_sec
    base = {"reason": reason, "app": app, "timeout": timeout, "conn": None}
    conn = evidence.connection(alert) if evidence else None

    def quarantine(ip: str | None) -> dict | None:
        return {**base, "ip": ip, "set": f"fac_block{ipaddress.ip_address(ip).version}"} if ip and _blockable(ip, fixed) else None

    if conn is None:
        attempt = reason == "sid" and not alert.get("app_proto") and attacker_ip(alert, cfg) == alert.get("src")
        return quarantine(alert.get("src")) if attempt else None
    server, fam = conn["server"], ipaddress.ip_address(conn["server"]).version
    from_client = (alert.get("proto"), alert.get("dst"), str(alert.get("dport"))) == (conn["proto"], server, str(conn["port"])) \
        or (alert.get("src") == conn["client"])
    if not app and (attacker_ip(alert, cfg) == alert.get("src")) == from_client:  # the offender opened the connection
        return quarantine(conn["client"]) if conn["proto"] == "tcp" or reason == "sid" else None
    if not _blockable(server, fixed) or _in(conn["client"], never):
        return None
    name = alert.get("sni") or alert.get("host")
    by_name = appctl.names_app(cfg, app, name) if app else (alert.get("metadata") or {}).get("fac_match") == "name"
    if name and by_name and evidence.resolved(name, server):
        return {**base, "ip": server, "set": appctl.set_name(app, fam)} if app else quarantine(server)
    return {**base, "ip": server, "conn": conn, "set": appctl.set_name(app, fam, "c") if app else f"fac_cut{fam}"}


# ------------------------------------------------------------------ blocks

SET_RE = r"^(fac_block[46]|fac_cut[46]|app_[a-z][a-z0-9_]{0,23}_c?[46])$"
MAX_AUTO_BLOCKS, MAX_AUTO_CUTS, MAX_CUTS_PER_CLIENT = 1000, 4000, 256  # automatic entries; the oldest make room


_BLOCK_LOCKS: dict[str, threading.RLock] = {}
_BLOCK_LOCKS_GUARD = threading.Lock()


def _block_lock(d: Path) -> threading.RLock:
    """One lock per data dir: every BlockManager instance (EVE poller, API
    requests, sampler, applier) read-modify-writes the same JSON file."""
    key = str(Path(d).resolve())
    with _BLOCK_LOCKS_GUARD:
        return _BLOCK_LOCKS.setdefault(key, threading.RLock())


def holds_connections(set_name: str) -> bool:
    """Sets of (client . server) or (client . server . protocol . port) instead of addresses."""
    return bool(re.search(r"^fac_cut|_c[46]$", set_name))


try:
    _BOOT = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
except OSError:  # pragma: no cover
    _BOOT = ""


def seconds_left(entry: dict) -> float | None:
    """Until a block ends; None = it stays. The kernel counts its own seconds, so a clock that is set (NTP, by hand) must not
    end a block in the list that is still in force, or keep one there that is over. After a reboot only the date is left."""
    if not entry.get("expires"):
        return None
    if entry.get("boot") == _BOOT and entry.get("until"):
        return entry["until"] - time.monotonic()
    return entry["expires"] - time.time()


def _over(entry: dict) -> bool:
    left = seconds_left(entry)
    return left is not None and left <= 0


def element(entry: dict) -> str:
    """The nft set element of a block: an address, or for a cut connection the pair / pair with protocol and port."""
    if not entry.get("client"):
        return entry["ip"]
    pair = f"{entry['client']} . {entry['ip']}"
    return f"{pair} . {entry['proto']} . {entry['port']}" if entry["set"].startswith("app_") else pair


def _command(verb: str, entry: dict, timeout: int = 0) -> list[str]:
    el = element(entry) + (f" timeout {int(timeout)}s" if timeout and timeout > 0 else "")
    return [verb, "element", "inet", "fac", entry["set"], "{ " + el + " }"]


def without_blocks(table: str) -> str:
    """The ruleset ``table`` without the blocks of its time: a saved one brings them along, and the list decides what is blocked now.
    Not with "flush set" behind the table: nft 1.0.9 (Ubuntu 24.04) dies when one file fills a set and flushes it."""
    return re.sub(r"(^[ \t]*set (?:fac_(?:block|cut)[46]|app_\w+_c[46]) \{[^{}]*?)^[ \t]*elements = \{[^{}]*\}[ \t]*\n", r"\1", table, flags=re.M)


class ListDamaged(OSError):
    """The list of blocks cannot be read, and the kernel cannot be asked either."""


class BlockManager:
    """Manual and automatic address blocks in nft sets, with history."""
    lost: dict[str, str] = {}  # list file -> why blocks may be gone; ApplyManager takes it from here and tells the administrator

    def __init__(self, data_dir):
        self.dir = Path(data_dir) / "security"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = _block_lock(self.dir)

    def _path(self, target: str) -> Path:
        return self.dir / f"blocks-{target}.json"

    def _load(self, target: str) -> dict:
        p = self._path(target)
        try:
            st = json.loads(p.read_text())
            if isinstance(st["active"], dict) and isinstance(st["history"], list):
                return st
            raise ValueError("not a list of blocks")
        except FileNotFoundError:
            return {"active": {}, "history": []}
        except (OSError, ValueError, KeyError, TypeError) as e:
            return self._adopt(target, e)

    def _adopt(self, target: str, why: Exception) -> dict:
        """The list cannot be read: "unreadable" is not "nothing is blocked". The kernel still knows the blocks, so they are
        taken from there, and the damaged file is kept. Addresses in the set of an application may also have been learned from
        DNS: they stay in the kernel until their time is over, without an entry here."""
        log.error("the list of blocks of %s is damaged (%s); it is made again from the kernel", target, why)
        now, active, kernel = time.time(), {}, _kernel_timeouts(_ns(target))
        if kernel is None:   # neither is readable: nothing may be written or released on a guess
            raise ListDamaged(f"the list of blocks is damaged ({why}) and the kernel could not be read; nothing was changed")
        if not any(name.startswith("fac_block") for name in kernel):  # no table of FAC, or only the lockdown: nothing to take them from
            BlockManager.lost[str(self._path(target))] = f"the list was damaged and the kernel had no blocks to take over ({why})"
        for name, els in kernel.items():
            for el, left in els.items() if name.startswith("fac_block") or holds_connections(name) else ():
                client, ip, proto, port = [*el.split(" . "), None, None][:4] if " . " in el else ("", el, None, None)
                e = {"ip": ip, "set": name, "reason": "the list was damaged, this block was found in the kernel", "source": "auto" if client else "manual",
                     "since": now, "expires": now + left if left else None, "until": time.monotonic() + left if left else None, "boot": _BOOT, "timeout": left or 0,
                     "app": None, "user": "system", "sid": None, "signature": None, "applied": True, "error": None}
                e |= {"client": client, "proto": proto, "port": int(port) if port else None} if client else {}
                active[self._key(e)] = e
        st = {"active": active, "history": [{**e, "event": "block", "time": now} for e in active.values()]}
        try:
            keep = self._path(target).with_suffix(".damaged")
            keep.unlink(missing_ok=True)
            os.link(self._path(target), keep)   # a second name: when the disk is full the damaged list stays, and is read as damaged again
            self._save(target, st)
        except OSError as e:
            log.error("the list of blocks was not written: %s", e)
        return st

    def _save(self, target: str, st: dict) -> None:
        st["history"] = st["history"][-1000:]
        tmp = self._path(target).with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            with open(tmp, "w") as f:
                f.write(json.dumps(st))
                f.flush()
                os.fsync(f.fileno())  # a power loss leaves the old or the new list, never an empty one
            tmp.replace(self._path(target))
        finally:
            tmp.unlink(missing_ok=True)

    @staticmethod
    def _key(entry: dict) -> str:
        return f"{entry['set']}|{element(entry)}"

    @staticmethod
    def _nft(ns, changes: list[tuple[str, dict, int]]) -> list[str | None]:
        """Run ``(verb, entry, timeout)`` changes; one error text (or None) per change. Several changes go to
        the kernel as one transaction; when it is refused, each half is tried on its own."""
        if len(changes) > 1:
            lines = []
            for verb, e, t in changes:  # deleting needs an element that is there; adding must not keep an old timeout
                lines += [_command("add", e), _command("delete", e)] + ([_command("add", e, t)] if verb == "add" else [])
            if runner.run(["nft", "-f", "-"], ns=ns, input="".join(" ".join(x) + "\n" for x in lines), timeout=60).ok:
                return [None] * len(changes)
            half = len(changes) // 2
            return BlockManager._nft(ns, changes[:half]) + BlockManager._nft(ns, changes[half:])
        for verb, e, t in changes:
            r = runner.run(["nft", *_command("delete", e)], ns=ns, record=verb == "delete")
            if verb == "add":
                r = runner.run(["nft", *_command("add", e, t)], ns=ns)
            gone = verb == "delete" and "No such file" in r.stderr  # expired, or no table
            return [None if r.ok or gone else r.stderr.strip()[:200] or "nft failed"]
        return []

    def add(self, target: str, ip: str, reason: str = "manual", source: str = "manual", timeout: int = 3600,
            set_name: str | None = None, alert: dict | None = None, app: str | None = None, user: str = "system",
            conn: dict | None = None) -> dict:
        e = self.add_many(target, [{"ip": ip, "set": set_name, "reason": reason, "timeout": timeout, "app": app, "conn": conn,
                                    "alert": alert}], source=source, user=user)[0]
        return {"ok": e["applied"], "entry": e, "command": shlex.join(["nft", *_command("add", e, timeout)]), "error": e["error"]}

    def add_many(self, target: str, items: list[dict], source: str = "auto", user: str = "system", new_only: bool = False) -> list[dict]:
        """Add blocks with one write to the kernel, one to the list and one to the event log. ``new_only``
        skips what is blocked already."""
        now = time.time()
        entries: dict[str, dict] = {}
        for i in items:
            a = ipaddress.ip_address(i["ip"])  # raises ValueError for bad input
            name = i.get("set") or f"fac_block{a.version}"
            c = i.get("conn") or {}
            if not re.match(SET_RE, name) or not name.endswith(str(a.version)) or bool(c) != holds_connections(name):
                raise ValueError("invalid set for this address family")
            t, al = i["timeout"], i.get("alert") or {}
            e = {"ip": str(a), "set": name, "reason": i["reason"], "source": source, "since": now,
                 "expires": now + t if t else None, "until": time.monotonic() + t if t else None, "boot": _BOOT, "timeout": t, "app": i.get("app"), "user": user,
                 "sid": al.get("sid"), "signature": al.get("signature"), "applied": True, "error": None}
            if c:
                e.update(client=str(ipaddress.ip_address(c["client"])), proto=c["proto"], port=int(c["port"]))
            entries.setdefault(self._key(e), e)
        with self.lock:
            st = self._load(target)
            if new_only:
                old = {k: e for k, e in st["active"].items() if not _over(e)}
                entries = {k: e for k, e in entries.items() if k not in old}
            if not entries:
                return []
            st["active"].update(entries)
            evicted = self._make_room(st) if source == "auto" else []
            put = [(k, e) for k, e in entries.items() if k in st["active"]]
            errors = self._nft(_ns(target), [("delete", e, 0) for e in evicted if self._key(e) not in entries] +
                               [("add", e, e["timeout"]) for _, e in put])
            for (_, e), err in zip(put, errors[len(errors) - len(put):]):
                e.update(applied=err is None, error=err)
            stuck = [e for e, err in zip([e for e in evicted if self._key(e) not in entries], errors) if err]
            for e in stuck:  # still blocked in the kernel: it stays on the list, the next one makes room again
                st["active"].setdefault(self._key(e), e)
            evicted = [e for e in evicted if not any(e is x for x in stuck)]
            st["history"] += [{**e, "event": "block", "time": now} for e in entries.values()]
            st["history"] += [{**e, "event": "expired", "time": now} for e in evicted]
            self._save(target, st)
        _db_events(self.dir.parent, target, [
            {"kind": "block", "ts": now, "src": e["ip"], "dst": e.get("client"), "action": e["set"], "signature": e["signature"] or e["reason"],
             "sid": e["sid"], "app": e["app"], "data": {"reason": e["reason"], "source": source, "timeout": e["timeout"], "applied": e["applied"]}}
            for e in entries.values()])
        return list(entries.values())

    @staticmethod
    def _make_room(st: dict) -> list[dict]:
        """Drop the oldest automatic entries above the limits; returns them."""
        auto = sorted(((k, e) for k, e in st["active"].items() if e["source"] == "auto"), key=lambda x: x[1]["since"])
        out: list[dict] = []

        def cap(group: list, limit: int) -> None:
            for k, _ in group[:max(0, len(group) - limit)]:
                out.append(st["active"].pop(k))
        cap([x for x in auto if not x[1].get("client")], MAX_AUTO_BLOCKS)
        per: dict[str, list] = {}
        for x in auto:
            if x[1].get("client"):
                per.setdefault(x[1]["client"], []).append(x)
        for group in per.values():
            cap(group, MAX_CUTS_PER_CLIENT)
        cap([x for x in auto if x[1].get("client") and x[0] in st["active"]], MAX_AUTO_CUTS)
        return out

    def remove(self, target: str, ip: str, set_name: str | None = None, user: str = "admin", source: str | None = None,
               client: str | None = None) -> dict:
        """``source``: take only blocks of this origin back (an AI undo leaves the block of a person alone).
        ``client``: release this client only; without it, connections that were cut to this address are released with it."""
        ip = str(ipaddress.ip_address(ip))
        with self.lock:
            st = self._load(target)
            mine = [(k, e) for k, e in st["active"].items() if e["ip"] == ip and set_name in (None, e["set"]) and source in (None, e["source"])
                    and client in (None, e.get("client"))]
            foreign = not mine and bool(set_name) and not holds_connections(set_name)
            if foreign:  # not ours but present in the kernel: still remove
                e = {"ip": ip, "set": set_name}
                r = runner.run(["nft", *_command("delete", e)], ns=_ns(target))
                errors = [None if r.ok or "No such file" in r.stderr else r.stderr.strip()[:200] or "nft failed"]
                removed = [e] if r.ok else []
            else:
                errors = self._nft(_ns(target), [("delete", e, 0) for _, e in mine])
                removed = []
                for (k, e), err in zip(mine, errors):
                    if err is None:  # otherwise still blocked: keep the record
                        del st["active"][k]
                        removed.append(e)
                        st["history"].append({**e, "event": "unblock", "time": time.time(), "user": user})
                self._save(target, st)
        errors = [x for x in errors if x]
        _db_events(self.dir.parent, target, [{"kind": "unblock", "ts": time.time(), "src": ip, "dst": e.get("client"), "action": e["set"],
                                              "signature": "unblock", "data": {"user": user}} for e in removed])
        return {"ok": not errors and bool(removed or source), "removed": removed, "error": errors[0] if errors else None}

    def prune(self, target: str) -> None:
        now = time.time()
        with self.lock:
            st = self._load(target)
            changed = False
            for k, e in list(st["active"].items()):
                if _over(e):
                    del st["active"][k]
                    st["history"].append({**e, "event": "expired", "time": min(now, e["expires"])})
                    changed = True
            if changed:
                self._save(target, st)

    def active(self, target: str) -> "list[dict]":
        """The blocks that are in force, without asking the kernel."""
        with self.lock:
            return [e for e in self._load(target)["active"].values() if not _over(e)]

    def list(self, target: str, history: int = 100) -> dict:
        self.prune(target)
        with self.lock:
            st = self._load(target)
        kernel = kernel_set_elements(_ns(target))
        active = []
        for e in st["active"].values():
            active.append({**e, "in_kernel": element(e) in kernel.get(e["set"], set()),
                           "remaining": None if (left := seconds_left(e)) is None else max(0, int(left))})
        known = {(e["set"], e["ip"]) for e in active}
        foreign = [{"set": s, "ip": ip} for s, ips in kernel.items() for ip in ips
                   if (s, ip) not in known and s.startswith("fac_block")]
        active.sort(key=lambda e: e["since"], reverse=True)
        return {"target": target, "active": active, "kernel_only": foreign,
                "history": list(reversed(st["history"][-history:]))}

    def is_blocked(self, target: str, ip: str, set_name: str | None = None) -> bool:
        with self.lock:
            st = self._load(target)
        return any(e["ip"] == ip and (set_name is None or e["set"] == set_name) and not _over(e) for e in st["active"].values())

    def script(self, target: str, never_block: list[str], table: str) -> str:
        """nft lines that put the blocks of the list into the ruleset ``table``: as far as it has the sets, without automatic
        blocks of addresses that must not be blocked (any more). :meth:`resync` does the bookkeeping afterwards."""
        with self.lock:
            st = self._load(target)
        sets: dict[str, list[str]] = {}
        for e in st["active"].values():
            if _over(e) or not re.match(SET_RE, e["set"]) or f"set {e['set']} {{" not in table:
                continue
            if e["source"] == "auto" and (_in(e["ip"], never_block) or _in(e.get("client") or "", never_block)):
                continue
            left = seconds_left(e)
            sets.setdefault(e["set"], []).append(element(e) + (f" timeout {max(1, round(left))}s" if left else ""))
        return "".join(f"add element inet fac {s} {{ {', '.join(els)} }}\n" for s, els in sets.items())

    def resync(self, target: str, never_block: list[str] | None = None) -> dict:
        """Make the sets in the kernel match the list. The FAC table was replaced (its sets are empty) or an
        older one came back (with blocks that were released since). Automatic blocks of addresses that are
        on ``never_block`` now are released; sets the current rules do not have are left out."""
        self.prune(target)
        ns = _ns(target)
        now = time.time()
        with self.lock:
            st = self._load(target)
            never = never_block or []
            for k, e in list(st["active"].items()):
                if e["source"] == "auto" and (_in(e["ip"], never) or _in(e.get("client") or "", never)):
                    st["history"].append({**st["active"].pop(k), "event": "unblock", "time": now, "user": "never_block"})
            released = {(e["set"], element(e)) for e in st["history"] if e["event"] != "block"}
            kernel = _kernel_sets(ns)
            if kernel is None:  # no FAC table: the next apply calls this again
                self._save(target, st)
                return {"restored": 0, "failed": len(st["active"])}
            changes: list[tuple[str, dict, int]] = []
            want = {(e["set"], element(e)) for e in st["active"].values()}
            for name, els in kernel.items():
                if re.match(SET_RE, name):
                    for el in els:
                        # a server address may also have been learned by the DNS service: only released ones go
                        if (name, el) not in want and (not name.startswith("app_") or holds_connections(name) or (name, el) in released):
                            changes.append(("delete", {"set": name, "ip": el}, 0))
            drop = len(changes)
            for e in st["active"].values():
                if not kernel or e["set"] in kernel and element(e) not in kernel[e["set"]]:
                    changes.append(("add", e, max(1, round(left)) if (left := seconds_left(e)) else 0))
            errors = self._nft(ns, changes)
            self._save(target, st)
        failed = sum(1 for x in errors if x)
        return {"restored": len(changes) - drop - sum(1 for x in errors[drop:] if x), "failed": failed}


def _kernel_timeouts(ns) -> dict[str, dict[str, int]] | None:
    """Set -> element -> seconds until the kernel drops it (0 = never). None = it could not be read; no FAC table = no set."""
    r = runner.run(["nft", "-j", "list", "table", "inet", "fac"], ns=ns, record=False)
    out: dict[str, dict[str, int]] = {}
    try:
        if not r.ok:
            return {} if "No such file" in r.stderr else None
        items = json.loads(r.stdout)["nftables"]
    except (ValueError, KeyError):
        return None
    for s in (i["set"] for i in items if "set" in i):
        out.setdefault(s["name"], {})
        for el in s.get("elem", []) or []:
            inner = el.get("elem", {}) if isinstance(el, dict) else {}
            v = inner.get("val") if inner else el
            v = " . ".join(map(str, v["concat"])) if isinstance(v, dict) and "concat" in v else v
            if isinstance(v, str):
                out[s["name"]][v] = inner.get("expires") or 0
    return out


def kernel_set_elements(ns) -> dict[str, set[str]]:
    """Elements of fac_block*/fac_cut*/app_* sets currently in the kernel (concatenations as "a . b")."""
    return _kernel_sets(ns) or {}


def _kernel_sets(ns) -> dict[str, set[str]] | None:
    # nft 1.0.2 (Ubuntu 22.04) omits elements in "list sets"; "list table" includes them
    r = runner.run(["nft", "-j", "list", "table", "inet", "fac"], ns=ns, record=False)
    out: dict[str, set[str]] = {}
    if not r.ok:
        return None
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return None
    for item in data.get("nftables", []):
        s = item.get("set")
        if not s or s.get("table") != "fac":
            continue
        els = set()
        for el in s.get("elem", []) or []:
            v = el
            if isinstance(el, dict) and "concat" not in el:
                v = el.get("elem", {}).get("val") if "elem" in el else el.get("prefix", {}).get("addr")
            if isinstance(v, dict) and "concat" in v:
                v = " . ".join(str(x) for x in v["concat"])
            if isinstance(v, str):
                els.add(v)
        out[s.get("name")] = els
    return out


def _ns(target: str) -> str | None:
    if target == "host":
        return None
    if target == "lab":
        return "fac-fw"
    raise ValueError("target must be host or lab")


def _db_events(data_dir, target: str, evs: list[dict]) -> None:
    if not evs:
        return
    try:
        from .analytics import get_db
        get_db(data_dir).add_events(target, evs)
    except Exception:  # analytics must never break blocking
        pass


# ------------------------------------------------------------------ EVE monitor

class EveMonitor:
    """Incremental EVE reader for one target. A large eve.json becomes eve.json.1 (one old part is kept)."""

    RECENT = 3000
    ROTATE_BYTES = 100 * 1024 * 1024

    def __init__(self, data_dir, target: str, cfg_provider=None):
        from . import suricata
        self.data_dir = Path(data_dir)
        self.target = target
        self.path = suricata.paths(data_dir, target)["eve"]
        self.old_path = self.path.with_name("eve.json.1")
        self.state_path = suricata.paths(data_dir, target)["base"] / "eve.offset"
        self.cfg_provider = cfg_provider
        self.lock = threading.RLock()
        self.recent: dict[str, deque] = {k: deque(maxlen=self.RECENT) for k in ("flow", "dns", "http", "tls", "ssh", "anomaly", "drop")}
        self.counts: Counter = Counter()
        self.last_stats: dict | None = None
        self.last_poll = 0.0
        self.blocks = BlockManager(data_dir)
        self._protected_cache: tuple[float, list[str]] = (0, [])
        st = {}
        try:
            st = json.loads(self.state_path.read_text())
        except (OSError, ValueError):
            pass
        self.inode, self.offset = st.get("inode"), st.get("offset", 0)

    def _protected(self, cfg=None) -> list[str]:
        """Addresses active response must never block: the firewall itself, its
        gateways (live default/FAC route next hops), DNS upstreams (host) and
        the clients of authenticated GUI sessions. Spoofed-source alerts (e.g.
        the stateless SYN-scan rule) could otherwise cut DNS or routing."""
        t, v = self._protected_cache
        if time.time() - t < 60:
            return v
        from . import network, system
        ns = _ns(self.target)
        out: list[str] = []
        try:
            for l in system.get_links(ns):
                out += [a.split("/")[0] for a in l.get("addresses", [])]
        except Exception:
            pass
        for fam in ("-4", "-6"):
            try:
                r = runner.run(["ip", fam, "-j", "route", "show"], ns=ns, record=False, timeout=5)
                for rt in json.loads(r.stdout or "[]"):
                    out += [h["gateway"] for h in [rt, *rt.get("nexthops", [])] if h.get("gateway")]
            except (ValueError, TypeError):
                pass
        if cfg is not None:
            out += [r.gateway for r in cfg.routes if r.gateway]
            if self.target == "host":
                out += [u.split("#")[0] for u in cfg.dns_filter.upstream]
        out += network.mgmt_clients()
        out = sorted(set(out))
        self._protected_cache = (time.time(), out)
        return out

    def resync_blocks(self, cfg) -> dict:
        """After the FAC table was replaced or restored (see :meth:`BlockManager.resync`)."""
        self._protected_cache = (0, [])
        return self.blocks.resync(self.target, [*cfg.ips.active_response.never_block, *self._protected(cfg)])

    def block_script(self, cfg, table: str) -> str:
        """The current blocks as part of the ruleset that is about to be loaded (see :meth:`BlockManager.script`)."""
        self._protected_cache = (0, [])
        return self.blocks.script(self.target, [*cfg.ips.active_response.never_block, *self._protected(cfg)], table)

    def _save_offset(self) -> None:
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps({"inode": self.inode, "offset": self.offset}))
        except OSError:
            pass

    def poll(self, max_bytes: int = 32 * 1024 * 1024) -> dict:
        """Read new EVE lines; returns {"lines", "alerts", "blocks"}."""
        with self.lock:
            res = {"lines": 0, "alerts": 0, "blocks": []}
            if self.cfg_provider is None:  # an alert is read once: not before the configuration that decides about it is known
                return res
            path, stt = self._source()
            if stt is None:
                return res
            if self.inode != stt.st_ino or stt.st_size < self.offset:  # rotated or truncated
                self.inode, self.offset = stt.st_ino, 0
            if stt.st_size == self.offset:
                self.last_poll = time.time()
                self._rotate()
                return res
            closed = path == self.old_path and self.path.exists()  # checked before reading: nothing is added after this
            with open(path, "rb") as f:
                f.seek(self.offset)
                chunk = f.read(max_bytes)
            end = chunk.rfind(b"\n")
            if end < 0:
                if closed:  # this line never gets finished: go on with the new file
                    self.offset += len(chunk)
                    self._save_offset()
                return res
            self.offset += end + 1
            cfg = self.cfg_provider()
            alerts = []
            for raw in chunk[:end].splitlines():
                try:
                    e = json.loads(raw)
                except ValueError:
                    continue
                ev = parse_event(e)
                if not ev:
                    continue
                res["lines"] += 1
                self.counts[ev["type"]] += 1
                if self._keep(ev):
                    alerts.append(ev)
            res["alerts"] = len(alerts)
            res["blocks"] = self._respond(alerts, cfg)
            self._rotate()
            self._save_offset()
            self.last_poll = time.time()
            return res

    def _source(self) -> tuple[Path, os.stat_result | None]:
        """The file to read now: the rotated part until its last line is read, then eve.json."""
        cur = None
        for p in (self.old_path, self.path):
            try:
                cur = os.stat(p)
            except OSError:
                continue
            if p == self.path or (cur.st_ino == self.inode and (cur.st_size > self.offset or not self.path.exists())):
                return p, cur
        return self.path, None

    def _rotate(self) -> None:
        """Suricata opens a new eve.json at its next event; until then it still writes to the renamed file.
        The size on the disk counts, not what has been read: at most two parts exist, also when events come
        faster than they are read (the older, unread part is then given up)."""
        from . import suricata
        try:
            cur = os.stat(self.path)
            if cur.st_size < self.ROTATE_BYTES:
                return
            if cur.st_ino != self.inode:  # the old part is still being read
                if cur.st_size < 2 * self.ROTATE_BYTES:
                    return
                self.inode, self.offset = cur.st_ino, 0
            os.replace(self.path, self.old_path)
        except OSError:  # renamed before, but Suricata has not opened the new file yet: ask again
            if self.offset < self.ROTATE_BYTES:
                return
        suricata.sc(self.data_dir, self.target, "reopen-log-files")

    def _keep(self, ev: dict) -> bool:
        """Remember the event for the live views; True = an alert."""
        t = ev["type"]
        if t == "stats":
            self.last_stats = ev
        elif t in self.recent:
            self.recent[t].append(ev)
        return t == "alert"

    def _respond(self, alerts: list[dict], cfg) -> list[dict]:
        """Store the alerts of one poll and block what the configuration says; returns the new blocks."""
        _db_events(self.data_dir, self.target, [{
            "kind": "app" if ev.get("app_id") else "alert", "ts": ev["ts"], "severity": ev.get("severity"), "src": ev.get("src"),
            "dst": ev.get("dst"), "sport": ev.get("sport"), "dport": ev.get("dport"), "proto": ev.get("proto"), "sid": ev.get("sid"),
            "signature": ev.get("signature"), "category": ev.get("category"), "action": ev.get("action"), "app": ev.get("app_id"),
            "data": {k: v[:DATA_CHARS] if isinstance(v, str) else v for k in (
                "app_proto", "host", "url", "user_agent", "sni", "rrname", "flow_id", "source_ip", "target_ip", "iface", "fac_action")
                if (v := ev.get(k))}} for ev in alerts])
        if cfg is None or not alerts:
            return []
        evidence, protected = Evidence(self.data_dir, self.target), self._protected(cfg)
        found = [{**d, "alert": ev} for ev in alerts if (d := decide_block(ev, cfg, protected, evidence))]
        return self.blocks.add_many(self.target, found, new_only=True) if found else []

    # -------------------------------------------------- queries
    def recent_events(self, types=("dns", "http", "tls"), limit: int = 200, q: str = "") -> list[dict]:
        out = []
        for t in types:
            out += list(self.recent.get(t, []))
        if q:
            ql = q.lower()
            out = [e for e in out if ql in json.dumps(e).lower()]
        out.sort(key=lambda e: e["ts"], reverse=True)
        return out[:limit]

    def all_recent(self) -> list[dict]:
        out = []
        for d in self.recent.values():
            out += list(d)
        return out


_MONITORS: dict[tuple[str, str], EveMonitor] = {}
_MLOCK = threading.Lock()


def get_monitor(data_dir, target: str, cfg_provider=None) -> EveMonitor:
    key = (str(Path(data_dir).resolve()), target)
    with _MLOCK:
        m = _MONITORS.get(key)
        if m is None:
            m = _MONITORS[key] = EveMonitor(data_dir, target, cfg_provider)
        elif cfg_provider is not None:
            m.cfg_provider = cfg_provider
        return m


# ------------------------------------------------------------------ legacy API (app.py)

def _tail(path: str, max_bytes: int = 4_000_000) -> list[str]:
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
                f.readline()
            return f.read().decode(errors="replace").splitlines()
    except OSError:
        return []


def _eve_candidates() -> list[str]:
    dd = Path(os.environ.get("FAC_DATA_DIR", "/var/lib/fac"))
    return [str(dd / "suricata" / "host" / "log" / "eve.json"), str(dd / "suricata" / "lab" / "log" / "eve.json"),
            *EVE_PATHS]


def status() -> dict:
    installed = bool(runner.which("suricata"))
    running = False
    if installed:
        r = runner.run(["pgrep", "-x", "Suricata-Main"], record=False)
        r2 = runner.run(["pgrep", "-x", "suricata"], record=False)
        running = r.ok or r2.ok
    eve = next((p for p in _eve_candidates() if os.path.exists(p)), None)
    return {"installed": installed, "running": running, "eve": eve}


def alerts(limit: int = 300) -> dict:
    st = status()
    if not st["eve"]:
        return {**st, "alerts": [], "summary": {}}
    al = parse_eve(_tail(st["eve"]), limit)
    return {**st, "alerts": al,
            "summary": {"by_signature": Counter(a["signature"] for a in al).most_common(10),
                        "by_src": Counter(a["src"] for a in al).most_common(10),
                        "by_severity": Counter(a["severity"] for a in al)}}

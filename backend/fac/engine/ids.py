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
  ``app_<id>_4/6`` (app server, rejected by the app_control chain).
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
import os
import threading
import time
from collections import Counter, deque
from datetime import datetime
from pathlib import Path

from ..models import FacConfig
from . import runner

EVE_PATHS = ["/var/log/suricata/eve.json"]
APP_LAYER = ("dns", "http", "tls", "ssh")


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
            "src": e.get("src_ip"), "sport": e.get("src_port"), "dst": e.get("dest_ip"), "dport": e.get("dest_port"),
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
            "source_ip": (a.get("source") or {}).get("ip"), "target_ip": (a.get("target") or {}).get("ip"),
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
    if ar.rule_metadata and alert.get("fac_action") == "block":
        return "rule-metadata"
    if sid in ar.sids or sid in cfg.ips.drop_sids:
        return "sid"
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


def decide_block(alert: dict, cfg: FacConfig, protected: list[str] | None = None) -> dict | None:
    """Pure: return {"ip", "set", "reason", "timeout", "app"} or None."""
    reason = block_reason(alert, cfg)
    if not reason:
        return None
    ip = attacker_ip(alert, cfg)
    if not ip:
        return None
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if a.is_loopback or a.is_unspecified or a.is_multicast or a.is_link_local:
        return None
    ar = cfg.ips.active_response
    if _in(ip, list(ar.never_block) + list(protected or [])):
        return None
    fam = a.version
    if reason.startswith("app:"):
        from . import appctl
        app = reason[4:]
        # App sets hold *server* addresses. DNS-protocol app alerts carry the
        # resolver as dst and the client as src: neither is the app server, so
        # leave those to dnsmasq nftset learning.
        if (alert.get("app_proto") or alert.get("app")) == "dns" or str(alert.get("dport")) == "53" \
                or str(alert.get("sport")) == "53":
            return None
        ip = alert.get("dst") or ip
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if _in(ip, list(ar.never_block) + list(protected or [])):
            return None
        fam = a.version
        return {"ip": ip, "set": appctl.set_name(app, fam), "reason": reason, "app": app,
                "timeout": cfg.app_control.learned_timeout_sec}
    return {"ip": ip, "set": f"fac_block{fam}", "reason": reason, "app": None, "timeout": ar.block_timeout_sec}


# ------------------------------------------------------------------ blocks

SET_RE = r"^(fac_block[46]|app_[a-z][a-z0-9_]{0,23}_[46])$"


_BLOCK_LOCKS: dict[str, threading.RLock] = {}
_BLOCK_LOCKS_GUARD = threading.Lock()


def _block_lock(d: Path) -> threading.RLock:
    """One lock per data dir: every BlockManager instance (EVE poller, API
    requests, sampler, applier) read-modify-writes the same JSON file."""
    key = str(Path(d).resolve())
    with _BLOCK_LOCKS_GUARD:
        return _BLOCK_LOCKS.setdefault(key, threading.RLock())


class BlockManager:
    """Manual and automatic address blocks in nft sets, with history."""

    def __init__(self, data_dir):
        self.dir = Path(data_dir) / "security"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = _block_lock(self.dir)

    def _path(self, target: str) -> Path:
        return self.dir / f"blocks-{target}.json"

    def _load(self, target: str) -> dict:
        try:
            return json.loads(self._path(target).read_text())
        except (OSError, ValueError):
            return {"active": {}, "history": []}

    def _save(self, target: str, st: dict) -> None:
        st["history"] = st["history"][-1000:]
        tmp = self._path(target).with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(json.dumps(st))
        tmp.replace(self._path(target))

    @staticmethod
    def _key(ip: str, set_name: str) -> str:
        return f"{set_name}|{ip}"

    @staticmethod
    def _nft_add(ns, set_name: str, ip: str, timeout: int) -> runner.CmdResult:
        runner.run(["nft", "delete", "element", "inet", "fac", set_name, "{ " + ip + " }"], ns=ns, record=False)
        el = ip + (f" timeout {int(timeout)}s" if timeout and timeout > 0 else "")
        return runner.run(["nft", "add", "element", "inet", "fac", set_name, "{ " + el + " }"], ns=ns)

    def add(self, target: str, ip: str, reason: str = "manual", source: str = "manual", timeout: int = 3600,
            set_name: str | None = None, alert: dict | None = None, app: str | None = None, user: str = "system") -> dict:
        import re
        a = ipaddress.ip_address(ip)  # raises ValueError for bad input
        ip = str(a)
        set_name = set_name or f"fac_block{a.version}"
        if not re.match(SET_RE, set_name) or not set_name.endswith(str(a.version)):
            raise ValueError("invalid set for this address family")
        ns = _ns(target)
        with self.lock:
            r = self._nft_add(ns, set_name, ip, timeout)
            now = time.time()
            entry = {"ip": ip, "set": set_name, "reason": reason, "source": source, "since": now,
                     "expires": now + timeout if timeout else None, "timeout": timeout, "app": app, "user": user,
                     "sid": (alert or {}).get("sid"), "signature": (alert or {}).get("signature"),
                     "applied": r.ok, "error": None if r.ok else r.stderr.strip()[:200]}
            st = self._load(target)
            st["active"][self._key(ip, set_name)] = entry
            st["history"].append({**entry, "event": "block", "time": now})
            self._save(target, st)
        _db_event(self.dir.parent, target, {"kind": "block", "ts": now, "src": ip, "action": set_name,
                                            "signature": entry["signature"] or reason, "sid": entry["sid"],
                                            "app": app, "data": {"reason": reason, "source": source,
                                                                 "timeout": timeout, "applied": r.ok}})
        return {"ok": r.ok, "entry": entry, "command": " ".join(r.argv), "error": entry["error"]}

    def remove(self, target: str, ip: str, set_name: str | None = None, user: str = "admin", source: str | None = None) -> dict:
        """``source``: take only blocks of this origin back (an AI undo leaves the block of a person alone)."""
        ip = str(ipaddress.ip_address(ip))
        ns = _ns(target)
        removed, errors = [], []

        def drop(name: str) -> bool | None:
            """True: deleted, None: was not in the kernel (expired, no table), False: still there."""
            r = runner.run(["nft", "delete", "element", "inet", "fac", name, "{ " + ip + " }"], ns=ns)
            if r.ok or "No such file" in r.stderr:
                return r.ok or None
            errors.append(r.stderr.strip()[:200] or "nft failed")
            return False

        with self.lock:
            st = self._load(target)
            mine = [(k, e) for k, e in st["active"].items() if e["ip"] == ip and set_name in (None, e["set"]) and source in (None, e["source"])]
            for k, e in mine:
                if drop(e["set"]) is False:
                    continue  # still blocked: keep the record
                del st["active"][k]
                removed.append(e)
                st["history"].append({**e, "event": "unblock", "time": time.time(), "user": user})
            if not mine and set_name and drop(set_name):  # not ours but present in the kernel: still remove
                removed.append({"ip": ip, "set": set_name})
            self._save(target, st)
        for e in removed:
            _db_event(self.dir.parent, target, {"kind": "unblock", "ts": time.time(), "src": ip, "action": e["set"],
                                                "signature": "unblock", "data": {"user": user}})
        return {"ok": not errors and bool(removed or source), "removed": removed, "error": errors[0] if errors else None}

    def prune(self, target: str) -> None:
        now = time.time()
        with self.lock:
            st = self._load(target)
            changed = False
            for k, e in list(st["active"].items()):
                if e.get("expires") and e["expires"] <= now:
                    del st["active"][k]
                    st["history"].append({**e, "event": "expired", "time": e["expires"]})
                    changed = True
            if changed:
                self._save(target, st)

    def list(self, target: str, history: int = 100) -> dict:
        self.prune(target)
        with self.lock:
            st = self._load(target)
        kernel = kernel_set_elements(_ns(target))
        active = []
        for e in st["active"].values():
            active.append({**e, "in_kernel": e["ip"] in kernel.get(e["set"], set()),
                           "remaining": max(0, int(e["expires"] - time.time())) if e.get("expires") else None})
        known = {(e["set"], e["ip"]) for e in active}
        foreign = [{"set": s, "ip": ip} for s, ips in kernel.items() for ip in ips
                   if (s, ip) not in known and s.startswith("fac_block")]
        active.sort(key=lambda e: e["since"], reverse=True)
        return {"target": target, "active": active, "kernel_only": foreign,
                "history": list(reversed(st["history"][-history:]))}

    def is_blocked(self, target: str, ip: str, set_name: str | None = None) -> bool:
        with self.lock:
            st = self._load(target)
        now = time.time()
        return any(e["ip"] == ip and (set_name is None or e["set"] == set_name)
                   and (not e.get("expires") or e["expires"] > now) for e in st["active"].values())

    def resync(self, target: str) -> dict:
        """Re-add every still-valid block (after the FAC table was replaced)."""
        self.prune(target)
        ns = _ns(target)
        with self.lock:
            st = self._load(target)
        ok = fail = 0
        now = time.time()
        for e in st["active"].values():
            rem = int(e["expires"] - now) if e.get("expires") else 0
            if e.get("expires") and rem <= 0:
                continue
            r = self._nft_add(ns, e["set"], e["ip"], rem)
            ok, fail = (ok + 1, fail) if r.ok else (ok, fail + 1)
        return {"restored": ok, "failed": fail}


def kernel_set_elements(ns) -> dict[str, set[str]]:
    """Elements of fac_block*/app_* sets currently in the kernel."""
    # nft 1.0.2 (Ubuntu 22.04) omits elements in "list sets"; "list table" includes them
    r = runner.run(["nft", "-j", "list", "table", "inet", "fac"], ns=ns, record=False)
    out: dict[str, set[str]] = {}
    if not r.ok:
        return out
    try:
        data = json.loads(r.stdout)
    except ValueError:
        return out
    for item in data.get("nftables", []):
        s = item.get("set")
        if not s or s.get("table") != "fac":
            continue
        els = set()
        for el in s.get("elem", []) or []:
            v = el
            if isinstance(el, dict):
                v = el.get("elem", {}).get("val") if "elem" in el else el.get("prefix", {}).get("addr")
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


def _db_event(data_dir, target: str, ev: dict) -> int | None:
    try:
        from .analytics import get_db
        return get_db(data_dir).add_event(target, ev)
    except Exception:  # analytics must never break blocking
        return None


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
        try:
            r = runner.run(["ip", "-j", "route", "show"], ns=ns, record=False, timeout=5)
            for rt in json.loads(r.stdout or "[]"):
                if rt.get("gateway"):
                    out.append(rt["gateway"])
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
            cfg = self.cfg_provider() if self.cfg_provider else None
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
                self._handle(ev, cfg, res)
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
        """Suricata opens a new eve.json at its next event; until then it still writes to the renamed file."""
        if self.offset < self.ROTATE_BYTES:
            return
        from . import suricata
        try:
            if os.stat(self.path).st_ino != self.inode:
                return  # already renamed and reopened; the end of the old part is still being read
            os.replace(self.path, self.old_path)
        except OSError:
            pass  # renamed before, but Suricata has not opened the new file yet: ask again
        suricata.sc(self.data_dir, self.target, "reopen-log-files")

    def _handle(self, ev: dict, cfg, res: dict) -> None:
        t = ev["type"]
        if t == "stats":
            self.last_stats = ev
            return
        if t in self.recent:
            self.recent[t].append(ev)
        if t != "alert":
            return
        res["alerts"] += 1
        kind = "app" if ev.get("app_id") else "alert"
        _db_event(self.data_dir, self.target, {
            "kind": kind, "ts": ev["ts"], "severity": ev.get("severity"), "src": ev.get("src"), "dst": ev.get("dst"),
            "sport": ev.get("sport"), "dport": ev.get("dport"), "proto": ev.get("proto"), "sid": ev.get("sid"),
            "signature": ev.get("signature"), "category": ev.get("category"), "action": ev.get("action"),
            "app": ev.get("app_id"),
            "data": {k: ev.get(k) for k in ("app_proto", "host", "url", "user_agent", "sni", "rrname", "flow_id",
                                            "source_ip", "target_ip", "iface", "fac_action") if ev.get(k)}})
        if cfg is None:
            return
        d = decide_block(ev, cfg, self._protected(cfg))
        if not d or self.blocks.is_blocked(self.target, d["ip"], d["set"]):
            return
        r = self.blocks.add(self.target, d["ip"], reason=d["reason"], source="auto", timeout=d["timeout"],
                            set_name=d["set"], alert=ev, app=d["app"])
        res["blocks"].append(r["entry"])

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

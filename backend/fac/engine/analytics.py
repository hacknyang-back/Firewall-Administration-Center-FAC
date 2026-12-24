"""Real-time traffic analytics (MON-01/05/06/07): background sampler + SQLite.

Storage: ``<data_dir>/analytics.db`` (WAL)

    samples(ts, target, metric, key, value)    time series, one row per metric/key/sample
    events(id, ts, target, kind, severity, src, dst, sport, dport, proto,
           sid, signature, category, action, app, data)   IDS alerts, app hits, blocks

Metrics written by :class:`Sampler` (every ``analytics.interval_sec``):

    gauges   if.rx_bps / if.tx_bps (key=iface), sessions (key=""),
             sessions.proto (key=tcp|udp|icmp...), nat.sessions, blocks.active,
             dns.<field> (from ``fac.engine.dnsfilter.stats`` when present)
    deltas   talker.src / talker.dst (key=ip, bytes), service (key=http|https|..., bytes),
             app (key=app id, bytes; conntrack classification),
             policy.hits (key=fac:pol:<id> etc., packets), suricata.kernel_packets/drops

Events are written by ``engine/ids.py`` (alerts, app hits, blocks/unblocks).
Everything here is plain stdlib; the API layer lives in ``api/analytics.py``.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

GAUGES = {"if.rx_bps", "if.tx_bps", "throughput.rx_bps", "throughput.tx_bps", "sessions", "sessions.proto", "nat.sessions", "blocks.active"}
EVENT_COLS = ("ts", "target", "kind", "severity", "src", "dst", "sport", "dport", "proto", "sid", "signature",
              "category", "action", "app", "data")
MAX_EVENTS, MAX_SAMPLES = 500_000, 3_000_000  # rows kept at most (about 250 MB each), whatever the retention time says
KEYS_PER_SAMPLE = 50  # addresses/services stored per metric and sample; the rest is summed up under REST
REST = "(other)"
PERIODS = {"1h": 3600, "6h": 6 * 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}


def is_gauge(metric: str) -> bool:
    return metric in GAUGES or metric.startswith("dns.")


class AnalyticsDB:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=10)
        self.conn.row_factory = sqlite3.Row
        self._since_trim = 0
        with self.lock:
            c = self.conn
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.executescript("""
            CREATE TABLE IF NOT EXISTS samples(ts INTEGER NOT NULL, target TEXT NOT NULL, metric TEXT NOT NULL,
                key TEXT NOT NULL DEFAULT '', value REAL NOT NULL);
            CREATE INDEX IF NOT EXISTS samples_tm ON samples(target, metric, ts);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
                target TEXT NOT NULL, kind TEXT NOT NULL, severity INTEGER, src TEXT, dst TEXT, sport INTEGER,
                dport INTEGER, proto TEXT, sid INTEGER, signature TEXT, category TEXT, action TEXT, app TEXT,
                data TEXT);
            CREATE INDEX IF NOT EXISTS events_ts ON events(target, ts);
            CREATE INDEX IF NOT EXISTS events_kind ON events(target, kind, ts);
            """)
            c.commit()

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    # ---------------------------------------------------------- writes
    def add_samples(self, target: str, ts: int, rows: list[tuple[str, str, float]]) -> None:
        if not rows:
            return
        with self.lock:
            self.conn.executemany("INSERT INTO samples(ts,target,metric,key,value) VALUES(?,?,?,?,?)",
                                  [(int(ts), target, m, k or "", float(v)) for m, k, v in rows])
            self.conn.commit()

    def add_events(self, target: str, evs: list[dict]) -> None:
        rows = [[ev.get("ts") or time.time(), target, ev.get("kind", "alert"),
                 *(json.dumps(ev.get(c) or {}, default=str) if c == "data" else ev.get(c) for c in EVENT_COLS[3:])] for ev in evs]
        with self.lock:
            self.conn.executemany(f"INSERT INTO events({','.join(EVENT_COLS)}) VALUES({','.join('?' * len(EVENT_COLS))})", rows)
            self._since_trim += len(rows)
            if self._since_trim > MAX_EVENTS // 20:  # a flood of alerts between two hourly purges
                self._trim()
            self.conn.commit()

    def add_event(self, target: str, ev: dict) -> None:
        self.add_events(target, [ev])

    def _trim(self) -> int:
        """Keep the newest rows of each table; ids only grow, so the limit is one index range."""
        self._since_trim = 0
        return sum(self.conn.execute(f"DELETE FROM {t} WHERE rowid <= (SELECT MAX(rowid) FROM {t}) - ?", (n,)).rowcount
                   for t, n in (("events", MAX_EVENTS), ("samples", MAX_SAMPLES)))

    def purge(self, retention_days: int) -> int:
        cut = time.time() - retention_days * 86400
        with self.lock:
            n = self.conn.execute("DELETE FROM samples WHERE ts < ?", (cut,)).rowcount
            n += self.conn.execute("DELETE FROM events WHERE ts < ?", (cut,)).rowcount
            n += self._trim()
            self.conn.commit()
        return n

    # ---------------------------------------------------------- reads
    def series(self, target: str, metric: str, since: float, until: float, step: int, key: str | None = None,
               agg: str | None = None) -> list[dict]:
        """Bucketed series. Gauges: avg per bucket (per key, then summed over keys
        when key is None); deltas: sum per bucket."""
        step = max(1, int(step))
        agg = agg or ("avg" if is_gauge(metric) else "sum")
        params: list = [target, metric, since, until]
        kq = ""
        if key is not None:
            kq = " AND key = ?"
            params.append(key)
        fn = {"avg": "AVG", "sum": "SUM", "max": "MAX"}[agg]
        sql = (f"SELECT b, SUM(v) AS v FROM (SELECT (ts / {step}) * {step} AS b, key, {fn}(value) AS v FROM samples "
               f"WHERE target=? AND metric=? AND ts>=? AND ts<?{kq} GROUP BY b, key) GROUP BY b ORDER BY b")
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [{"t": r["b"], "v": r["v"]} for r in rows]

    def keys_series(self, target: str, metric: str, since: float, until: float, step: int, keys: list[str]) -> dict:
        return {k: self.series(target, metric, since, until, step, key=k) for k in keys}

    def top(self, target: str, metric: str, since: float, until: float, n: int = 10) -> list[dict]:
        fn = "AVG" if is_gauge(metric) else "SUM"
        with self.lock:
            rows = self.conn.execute(
                f"SELECT key, {fn}(value) AS v, MAX(value) AS peak, COUNT(*) AS samples FROM samples "
                "WHERE target=? AND metric=? AND ts>=? AND ts<? AND key<>? GROUP BY key ORDER BY v DESC LIMIT ?",
                (target, metric, since, until, REST, n)).fetchall()
        return [{"key": r["key"], "value": r["v"], "peak": r["peak"], "samples": r["samples"]} for r in rows]

    def stat(self, target: str, metric: str, since: float, until: float) -> dict:
        """avg/max/sum of the per-sample total (sum over keys at each ts)."""
        with self.lock:
            r = self.conn.execute(
                "SELECT AVG(t) AS avg, MAX(t) AS max, SUM(t) AS sum, COUNT(*) AS n FROM "
                "(SELECT ts, SUM(value) AS t FROM samples WHERE target=? AND metric=? AND ts>=? AND ts<? GROUP BY ts)",
                (target, metric, since, until)).fetchone()
        return {"avg": r["avg"] or 0, "max": r["max"] or 0, "sum": r["sum"] or 0, "samples": r["n"]}

    @staticmethod
    def _where(target: str | None = None, since_id: int = 0, kinds: list[str] | None = None,
               since_ts: float | None = None, until_ts: float | None = None, severity: int | None = None,
               q: str = "", src: str | None = None, sid: int | None = None) -> tuple[str, list]:
        where, params = ["id > ?"], [since_id]
        if target:
            where.append("target = ?")
            params.append(target)
        if kinds:
            where.append(f"kind IN ({','.join('?' * len(kinds))})")
            params += kinds
        if since_ts is not None:
            where.append("ts >= ?")
            params.append(since_ts)
        if until_ts is not None:
            where.append("ts < ?")
            params.append(until_ts)
        if severity is not None:
            where.append("severity <= ?")
            params.append(severity)
        if src:
            where.append("(src = ? OR dst = ?)")
            params += [src, src]
        if sid is not None:
            where.append("sid = ?")
            params.append(sid)
        if q:
            where.append("(signature LIKE ? OR category LIKE ? OR app LIKE ? OR src LIKE ? OR dst LIKE ?)")
            params += [f"%{q}%"] * 5
        return " AND ".join(where), params

    def events(self, target: str | None = None, limit: int = 100, order: str = "desc", **match) -> list[dict]:
        """``match``: since_id, kinds, since_ts, until_ts, severity (this or more severe), q, src, sid."""
        where, params = self._where(target, **match)
        sql = f"SELECT * FROM events WHERE {where} ORDER BY id {'DESC' if order == 'desc' else 'ASC'} LIMIT ?"
        params.append(max(1, min(int(limit), 5000)))
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d["data"] = json.loads(d["data"] or "{}")
            except ValueError:
                d["data"] = {}
            out.append(d)
        return out

    def event_count(self, target: str, since: float | None, kinds: list[str], **match) -> int:
        where, params = self._where(target, kinds=kinds, since_ts=since, **match)
        with self.lock:
            return self.conn.execute(f"SELECT COUNT(*) FROM events WHERE {where}", params).fetchone()[0]

    def event_buckets(self, target: str, since: float, until: float, step: float, kinds: list[str]) -> list[dict]:
        """Every event of the period, counted per time slot, kind and severity (a list of events has a limit)."""
        with self.lock:
            rows = self.conn.execute(
                f"SELECT CAST((ts - ?) / ? AS INTEGER) AS i, kind, severity, COUNT(*) AS n FROM events WHERE target=? AND "
                f"ts>=? AND ts<? AND kind IN ({','.join('?' * len(kinds))}) GROUP BY i, kind, severity ORDER BY i",
                (since, step, target, since, until, *kinds)).fetchall()
        return [{"i": r["i"], "kind": r["kind"], "severity": r["severity"], "n": r["n"]} for r in rows]

    def event_counts(self, target: str, since: float, until: float, field: str, kinds: list[str],
                     n: int = 10) -> list[dict]:
        if field not in ("signature", "src", "dst", "severity", "category", "app", "sid", "action", "kind"):
            raise ValueError("bad field")
        with self.lock:
            rows = self.conn.execute(
                f"SELECT {field} AS k, COUNT(*) AS n, MAX(ts) AS last FROM events WHERE target=? AND ts>=? AND ts<? "
                f"AND kind IN ({','.join('?' * len(kinds))}) GROUP BY {field} ORDER BY n DESC LIMIT ?",
                (target, since, until, *kinds, n)).fetchall()
        return [{"key": r["k"], "count": r["n"], "last": r["last"]} for r in rows]

    def event_series(self, target: str, since: float, until: float, step: int, kinds: list[str]) -> list[dict]:
        step = max(1, int(step))
        with self.lock:
            rows = self.conn.execute(
                f"SELECT CAST(ts / {step} AS INTEGER) * {step} AS b, COUNT(*) AS n FROM events WHERE target=? AND "
                f"ts>=? AND ts<? AND kind IN ({','.join('?' * len(kinds))}) GROUP BY b ORDER BY b",
                (target, since, until, *kinds)).fetchall()
        return [{"t": r["b"], "v": r["n"]} for r in rows]

    def last_id(self) -> int:
        with self.lock:
            r = self.conn.execute("SELECT MAX(id) FROM events").fetchone()
        return r[0] or 0


_DBS: dict[str, AnalyticsDB] = {}
_DBLOCK = threading.Lock()


def get_db(data_dir) -> AnalyticsDB:
    p = str((Path(data_dir) / "analytics.db").resolve())
    with _DBLOCK:
        db = _DBS.get(p)
        if db is None:
            db = _DBS[p] = AnalyticsDB(p)
        return db


# ------------------------------------------------------------------ pure aggregation helpers

def flow_key(s: dict) -> tuple:
    o = s.get("orig", {})
    return (s.get("proto"), o.get("src"), o.get("sport"), o.get("dst"), o.get("dport"), o.get("type"), o.get("id"))


def conntrack_deltas(sessions: list[dict], prev: dict) -> tuple[dict, dict]:
    """Per-flow byte deltas since the previous sample.

    Returns (deltas, new_prev): deltas maps flow key -> (session, dbytes, dpackets).
    A flow seen for the first time counts all its bytes (it started after the
    previous sample or the sampler just started: then the first sample is
    skipped by the caller)."""
    cur = {}
    deltas = {}
    for s in sessions:
        k = flow_key(s)
        b, p = int(s.get("bytes") or 0), int(s.get("packets") or 0)
        cur[k] = (b, p)
        pb, pp = prev.get(k, (0, 0))
        db, dp = (b - pb, p - pp) if b >= pb else (b, p)
        if db > 0 or dp > 0:
            deltas[k] = (s, db, dp)
    return deltas, cur


def aggregate_flows(deltas: dict, classifier=None) -> dict[str, dict[str, float]]:
    """talker.src / talker.dst / service / app byte sums from conntrack deltas."""
    from .appctl import service_name
    out: dict[str, dict[str, float]] = {"talker.src": {}, "talker.dst": {}, "service": {}, "app": {}}

    def add(m, k, v):
        if k:
            out[m][k] = out[m].get(k, 0) + v

    for s, db, _dp in deltas.values():
        o = s.get("orig", {})
        add("talker.src", o.get("src"), db)
        add("talker.dst", o.get("dst"), db)
        add("service", service_name(s.get("proto"), o.get("dport")) if o.get("dport") else s.get("proto"), db)
        if classifier is not None:
            app = classifier.flow(s.get("proto"), o.get("dst"), o.get("dport"))
            if app:
                add("app", app, db)
    return out


def counter_deltas(cur: dict, prev: dict) -> dict[str, float]:
    """nft counter deltas keyed by rule comment (a reset by apply → count from 0)."""
    out = {}
    for k, v in cur.items():
        if not k.startswith("fac:"):
            continue
        p = prev.get(k, {}).get("packets", 0)
        d = v["packets"] - p if v["packets"] >= p else v["packets"]
        if d > 0:
            out[k] = d
    return out


def iface_rates(cur: dict, prev: dict | None, dt: float) -> dict[str, dict]:
    out = {}
    if not prev or dt <= 0:
        return out
    for name, s in cur.items():
        p = prev.get(name)
        if not p or name == "lo":
            continue
        out[name] = {"rx_bps": max(0, (s["rx_bytes"] - p["rx_bytes"]) * 8 / dt),
                     "tx_bps": max(0, (s["tx_bytes"] - p["tx_bytes"]) * 8 / dt),
                     "rx_pps": max(0, (s["rx_packets"] - p["rx_packets"]) / dt),
                     "tx_pps": max(0, (s["tx_packets"] - p["tx_packets"]) / dt)}
    return out


def throughput_totals(rates: dict[str, dict], cfg=None) -> tuple[str, float, float]:
    """Total throughput without double counting forwarded traffic.

    A forwarded packet is received on one interface and sent on another, so
    summing every interface counts it twice. Basis ``wan``: only the WAN-zone
    interfaces (rx = download from the Internet, tx = upload); basis
    ``all/2``: no WAN zone known -> (sum of all rx + sum of all tx) / 2 per
    direction is not meaningful, so rx = sum(rx)/2 and tx = sum(tx)/2."""
    wan = set()
    if cfg is not None:
        for z in getattr(cfg, "zones", []):
            if z.role == "wan":
                wan.update(z.interfaces)
    present = [i for i in rates if i in wan]
    if present:
        return "wan", sum(rates[i]["rx_bps"] for i in present), sum(rates[i]["tx_bps"] for i in present)
    return "all/2", sum(r["rx_bps"] for r in rates.values()) / 2, sum(r["tx_bps"] for r in rates.values()) / 2


def largest(d: dict[str, float], n: int = KEYS_PER_SAMPLE) -> dict[str, float]:
    """The ``n`` largest values and the sum of the others: a scan of many addresses must not store a row for each."""
    if len(d) <= n:
        return d
    kv = sorted(d.items(), key=lambda x: x[1], reverse=True)
    return dict(kv[:n]) | {REST: sum(v for _, v in kv[n:])}


def topn(d: dict[str, float], n: int) -> list[dict]:
    return [{"key": k, "value": v} for k, v in sorted(d.items(), key=lambda kv: kv[1], reverse=True)[:n]]


# ------------------------------------------------------------------ sampler

def _ns(target: str) -> str | None:
    return "fac-fw" if target == "lab" else None


def lab_up() -> bool:
    from . import runner
    r = runner.run(["ip", "netns", "list"], record=False)
    want = runner.labns("fac-fw")
    return any(l.split()[0] == want for l in r.stdout.splitlines() if l.strip())


class Sampler:
    """Collects one sample per target every ``interval`` seconds."""

    def __init__(self, data_dir, settings_provider=None, cfg_provider=None):
        self.data_dir = Path(data_dir)
        self.db = get_db(data_dir)
        self.settings_provider = settings_provider  # -> AnalyticsSettings
        self.cfg_provider = cfg_provider  # target -> FacConfig | None
        self.prev: dict[str, dict] = {}
        self.live: dict[str, dict] = {}
        self.stop_ev = threading.Event()
        self.thread: threading.Thread | None = None
        self.last_purge = 0.0
        self.errors: dict[str, str] = {}
        # one sample at a time per target: the background thread and API calls
        # (/live when stale, POST /sample) must not compute deltas against the
        # same previous sample (double counting)
        self._locks: dict[str, threading.Lock] = {"host": threading.Lock(), "lab": threading.Lock()}

    def settings(self):
        from ..models import AnalyticsSettings
        try:
            return self.settings_provider() if self.settings_provider else AnalyticsSettings()
        except Exception:
            return AnalyticsSettings()

    def targets(self) -> list[str]:
        st = self.settings()
        out = []
        for t in st.targets:
            if t == "lab" and not lab_up():
                continue
            out.append(t)
        return out

    def sample(self, target: str, store: bool = True, min_interval: float = 1.0) -> dict:
        """Take one sample of ``target`` (also used directly by tests/API).
        Serialised per target; a call within ``min_interval`` seconds of the
        previous sample returns that sample (avoids rate spikes from tiny dt)."""
        lock = self._locks.setdefault(target, threading.Lock())
        with lock:
            last = self.live.get(target)
            if last and min_interval and time.time() - last["time"] < min_interval:
                return last
            return self._sample(target, store)

    def _sample(self, target: str, store: bool = True) -> dict:
        from . import system
        from .appctl import Classifier
        ns = _ns(target)
        now = time.time()
        prev = self.prev.get(target, {})
        cfg = None
        try:
            cfg = self.cfg_provider(target) if self.cfg_provider else None
        except Exception:
            cfg = None
        rows: list[tuple[str, str, float]] = []
        # interfaces
        devs = system.parse_proc_net_dev(system.runner.run(["cat", "/proc/net/dev"], ns=ns, record=False).stdout)
        rates = iface_rates(devs, prev.get("devs"), now - prev.get("ts", now))
        for i, r in rates.items():
            rows += [("if.rx_bps", i, r["rx_bps"]), ("if.tx_bps", i, r["tx_bps"])]
        basis, tot_rx, tot_tx = throughput_totals(rates, cfg)
        rows += [("throughput.rx_bps", "", tot_rx), ("throughput.tx_bps", "", tot_tx)]
        # sessions
        sr = system.get_sessions(ns, 100000)
        sess = sr["sessions"]
        by_proto: dict[str, int] = {}
        nat = 0
        for s in sess:
            by_proto[s["proto"]] = by_proto.get(s["proto"], 0) + 1
            nat += 1 if (s.get("snat") or s.get("dnat")) else 0
        sess_err = bool(sr["error"] and not sess)
        if sess_err:
            # an unreadable conntrack table is a gap in the data, not a measured zero
            self.errors[target] = f"sessions: {sr['error'][:200]}"
        else:
            rows += [("sessions", "", len(sess)), ("nat.sessions", "", nat)]
            rows += [("sessions.proto", k, v) for k, v in by_proto.items()]
        deltas, cur_flows = conntrack_deltas(sess, prev.get("flows", {}))
        agg = aggregate_flows(deltas, Classifier(cfg)) if "flows" in prev else {}
        for m, d in agg.items():
            rows += [(m, k, v) for k, v in largest(d).items()]
        # policy counters
        ctr = system.get_counters(ns)
        cd = counter_deltas(ctr["counters"], prev.get("counters", {})) if "counters" in prev else {}
        rows += [("policy.hits", k, v) for k, v in cd.items()]
        # blocks / suricata engine
        try:
            from .ids import BlockManager, get_monitor
            bl = BlockManager(self.data_dir).list(target, history=0)["active"]
            rows.append(("blocks.active", "", len(bl)))
            mon = get_monitor(self.data_dir, target, (lambda: self.cfg_provider(target)) if self.cfg_provider else None)
            mon.poll()
            stt = (mon.last_stats or {}).get("stats") or {}
            for k in ("kernel_packets", "kernel_drops", "decoder_packets"):
                v, pv = stt.get(k), prev.get("suri", {}).get(k)
                if isinstance(v, int) and isinstance(pv, int) and v >= pv:
                    rows.append((f"suricata.{k}", "", v - pv))
        except Exception as e:  # pragma: no cover - defensive
            self.errors[target] = f"ids: {e}"
            stt = {}
        # DNS filter stats (network-engine module, optional)
        try:
            from . import dnsfilter  # type: ignore
            ds = dnsfilter.stats(target)
            for k, v in (ds or {}).items():
                if k != "time" and isinstance(v, (int, float)) and not isinstance(v, bool):
                    rows.append((f"dns.{k}", "", v))
        except Exception:
            pass
        if store and "ts" in prev:
            self.db.add_samples(target, int(now), rows)
        self.prev[target] = {"ts": now, "devs": devs, "flows": cur_flows, "counters": ctr["counters"], "suri": stt}
        n = self.settings().top_n
        live = {"target": target, "time": now, "interfaces": rates, "sessions": None if sess_err else len(sess), "by_proto": by_proto,
                "nat_sessions": None if sess_err else nat, "policy_hits": topn(cd, n),
                "top_src": topn(agg.get("talker.src", {}), n), "top_dst": topn(agg.get("talker.dst", {}), n),
                "top_services": topn(agg.get("service", {}), n), "top_apps": topn(agg.get("app", {}), n),
                # forwarded traffic crosses two interfaces: totals are counted once,
                # on the WAN-zone interfaces (rx = download, tx = upload) - see throughput_totals
                "rx_bps": tot_rx, "tx_bps": tot_tx, "throughput_basis": basis,
                "all_rx_bps": sum(r["rx_bps"] for r in rates.values()),
                "all_tx_bps": sum(r["tx_bps"] for r in rates.values()),
                "ruleset_loaded": ctr["loaded"]}
        self.live[target] = live
        return live

    def run_once(self) -> None:
        for t in self.targets():
            try:
                self.errors.pop(t, None)
                self.sample(t)
            except Exception as e:  # keep sampling other targets
                self.errors[t] = str(e)[:300]

    def purge_due(self) -> None:
        if time.time() - self.last_purge > 3600:
            self.db.purge(self.settings().retention_days)
            self.last_purge = time.time()

    def _loop(self) -> None:
        while not self.stop_ev.is_set():
            st = self.settings()
            t0 = time.time()
            try:
                if st.enabled:
                    self.run_once()
                self.purge_due()  # also when sampling is off: alerts and blocks are still stored
                self.errors.pop("sampler", None)
            except Exception as e:  # a full disk or a locked database must not end the sampler for good
                self.errors["sampler"] = str(e)[:300]
            self.stop_ev.wait(max(1.0, st.interval_sec - (time.time() - t0)))

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        self.stop_ev.clear()
        self.thread = threading.Thread(target=self._loop, name="fac-analytics", daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()
        if self.thread:
            self.thread.join(timeout=5)

    def status(self) -> dict:
        st = self.settings()
        return {"running": bool(self.thread and self.thread.is_alive()), "enabled": st.enabled,
                "interval_sec": st.interval_sec, "retention_days": st.retention_days,
                "targets": list(self.live.keys()), "last": {t: v["time"] for t, v in self.live.items()},
                "errors": self.errors, "db": str(self.db.path)}


# ------------------------------------------------------------------ period helpers

def resolve_period(period: str, start: float | None = None, end: float | None = None) -> tuple[float, float]:
    now = time.time()
    if period == "custom":
        if start is None:
            raise ValueError("custom period needs start")
        return float(start), float(end or now)
    if period not in PERIODS:
        raise ValueError(f"period must be one of {sorted(PERIODS)} or custom")
    return now - PERIODS[period], now


def auto_step(since: float, until: float, points: int = 120) -> int:
    span = max(1, until - since)
    for s in (10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 86400):
        if span / s <= points:
            return s
    return 86400

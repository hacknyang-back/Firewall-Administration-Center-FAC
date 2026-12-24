"""Files that grow while FAC runs stay bounded, and damaged records do not hide the others."""
import gzip
import json
import os
import time

from fac import store as store_mod
from fac.defaults import default_config
from fac.engine import analytics, capture, ids, suricata
from fac.engine.analytics import Sampler
from fac.models import AnalyticsSettings
from fac.store import Store


def test_revisions_keep_the_newest(tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "KEEP_REVISIONS", 3)
    s = Store(tmp_path)
    for i in range(5):
        s.add_revision(default_config(), f"m{i}", "admin", "lab")
    assert [r["rev"] for r in s.revisions()] == [5, 4, 3]
    (s.rev_dir / "000004.json").write_text('{"meta": ')
    assert [r["rev"] for r in s.revisions()] == [5, 3]


def test_audit_log_rotates_and_loses_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(store_mod, "AUDIT_ROTATE_BYTES", 1000)
    s = Store(tmp_path)
    for i in range(60):
        s.audit("admin", "test", f"n{i}")
    assert [e["detail"] for e in s.audit_tail(5)] == ["n59", "n58", "n57", "n56", "n55"]
    parts = sorted(tmp_path.glob("audit-*.log.gz"))
    text = "".join(gzip.open(p, "rt").read() for p in parts) + (tmp_path / "audit.log.1").read_text()
    text += (tmp_path / "audit.log").read_text() if (tmp_path / "audit.log").exists() else ""
    assert parts and text.count("\n") == 60
    with open(tmp_path / "audit.log", "a") as f:
        f.write('{"time": 1, "us')  # cut by a power loss
    assert s.audit_tail(1)[0]["detail"] == "n59"


def test_captures_keep_the_newest_files_within_the_size(tmp_path, monkeypatch):
    for i in range(6):
        (tmp_path / f"cap-{i}.pcap").write_bytes(b"x" * 100)
        os.utime(tmp_path / f"cap-{i}.pcap", (i, i))
    monkeypatch.setattr(capture, "KEEP_FILES", 4)
    capture.prune(tmp_path)
    assert {p.name for p in tmp_path.iterdir()} == {f"cap-{i}.pcap" for i in (2, 3, 4, 5)}
    monkeypatch.setattr(capture, "KEEP_BYTES", 50)
    capture.prune(tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["cap-5.pcap"]


def test_sampler_survives_an_error_outside_the_targets(tmp_path, monkeypatch):
    s = Sampler(tmp_path)
    calls = []

    def fail():
        calls.append(1)
        if len(calls) == 2:
            s.stop_ev.set()
        raise OSError("disk full")

    monkeypatch.setattr(s, "run_once", fail)
    monkeypatch.setattr(s.stop_ev, "wait", lambda t: None)
    s._loop()
    assert len(calls) == 2 and s.status()["errors"]["sampler"] == "disk full"


def test_a_failed_capture_is_not_an_empty_one(tmp_path, monkeypatch):
    (tmp_path / "captures").mkdir()
    res = capture.runner.CmdResult(["tcpdump"], 1, "", "tcpdump: permission denied", 1, 0)
    monkeypatch.setattr(capture.runner, "which", lambda t: t)
    monkeypatch.setattr(capture.runner, "run", lambda *a, **k: res)
    r = capture.capture(tmp_path)
    assert not r["ok"] and "permission denied" in r["error"]


# ------------------------------------------------------------------ traffic must not fill the disk

def test_event_and_sample_tables_have_a_row_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(analytics, "MAX_EVENTS", 100)
    monkeypatch.setattr(analytics, "MAX_SAMPLES", 100)
    db = analytics.AnalyticsDB(tmp_path / "a.db")
    for part in range(10):  # a flood between two purges
        db.add_events("lab", [{"kind": "alert", "signature": f"s{part}-{i}"} for i in range(50)])
    ev = db.events("lab", limit=5000)
    assert len(ev) <= 105 and ev[0]["signature"] == "s9-49"
    db.add_samples("lab", time.time(), [("service", str(i), 1) for i in range(300)])
    db.purge(30)
    assert db.conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 100
    assert db.event_count("lab", 0, ["alert"]) == 100


def test_counts_do_not_stop_at_the_page_size(tmp_path):
    db = analytics.AnalyticsDB(tmp_path / "a.db")
    db.add_events("lab", [{"kind": "alert"} for _ in range(6000)])
    assert db.event_count("lab", 0, ["alert"]) == 6000 and db.event_count("lab", 0, ["block"]) == 0


def test_a_sample_stores_the_largest_addresses_and_one_sum_for_the_others(tmp_path):
    d = {f"10.0.{i // 250}.{i % 250}": float(i) for i in range(1000)}
    rows = analytics.largest(d)
    assert len(rows) == analytics.KEYS_PER_SAMPLE + 1 and sum(rows.values()) == sum(d.values()) and rows["10.0.3.249"] == 999
    assert analytics.largest({"a": 1.0}) == {"a": 1.0}
    db = analytics.AnalyticsDB(tmp_path / "a.db")
    db.add_samples("lab", 1000, [("talker.src", k, v) for k, v in rows.items()])
    assert db.top("lab", "talker.src", 0, 2000, 3)[0]["key"] == "10.0.3.249"  # "the others" is not an address


def test_old_events_are_purged_while_sampling_is_off(tmp_path, monkeypatch):
    s = Sampler(tmp_path, settings_provider=lambda: AnalyticsSettings(enabled=False, retention_days=1))
    s.db.add_event("lab", {"kind": "alert", "ts": time.time() - 5 * 86400})
    monkeypatch.setattr(s.stop_ev, "wait", lambda t: s.stop_ev.set())
    s._loop()
    assert s.db.events("lab") == []


def test_the_event_log_is_rotated_by_its_size_even_when_reading_falls_behind(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata, "sc", lambda *a, **k: {"ok": True})
    m = ids.EveMonitor(tmp_path, "lab", lambda: None)
    m.ROTATE_BYTES = 1000
    m.path.parent.mkdir(parents=True)
    line = json.dumps({"event_type": "dns", "dns": {"type": "query", "rrname": "a.example"}}) + "\n"
    written = read = 0
    for _ in range(30):  # 40 lines arrive in the time that 4 are read
        with open(m.path, "a") as f:
            f.write(line * 40)
        written += 40
        read += m.poll(max_bytes=4 * len(line))["lines"]
    size = sum(p.stat().st_size for p in (m.path, m.old_path) if p.exists())
    assert size <= 4 * m.ROTATE_BYTES + 80 * len(line) and 0 < read < written


def test_long_texts_of_an_event_are_shortened(tmp_path):
    m = ids.EveMonitor(tmp_path, "lab", lambda: None)
    m.path.parent.mkdir(parents=True)
    m.path.write_text(json.dumps({"event_type": "alert", "alert": {"signature_id": 1}, "http": {"url": "/" + "a" * 50_000}}) + "\n")
    m.poll()
    assert len(analytics.get_db(tmp_path).events("lab")[0]["data"]["url"]) == ids.DATA_CHARS

"""Analytics DB, aggregation helpers, reports and the analytics/security APIs
(no root needed; nft/conntrack are not touched)."""
import time

import pytest
from fastapi.testclient import TestClient

from fac.engine import analytics as an
from fac.engine import report
from fac.engine.appctl import Classifier

H = {"X-FAC-Request": "1"}


@pytest.fixture
def db(tmp_path):
    return an.AnalyticsDB(tmp_path / "a.db")


def fill(db, now):
    t0 = int(now) - 600
    for i in range(10):
        ts = t0 + i * 60
        db.add_samples("lab", ts, [("if.rx_bps", "ens33", 1000 * (i + 1)), ("if.rx_bps", "ens34", 500),
                                   ("sessions", "", 10 + i), ("talker.src", "192.168.10.10", 100),
                                   ("talker.src", "192.168.10.11", 10 * i), ("policy.hits", "fac:pol:10", 2)])
    db.add_samples("host", t0, [("sessions", "", 999)])
    return t0


def test_db_series_top_stat(db):
    now = time.time()
    t0 = fill(db, now)
    s = db.series("lab", "if.rx_bps", t0, now + 1, 60)
    assert len(s) == 10 and s[0]["v"] == 1500 and s[-1]["v"] == 10500  # gauges: avg per key, summed over keys
    s = db.series("lab", "if.rx_bps", t0, now + 1, 600)
    assert len(s) <= 2
    assert db.series("lab", "if.rx_bps", t0, now + 1, 60, key="ens34")[0]["v"] == 500
    d = db.series("lab", "talker.src", t0, now + 1, 600)
    assert sum(p["v"] for p in d) == 1000 + 450  # deltas are summed
    top = db.top("lab", "talker.src", t0, now + 1, 5)
    assert top[0]["key"] == "192.168.10.10" and top[0]["value"] == 1000
    st = db.stat("lab", "sessions", t0, now + 1)
    assert st["max"] == 19 and st["samples"] == 10
    assert db.stat("host", "sessions", t0, now + 1)["max"] == 999


def test_db_events_and_purge(db):
    for i in range(5):
        db.add_event("lab", {"kind": "alert" if i % 2 == 0 else "block", "ts": time.time() - i, "severity": i % 3 + 1,
                             "src": f"10.0.0.{i}", "signature": f"sig{i % 2}", "sid": 100 + i, "data": {"x": i}})
    db.add_event("host", {"kind": "alert", "signature": "other"})
    ev = db.events("lab")
    assert len(ev) == 5 and ev[0]["id"] > ev[-1]["id"] and ev[0]["data"] == {"x": 4}
    last = ev[0]["id"]
    assert db.events("lab", since_id=last) == []
    assert {e["kind"] for e in db.events("lab", kinds=["alert"])} == {"alert"}
    assert len(db.events("lab", severity=1)) == 2
    assert len(db.events("lab", q="sig1")) == 2 and len(db.events("lab", src="10.0.0.3")) == 1
    c = db.event_counts("lab", 0, time.time() + 1, "signature", ["alert"])
    assert c[0] == {"key": "sig0", "count": 3, "last": c[0]["last"]}
    with pytest.raises(ValueError):
        db.event_counts("lab", 0, 1, "data; DROP TABLE events", ["alert"])
    assert sum(p["v"] for p in db.event_series("lab", 0, time.time() + 1, 60, ["alert", "block"])) == 5
    db.add_samples("lab", int(time.time()) - 10 * 86400, [("sessions", "", 1)])
    db.add_event("lab", {"kind": "alert", "ts": time.time() - 10 * 86400})
    assert db.purge(7) == 2


def test_conntrack_deltas_and_aggregation():
    s1 = {"proto": "tcp", "orig": {"src": "192.168.10.10", "sport": "1000", "dst": "203.0.113.62", "dport": "443"},
          "bytes": 1000, "packets": 10}
    s2 = {"proto": "udp", "orig": {"src": "192.168.10.11", "sport": "2000", "dst": "203.0.113.50", "dport": "53"},
          "bytes": 100, "packets": 1}
    d, prev = an.conntrack_deltas([s1, s2], {})
    assert len(d) == 2
    s1b = dict(s1, bytes=1500, packets=12)
    d, prev = an.conntrack_deltas([s1b, s2], prev)
    assert list(d.values())[0][1:] == (500, 2) and len(d) == 1  # s2 unchanged
    s1c = dict(s1, bytes=200, packets=2)  # counter reset / reused tuple
    d, _ = an.conntrack_deltas([s1c], prev)
    assert list(d.values())[0][1] == 200
    agg = an.aggregate_flows({"a": (s1, 1000, 10), "b": (s2, 100, 1)}, Classifier())
    assert agg["talker.src"] == {"192.168.10.10": 1000, "192.168.10.11": 100}
    assert agg["service"] == {"https": 1000, "dns": 100} and agg["app"] == {"streamcat": 1000}


def test_counter_and_iface_helpers():
    cur = {"fac:pol:10": {"packets": 50}, "fac:pol:20": {"packets": 3}, "handle:9": {"packets": 1}}
    prev = {"fac:pol:10": {"packets": 40}, "fac:pol:20": {"packets": 9}}
    assert an.counter_deltas(cur, prev) == {"fac:pol:10": 10, "fac:pol:20": 3}  # reset by apply -> from 0
    r = an.iface_rates({"eth0": {"rx_bytes": 2000, "tx_bytes": 1000, "rx_packets": 20, "tx_packets": 10},
                        "lo": {"rx_bytes": 9, "tx_bytes": 9, "rx_packets": 9, "tx_packets": 9}},
                       {"eth0": {"rx_bytes": 1000, "tx_bytes": 1000, "rx_packets": 10, "tx_packets": 10},
                        "lo": {"rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0}}, 2.0)
    assert r == {"eth0": {"rx_bps": 4000.0, "tx_bps": 0.0, "rx_pps": 5.0, "tx_pps": 0.0}}
    assert an.topn({"a": 1, "b": 3, "c": 2}, 2) == [{"key": "b", "value": 3}, {"key": "c", "value": 2}]


def test_periods_and_steps():
    a, b = an.resolve_period("24h")
    assert 86399 < b - a < 86401
    assert an.resolve_period("custom", 100, 200) == (100.0, 200.0)
    with pytest.raises(ValueError):
        an.resolve_period("2y")
    assert an.auto_step(0, 3600) == 30 and an.auto_step(0, 7 * 86400) == 7200


def test_report_summary_html_csv(db):
    now = time.time()
    t0 = fill(db, now)
    db.add_event("lab", {"kind": "alert", "severity": 1, "src": "203.0.113.50", "signature": "FAC <sqlmap>", "ts": now - 5})
    db.add_event("lab", {"kind": "block", "src": "203.0.113.50", "action": "fac_block4", "signature": "x", "ts": now - 4})
    s = report.summary(db, "lab", t0, now + 1)
    assert s["totals"]["alerts"] == 1 and s["totals"]["blocks"] == 1 and s["totals"]["bytes"] == 1450
    assert s["top"]["src"][0]["key"] == "192.168.10.10" and s["top"]["attackers"][0]["key"] == "203.0.113.50"
    assert s["alerts_by_severity"] == {"1": 1}
    h = report.render_html(s, "ko")
    assert h.startswith("<!DOCTYPE html>") and "<script" not in h.lower() and "#E87532" in h
    assert "트래픽 · 위협 보고서" in h and "&lt;sqlmap&gt;" in h and "<svg" in h
    assert "Traffic &amp; Threat Report" in report.render_html(s, "en")
    csv = report.render_csv(s)
    assert csv.splitlines()[0] == "section,key,value,extra" and "top_src,192.168.10.10,1000" in csv
    assert report.fmt_bytes(1536) == "1.5 KB" and report.fmt_bps(2_500_000) == "2.5 Mbps"
    empty = report.summary(an.AnalyticsDB(db.path.parent / "e.db"), "lab", now - 3600, now)
    eh = report.render_html(empty, "en")
    assert "<polyline" not in eh and "No data" in eh


# ------------------------------------------------------------------ API (TestClient, auth off)

@pytest.fixture
def client(data_dir, monkeypatch):
    monkeypatch.setattr("fac.app.AUTH_DISABLED", True)
    from fac.app import create_app
    app = create_app(data_dir)
    return TestClient(app, headers={"X-FAC-Request": "1"}), data_dir


def test_analytics_api(client):
    c, d = client
    db = an.get_db(d)
    now = time.time()
    fill(db, now)
    db.add_event("lab", {"kind": "alert", "severity": 2, "src": "203.0.113.50", "signature": "s", "ts": now})
    r = c.get("/api/analytics/timeseries", params={"metric": "if.rx_bps", "target": "lab", "range": "1h"}).json()
    assert r["gauge"] and r["points"] and r["step"] == 30
    r = c.get("/api/analytics/timeseries", params={"metric": "events.alert", "target": "lab"}).json()
    assert sum(p["v"] for p in r["points"]) == 1
    assert c.get("/api/analytics/timeseries", params={"metric": "events.bogus"}).status_code == 422
    assert c.get("/api/analytics/top", params={"kind": "talkers", "target": "lab"}).json()["items"][0]["key"] == "192.168.10.10"
    assert c.get("/api/analytics/top", params={"kind": "attackers", "target": "lab"}).json()["items"][0]["value"] == 1
    assert c.get("/api/analytics/top", params={"kind": "nope"}).status_code == 422
    ev = c.get("/api/analytics/events", params={"target": "lab"}).json()
    assert len(ev["events"]) == 1 and c.get("/api/analytics/events", params={"target": "lab", "since_id": ev["last_id"]}).json()["events"] == []
    s = c.get("/api/reports/summary", params={"target": "lab", "period": "1h"}).json()
    assert s["totals"]["alerts"] == 1 and s["period"] == "1h"
    h = c.get("/api/reports/24h.html", params={"target": "lab", "lang": "ko"})
    assert h.status_code == 200 and h.headers["content-type"].startswith("text/html") and "보고서" in h.text
    cs = c.get("/api/reports/7d.csv", params={"target": "lab"})
    assert cs.status_code == 200 and "attachment" in cs.headers["content-disposition"]
    assert c.get("/api/reports/9y.html").status_code == 422
    st = c.get("/api/analytics/status").json()
    assert st["running"] is False and st["interval_sec"] == 10


def test_security_api_offline(client):
    c, d = client
    cap = c.get("/api/security/capability").json()
    assert "nfqueue" in cap and "available" in cap["nfqueue"]
    apps = c.get("/api/security/apps").json()
    assert len(apps["apps"]) >= 25 and "video" in apps["categories"]
    r = c.put("/api/security/apps/rules", json={"enabled": True, "rules": [{"app": "streamcat", "action": "block"}]},
              headers=H)
    assert r.status_code == 200 and r.json()["apply_required"]
    assert c.put("/api/security/apps/rules", json={"rules": [{"app": "nosuchapp"}]}, headers=H).status_code == 422
    dm = c.get("/api/security/apps/dnsmasq").json()
    assert dm["nftset"][0].startswith("nftset=/streamcat.example/")
    rules = c.get("/api/security/rules", params={"q": "sqlmap"}).json()
    assert rules["total"] == 1 and rules["rules"][0]["sid"] == 9000001 and rules["rules"][0]["block"]
    assert rules["sources"]["fac-local"] >= 12 and rules["sources"]["fac-app"] >= 1
    r = c.post("/api/security/rules/9000001", json={"enabled": False, "drop": True}, headers=H).json()
    assert r["rule"]["enabled"] is False and r["rule"]["drop"] is True
    cfg = c.get("/api/config").json()
    assert 9000001 in cfg["ips"]["disabled_sids"] and 9000001 in cfg["ips"]["drop_sids"]
    assert c.post("/api/security/rules/123", json={"enabled": False}, headers=H).status_code == 404
    assert c.post("/api/security/blocks", json={"target": "lab", "ip": "nope"}, headers=H).status_code == 422
    assert c.delete("/api/security/blocks/1.2.3.4", params={"target": "lab", "set": "evil;set"}).status_code == 422
    assert c.get("/api/security/alerts", params={"target": "lab"}).json() == {"alerts": [], "last_id": 0, "missed": 0}
    assert c.get("/api/security/eve/events", params={"target": "lab"}).json() == {"events": []}
    assert c.post("/api/security/ids/reload", json={"target": "lab"}, headers=H).status_code == 409
    summ = c.get("/api/security/alerts/summary", params={"target": "lab", "period": "1h"}).json()
    assert summ["total"] == 0 and "series" in summ

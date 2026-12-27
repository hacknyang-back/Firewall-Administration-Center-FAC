"""Unit tests for the Suricata engine manager, EVE parsing and active response
(pure functions; no root needed). Integration: test_ips_integration.py."""
import json
import shutil

import pytest

from fac.compiler.nft import compile_config
from fac.defaults import DEFAULT_CONFIG
from fac.engine import ids, suricata
from fac.engine.analytics import get_db
from fac.models import FacConfig
from test_response_evidence import Seen, conn


def cfg_with(**over):
    return FacConfig.model_validate({**DEFAULT_CONFIG, **over})


# ------------------------------------------------------------------ rules

def test_local_rules_parse_and_are_unique():
    rules = [suricata.parse_rule(l, "fac-local") for l in suricata.LOCAL_RULES.read_text().splitlines()]
    rules = [r for r in rules if r]
    assert len(rules) >= 12
    sids = [r["sid"] for r in rules]
    assert len(sids) == len(set(sids)) and all(9000000 < s < 9000100 for s in sids)
    by = {r["sid"]: r for r in rules}
    assert by[9000001]["metadata"]["fac_action"] == "block" and by[9000001]["target"] == "dest_ip"
    assert by[9000011]["classtype"] == "command-and-control"
    assert "sqlmap" in by[9000001]["msg"]


def test_parse_rule_commented_and_options():
    r = suricata.parse_rule('# alert tcp any any -> any 80 (msg:"a; b"; content:"x\\;y"; sid:42; rev:3; '
                            'metadata: k1 v1, k2 v2;)')
    assert r["enabled"] is False and r["sid"] == 42 and r["rev"] == 3 and r["msg"] == "a; b"
    assert r["metadata"] == {"k1": "v1", "k2": "v2"}
    assert suricata.parse_rule("not a rule") is None


def test_transform_rules_overrides():
    lines = ['alert tcp any any -> any any (msg:"a"; sid:1;)', 'alert tcp any any -> any any (msg:"b"; sid:2;)',
             'drop tcp any any -> any any (msg:"c"; sid:3;)', "# comment"]
    ips = suricata.transform_rules(lines, disabled={1}, drop={2}, ips_mode=True)
    assert ips[0].startswith("# alert") and ips[1].startswith("drop ") and ips[2].startswith("drop ")
    assert ips[3] == "# comment"
    idsm = suricata.transform_rules(lines, disabled=set(), drop={2}, ips_mode=False)
    assert idsm[1].startswith("alert ") and idsm[2].startswith("alert ")  # IDS never drops


def test_monitor_interfaces_and_home_net():
    cfg = cfg_with()
    assert suricata.monitor_interfaces(cfg) == ["ens34", "ens35"]  # inside of the firewall
    assert suricata.home_net(cfg) == suricata.PRIVATE
    cfg = cfg_with(ips={"interfaces": ["ens33"], "home_net": ["10.1.0.0/16"]})
    assert suricata.monitor_interfaces(cfg) == ["ens33"] and suricata.home_net(cfg) == ["10.1.0.0/16"]


def test_custom_rule_validation():
    with pytest.raises(ValueError):
        cfg_with(ips={"custom_rules": ["bogus tcp any any -> any any (sid:1;)"]})
    with pytest.raises(ValueError):
        cfg_with(ips={"custom_rules": ['alert tcp any any -> any any (msg:"no sid";)']})


def test_render_yaml(tmp_path):
    cfg = cfg_with(ips={"enabled": True})
    p = suricata.paths(tmp_path, "lab")
    y = suricata.render_yaml(cfg, p, "ids", ["fac-local.rules"])
    assert y.startswith("%YAML 1.1\n---")
    assert "- interface: ens34" in y and "- interface: ens35" in y and "checksum-checks: no" in y
    assert f"filename: {p['socket']}" in y and "exception-policy: ignore" in y and "midstream: true" in y
    assert 'HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,fc00::/7]"' in y


def test_write_config_is_deterministic(tmp_path):
    cfg = cfg_with(ips={"enabled": True, "et_open": False}, app_control={"enabled": True, "rules": [{"app": "streamcat"}]})
    a = suricata.write_config(cfg, tmp_path, "lab", "ids")
    b = suricata.write_config(cfg, tmp_path, "lab", "ids")
    assert a["yaml_digest"] == b["yaml_digest"] and a["rules_digest"] == b["rules_digest"]
    assert a["rule_files"] == ["fac-app.rules", "fac-local.rules"]


@pytest.mark.skipif(not shutil.which("suricata"), reason="suricata not installed")
def test_generated_config_passes_suricata_T(tmp_path):
    cfg = cfg_with(ips={"enabled": True, "et_open": False,
                        "custom_rules": ['alert icmp any any -> any any (msg:"x"; sid:1000001;)']},
                   app_control={"enabled": True, "rules": [{"app": a} for a in ("streamcat", "bittorrent", "ssh", "tor")]})
    suricata.write_config(cfg, tmp_path, "lab", "ids")
    r = suricata.test_config(tmp_path, "lab")
    assert r["ok"], r["error"]
    bad = cfg_with(ips={"enabled": True, "et_open": False, "custom_rules": ['alert tcp any any -> any any (nokeyword; sid:1000002;)']})
    suricata.write_config(bad, tmp_path, "lab", "ids")
    r = suricata.test_config(tmp_path, "lab")
    assert not r["ok"] and "nokeyword" in r["error"]


def test_nfqueue_capability_env(monkeypatch):
    monkeypatch.setenv("FAC_NFQUEUE", "off")
    assert suricata.nfqueue_capability()["available"] is False
    assert suricata.effective_mode(cfg_with(ips={"enabled": True, "mode": "ips"})) == "ids"
    monkeypatch.setenv("FAC_NFQUEUE", "on")
    assert suricata.effective_mode(cfg_with(ips={"enabled": True, "mode": "ips"})) == "ips"
    assert suricata.effective_mode(cfg_with()) == "off"


def test_systemd_unit_and_argv(tmp_path, monkeypatch):
    monkeypatch.setenv("FAC_NFQUEUE", "on")
    cfg = cfg_with(ips={"enabled": True, "mode": "ips"})
    a = suricata.argv(cfg, tmp_path, "host", "ips")
    assert a[-2:] == ["-q", "0"] and "--pidfile" in a
    u = suricata.systemd_unit(a)
    assert "Conflicts=suricata.service" in u and "ExecStart=/usr/bin/suricata -c" in u
    assert "--af-packet" in suricata.argv(cfg, tmp_path, "lab", "ids")


# ------------------------------------------------------------------ nft fragment

def test_fragment_block_sets_always_present():
    s = compile_config(cfg_with()).script
    assert "set fac_block4 { type ipv4_addr; flags timeout; }" in s
    fwd = s.split("chain forward {")[1]
    assert fwd.index('ip saddr @fac_block4 counter drop comment "fac:ips:block-src"') < fwd.index("ct state established")
    assert 'tcp dport != { 22, 8443 } counter drop comment "fac:ips:block-in"' in s  # never lock out mgmt


def test_fragment_ips_scope_all(monkeypatch):
    monkeypatch.setenv("FAC_NFQUEUE", "on")
    s = compile_config(cfg_with(ips={"enabled": True, "mode": "ips", "inline_scope": "all"})).script
    assert 'counter queue num 0 bypass comment "fac:sys:ips"' in s and "ct mark and" not in s.split("chain ips")[1]
    r = compile_config(cfg_with(ips={"enabled": True, "mode": "ips"}))
    assert "chain ips" not in r.script and any("no policy has IPS" in w for w in r.warnings)


# ------------------------------------------------------------------ EVE parsing

ALERT = {"timestamp": "2026-12-05T09:26:51.559842+0000", "flow_id": 99, "in_iface": "ens35", "event_type": "alert",
         "src_ip": "203.0.113.50", "src_port": 59498, "dest_ip": "172.16.10.10", "dest_port": 8080, "proto": "TCP",
         "app_proto": "http",
         "alert": {"action": "allowed", "gid": 1, "signature_id": 9000001, "rev": 1, "severity": 1,
                   "signature": "FAC Web attack tool User-Agent (sqlmap)", "category": "Web Application Attack",
                   "source": {"ip": "203.0.113.50", "port": 59498}, "target": {"ip": "172.16.10.10", "port": 8080},
                   "metadata": {"fac_action": ["block"], "fac_lab": ["web-attack"]}},
         "http": {"hostname": "203.0.113.1", "url": "/", "http_user_agent": "sqlmap/1.7"}}


def test_parse_alert():
    e = ids.parse_event(ALERT)
    assert e["type"] == "alert" and e["sid"] == 9000001 and e["severity"] == 1 and e["proto"] == "tcp"
    assert e["fac_action"] == "block" and e["source_ip"] == "203.0.113.50" and e["target_ip"] == "172.16.10.10"
    assert e["user_agent"] == "sqlmap/1.7" and e["ts"] > 1.7e9
    legacy = ids.parse_eve([json.dumps(ALERT), "garbage"])
    assert legacy[0]["sid"] == 9000001 and legacy[0]["src"] == "203.0.113.50"


def test_parse_flow_dns_http_tls_stats_anomaly():
    flow = ids.parse_event({"event_type": "flow", "src_ip": "192.168.10.10", "dest_ip": "203.0.113.62", "proto": "TCP",
                            "dest_port": 443, "app_proto": "tls", "flow_id": 7,
                            "flow": {"pkts_toserver": 5, "pkts_toclient": 4, "bytes_toserver": 500,
                                     "bytes_toclient": 1500, "state": "closed", "reason": "timeout", "alerted": True}})
    assert flow["bytes"] == 2000 and flow["packets"] == 9 and flow["alerted"]
    q = ids.parse_event({"event_type": "dns", "dns": {"type": "query", "rrname": "c2.badcat.example", "rrtype": "A"}})
    assert q["rrname"] == "c2.badcat.example" and q["dns_type"] == "query"
    a = ids.parse_event({"event_type": "dns", "dns": {"version": 2, "type": "answer", "rrname": "x.example",
                                                     "rcode": "NOERROR", "answers": [{"rrtype": "A", "rdata": "1.2.3.4"}]}})
    assert a["answers"] == ["1.2.3.4"] and a["rcode"] == "NOERROR"
    g = ids.parse_event({"event_type": "dns", "dns": {"type": "answer", "rrname": "y", "grouped": {"A": ["5.6.7.8"]}}})
    assert g["answers"] == ["5.6.7.8"]
    h = ids.parse_event({"event_type": "http", "http": {"hostname": "malware.badcat.example", "url": "/x",
                                                       "http_method": "GET", "status": 200}})
    assert h["host"] == "malware.badcat.example" and h["status"] == 200
    t = ids.parse_event({"event_type": "tls", "tls": {"sni": "c2.badcat.example", "version": "TLSv1.3"}})
    assert t["sni"] == "c2.badcat.example"
    st = ids.parse_event({"event_type": "stats", "stats": {"uptime": 9, "capture": {"kernel_packets": 100, "kernel_drops": 1},
                                                          "decoder": {"pkts": 100, "bytes": 9000},
                                                          "detect": {"alert": 3, "engines": [{"rules_loaded": 15, "rules_failed": 0}]},
                                                          "flow": {"active": 2, "tcp": 3, "udp": 1}}})
    assert st["stats"]["kernel_packets"] == 100 and st["stats"]["rules_loaded"] == 15 and st["stats"]["alerts"] == 3
    an = ids.parse_event({"event_type": "anomaly", "anomaly": {"type": "stream", "event": "stream.pkt_invalid_ack"}})
    assert an["event"] == "stream.pkt_invalid_ack"
    assert ids.parse_event({"event_type": "fileinfo"}) is None


# ------------------------------------------------------------------ active response decisions
# (what counts as evidence: test_response_evidence.py)

SEEN = Seen(conn("203.0.113.50", "172.16.10.10", 8080))


def test_decide_block_rule_metadata_uses_attacker_side():
    cfg = cfg_with(ips={"enabled": True})
    d = ids.decide_block(ids.parse_event(ALERT), cfg, evidence=SEEN)
    assert d == {"ip": "203.0.113.50", "set": "fac_block4", "reason": "rule-metadata", "app": None, "timeout": 3600, "conn": None}
    # C2 rule: target:src_ip (the client is the victim) -> the server side is blocked
    c2 = dict(ALERT, src_ip="192.168.10.10", dest_ip="203.0.113.66",
              alert=dict(ALERT["alert"], source={"ip": "203.0.113.66"}, target={"ip": "192.168.10.10"}))
    assert ids.decide_block(ids.parse_event(c2), cfg, evidence=Seen(conn("192.168.10.10", "203.0.113.66", 8080)))["ip"] == "203.0.113.66"


def test_decide_block_filters():
    e = ids.parse_event(ALERT)

    def decide(alert, cfg, protected=None):
        return ids.decide_block(alert, cfg, protected, SEEN)
    assert decide(e, cfg_with(ips={"enabled": True})) and decide(e, cfg_with()) is None  # IDS off
    assert decide(e, cfg_with(ips={"enabled": True, "active_response": {"enabled": False}})) is None
    assert decide(e, cfg_with(ips={"enabled": True, "active_response": {"never_block": ["203.0.113.0/24"]}})) is None
    assert decide(e, cfg_with(ips={"enabled": True}), protected=["203.0.113.50"]) is None
    plain = ids.parse_event(dict(ALERT, alert={**ALERT["alert"], "metadata": {}}))
    assert decide(plain, cfg_with(ips={"enabled": True})) is None
    assert decide(plain, cfg_with(ips={"enabled": True, "active_response": {"severity_threshold": 1}}))["reason"] == "severity<=1"
    assert decide(plain, cfg_with(ips={"enabled": True, "active_response": {"sids": [9000001]}}))["reason"] == "sid"
    assert decide(plain, cfg_with(ips={"enabled": True, "drop_sids": [9000001]}))["reason"] == "sid"
    cat = cfg_with(ips={"enabled": True, "active_response": {"categories": ["Web Application Attack"]}})
    assert decide(plain, cat)["reason"] == "category"
    forced = cfg_with(ips={"enabled": True, "active_response": {"target": "dst"}})
    d = decide(e, forced)
    assert d["ip"] == "172.16.10.10" and d["conn"]["client"] == "203.0.113.50"  # a server: only for this client


def test_decide_block_app_control():
    alert = ids.parse_event(dict(ALERT, src_ip="192.168.10.10", dest_ip="203.0.113.62", alert={
        **ALERT["alert"], "signature_id": 9200030, "severity": 3, "source": {"ip": "203.0.113.62"},
        "target": {"ip": "192.168.10.10"}, "metadata": {"fac_app": ["streamcat"], "fac_action": ["block"]}}))
    cfg = cfg_with(app_control={"enabled": True, "rules": [{"app": "streamcat", "action": "block"}]})
    d = ids.decide_block(alert, cfg, evidence=Seen(conn("192.168.10.10", "203.0.113.62", 8080)))
    assert d["set"] == "app_streamcat_c4" and d["ip"] == "203.0.113.62" and d["app"] == "streamcat"
    mon = cfg_with(ips={"enabled": True}, app_control={"enabled": True, "rules": [{"app": "streamcat", "action": "monitor"}]})
    assert ids.decide_block(alert, mon) is None  # visibility rules never quarantine hosts


# ------------------------------------------------------------------ monitor + blocks (nft mocked)

class FakeRun:
    def __init__(self):
        self.calls, self.inputs = [], []

    def __call__(self, argv, ns=None, input=None, timeout=15, record=True):
        from fac.engine.runner import CmdResult
        self.calls.append((list(argv), ns))
        self.inputs.append(input)
        out = '{"nftables": []}' if argv[:3] == ["nft", "-j", "list"] else ""
        return CmdResult(list(argv), 0, out, "", 0, 0)


def test_monitor_ingests_incrementally_and_blocks(tmp_path, monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(ids.runner, "run", fake)
    monkeypatch.setattr(ids.Evidence, "connection", lambda self, a: SEEN.connection(a))
    cfg = cfg_with(ips={"enabled": True})
    m = ids.EveMonitor(tmp_path, "lab", cfg_provider=lambda: cfg)
    m._protected_cache = (9e18, ["203.0.113.1"])
    m.path.parent.mkdir(parents=True)
    dns = {"event_type": "dns", "timestamp": ALERT["timestamp"], "dns": {"type": "query", "rrname": "a.example"}}
    m.path.write_text(json.dumps(ALERT) + "\n" + json.dumps(dns) + "\n" + '{"event_type": "fl')  # partial line
    r = m.poll()
    assert r["lines"] == 2 and r["alerts"] == 1 and r["blocks"][0]["ip"] == "203.0.113.50"
    adds = [c for c, _ in fake.calls if c[:3] == ["nft", "add", "element"]]
    assert adds == [["nft", "add", "element", "inet", "fac", "fac_block4", "{ 203.0.113.50 timeout 3600s }"]]
    assert all(ns == "fac-fw" for _, ns in fake.calls)
    # second identical alert: already blocked -> no new nft call; partial line completes
    with open(m.path, "a") as f:
        f.write('ow", "flow": {}}\n' + json.dumps(ALERT) + "\n")
    r = m.poll()
    assert r["lines"] == 2 and r["alerts"] == 1 and r["blocks"] == []
    ev = get_db(tmp_path).events("lab", kinds=["alert"])
    assert len(ev) == 2 and ev[0]["sid"] == 9000001 and ev[0]["data"]["user_agent"] == "sqlmap/1.7"
    assert len(get_db(tmp_path).events("lab", kinds=["block"])) == 1
    assert m.recent_events(("dns",))[0]["rrname"] == "a.example"
    # truncation (rotation) is detected
    m.path.write_text(json.dumps(dns) + "\n")
    assert m.poll()["lines"] == 1
    # offset persisted across monitor instances
    m2 = ids.EveMonitor(tmp_path, "lab", lambda: cfg)
    assert m2.offset == m.offset and m2.poll()["lines"] == 0


def test_monitor_rotates_a_large_event_log_without_losing_lines(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(suricata, "sc", lambda d, t, cmd, **kw: asked.append(cmd) or {"ok": True})
    m = ids.EveMonitor(tmp_path, "lab", lambda: None)
    m.ROTATE_BYTES = 300
    m.path.parent.mkdir(parents=True)
    line = json.dumps({"event_type": "dns", "timestamp": ALERT["timestamp"], "dns": {"type": "query", "rrname": "a.example"}}) + "\n"
    m.path.write_text(line * 3)
    assert m.poll()["lines"] == 3 and asked == ["reopen-log-files"]
    assert m.old_path.exists() and not m.path.exists()
    with open(m.old_path, "a") as f:  # Suricata still writes to the renamed file until it reopens
        f.write(line)
    assert ids.EveMonitor(tmp_path, "lab", lambda: None).offset == m.offset
    assert m.poll()["lines"] == 1 and asked == ["reopen-log-files"] * 2
    with open(m.old_path, "a") as f:
        f.write(line)
    m.path.write_text(line)
    assert [m.poll()["lines"] for _ in range(3)] == [1, 1, 0]
    assert m.old_path.read_text() == line * 5  # the new file did not replace the part still being read


def test_monitor_goes_on_after_an_unfinished_line_in_the_rotated_file(tmp_path, monkeypatch):
    monkeypatch.setattr(suricata, "sc", lambda *a, **kw: {"ok": True})
    m = ids.EveMonitor(tmp_path, "lab", lambda: None)
    m.path.parent.mkdir(parents=True)
    line = json.dumps({"event_type": "dns", "timestamp": ALERT["timestamp"], "dns": {"type": "query", "rrname": "a.example"}}) + "\n"
    m.path.write_text(line)
    m.ROTATE_BYTES = 10
    assert m.poll()["lines"] == 1
    with open(m.old_path, "a") as f:
        f.write(line[:20])
    assert m.poll()["lines"] == 0  # no new file yet: the line may still be completed
    m.path.write_text(line * 3)
    m.ROTATE_BYTES = 10 ** 6
    assert sum(m.poll()["lines"] for _ in range(3)) == 3


def test_block_manager_add_remove_resync_and_expiry(tmp_path, monkeypatch):
    fake = FakeRun()
    monkeypatch.setattr(ids.runner, "run", fake)
    bm = ids.BlockManager(tmp_path)
    r = bm.add("lab", "198.51.100.7", reason="test", timeout=60)
    assert r["ok"] and r["entry"]["set"] == "fac_block4"
    bm.add("lab", "2001:db8::1", timeout=0)
    with pytest.raises(ValueError):
        bm.add("lab", "not-an-ip")
    with pytest.raises(ValueError):
        bm.add("lab", "198.51.100.8", set_name="fac_block6")
    lst = bm.list("lab")
    assert {e["ip"] for e in lst["active"]} == {"198.51.100.7", "2001:db8::1"}
    fake.calls.clear()
    assert bm.resync("lab") == {"restored": 2, "failed": 0}
    assert bm._nft("fac-fw", [("add", e, e["timeout"]) for e in lst["active"]]) == [None, None]
    script = fake.inputs[-1].splitlines()  # one transaction
    assert "add element inet fac fac_block6 { 2001:db8::1 }" in script  # permanent: no timeout
    assert "add element inet fac fac_block4 { 198.51.100.7 timeout 60s }" in script
    assert bm.remove("lab", "198.51.100.7")["ok"]
    assert not bm.remove("lab", "198.51.100.7")["ok"]
    st = bm._load("lab")
    for e in st["active"].values():
        e["expires"] = 1.0
    bm._save("lab", st)
    lst = bm.list("lab")
    assert lst["active"] == [] and lst["history"][0]["event"] == "expired"
    kinds = [e["kind"] for e in get_db(tmp_path).events("lab", order="asc")]
    assert kinds == ["block", "block", "unblock"]


@pytest.mark.skipif(not shutil.which("suricata"), reason="suricata not installed")
def test_third_party_rule_failures_are_warnings(tmp_path):
    up = tmp_path / "suricata" / "update" / "rules"
    up.mkdir(parents=True)
    (up / "suricata.rules").write_text('alert tcp any any -> any any (msg:"ok"; sid:2000001;)\n'
                                       'alert tcp any any -> any any (msg:"bad"; futurekeyword; sid:2000002;)\n')
    cfg = cfg_with(ips={"enabled": True})
    assert suricata.update_rules_path(tmp_path) == up / "suricata.rules"
    suricata.write_config(cfg, tmp_path, "lab", "ids")
    r = suricata.test_config(tmp_path, "lab")
    assert r["ok"] and "suricata-update.rules" in r["warnings"][0]
    assert suricata.list_rules(cfg, tmp_path, source="suricata-update")["total"] == 2


def test_supported_app_rule_filters_unknown_protocols():
    rule = 'alert ip any any -> any any (msg:"x"; app-layer-protocol:bittorrent-dht; sid:1;)'
    assert not suricata.supported_app_rule(rule, frozenset({"http", "tls"}))  # Suricata 6.0 (Ubuntu 22.04)
    assert suricata.supported_app_rule(rule, frozenset({"bittorrent-dht"}))
    assert suricata.supported_app_rule(rule, None)  # unknown engine: keep the rule
    assert suricata.supported_app_rule('alert tls any any -> any any (tls.sni; content:"a"; sid:2;)', frozenset())


def test_same_content_is_tested_once(tmp_path, monkeypatch):
    """suricata -T takes minutes with ET Open: proposal, approval and apply of one change share the result."""
    from types import SimpleNamespace
    runs, ok = [], [True]
    monkeypatch.setattr(suricata, "_TESTED", {})
    monkeypatch.setattr(suricata, "installed", lambda: True)
    monkeypatch.setattr(suricata.system, "get_links", lambda ns: [])
    monkeypatch.setattr(suricata, "version", lambda: "6.0.4")
    monkeypatch.setattr(suricata, "app_layer_protos", lambda: None)     # asked once in the life of a process: not a test of the rules
    monkeypatch.setattr(suricata.runner, "run", lambda argv, **k: runs.append(argv) or suricata.runner.CmdResult(argv, 0 if ok[0] else 1, "", "", 0, 0.0))
    cfg = FacConfig.model_validate(DEFAULT_CONFIG)
    cfg.ips.enabled = True

    def test(base):
        suricata.write_config(cfg, tmp_path, "lab", "ids", base=tmp_path / base)
        return suricata.test_config(tmp_path, "lab", base=tmp_path / base)["ok"]
    assert test("a") and test("b") and len(runs) == 1
    cfg.ips.custom_rules = ['alert tcp any any -> any any (msg:"x"; sid:9900001; rev:1;)']
    ok[0] = False
    assert not test("c") and not test("d") and len(runs) == 3  # changed rules are tested; a failure is not remembered


def test_two_rule_tests_never_run_at_the_same_time(tmp_path, monkeypatch):
    """Side by side on a small VM both would run into the time limit; the second one uses the first result."""
    import threading
    import time
    from types import SimpleNamespace
    runs = []
    monkeypatch.setattr(suricata, "_TESTED", {})
    monkeypatch.setattr(suricata, "installed", lambda: True)
    monkeypatch.setattr(suricata.system, "get_links", lambda ns: [])
    monkeypatch.setattr(suricata, "version", lambda: "6.0.4")
    monkeypatch.setattr(suricata, "app_layer_protos", lambda: None)     # asked once in the life of a process: not a test of the rules
    monkeypatch.setattr(suricata.runner, "run", lambda argv, **k: (runs.append(1), time.sleep(0.3)) and suricata.runner.CmdResult(argv, 0, "", "", 0, 0.0))
    suricata.write_config(FacConfig.model_validate(DEFAULT_CONFIG), tmp_path, "lab", "ids")
    ts = [threading.Thread(target=suricata.test_config, args=(tmp_path, "lab")) for _ in range(2)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(runs) == 1


def test_a_block_that_nft_did_not_delete_stays_on_record(tmp_path, monkeypatch):
    from fac.engine.runner import CmdResult
    fake = FakeRun()
    monkeypatch.setattr(ids.runner, "run", fake)
    bm = ids.BlockManager(tmp_path)
    bm.add("lab", "198.51.100.7", timeout=0)
    bm.add("lab", "198.51.100.8", timeout=0, source="ai")
    err = {"text": "Operation not permitted"}
    monkeypatch.setattr(ids.runner, "run", lambda argv, **k: CmdResult(list(argv), 1, "", err["text"], 0, 0))
    r = bm.remove("lab", "198.51.100.7")
    assert not r["ok"] and r["error"] and bm.is_blocked("lab", "198.51.100.7")
    err["text"] = "Error: Could not process rule: No such file or directory"
    assert bm.remove("lab", "198.51.100.7", source="ai")["ok"] and bm.is_blocked("lab", "198.51.100.7")  # not the AI's block
    assert bm.remove("lab", "198.51.100.7")["ok"] and not bm.is_blocked("lab", "198.51.100.7")


def test_capture_sockets_are_counted_per_interface():
    text = """sk               RefCnt Type Proto  Iface R Rmem   User   Inode
00000000a1 3      3    0003   2     1 0      0      101
00000000a2 3      3    0003   2     1 0      0      102
00000000a3 3      3    0003   3     0 0      0      103
00000000a4 3      3    88cc   4     1 0      0      104
"""
    assert suricata.capture_sockets(text) == {2: 2}  # not running, or for one protocol only (lldp): not a capture

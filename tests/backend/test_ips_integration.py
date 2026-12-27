"""End-to-end security engines against the real kernel and a real Suricata in
the Practice Lab (namespaces; respects FAC_LAB_PREFIX):

apply (nft + Suricata AF_PACKET in fac-fw) -> attack traffic -> EVE alert ->
active response puts the attacker into an nft set -> traffic blocked ->
unblock restores; application control by address and by TLS SNI; analytics
sampler; API. Skips cleanly without root or Suricata."""
import shutil
import threading
import time

import pytest
from fastapi.testclient import TestClient

from conftest import needs_root
from fac.engine import analytics, ids, lab, suricata, system
from fac.engine.apply import ApplyManager
from fac.models import FacConfig
from fac.store import Store

pytestmark = [needs_root, pytest.mark.skipif(not shutil.which("suricata"), reason="suricata not installed")]


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("sec")
    store = Store(d)
    am = ApplyManager(store)
    r = lab.create(d)
    assert r["ok"], r["steps"]
    data = store.candidate().model_dump()
    data["ips"].update(enabled=True, mode="ids", et_open=False)  # ET Open is verified on the VM (V-SEC-05)
    data["app_control"] = {
        "enabled": True,
        "custom_apps": [{"id": "catvideo", "name": "Cat video (SNI only)", "category": "video",
                         "domains": ["streamcat.example"]}],
        "rules": [{"app": "meowtalk", "action": "block"}, {"app": "catvideo", "action": "block"},
                  {"app": "lab_web", "action": "monitor"}]}
    store.save_candidate(FacConfig.model_validate(data))
    res = am.apply(target="lab", confirm_timeout=0, message="security test")
    assert res["ok"], res
    mon = ids.get_monitor(d, "lab")
    yield store, am, d, mon
    suricata.stop(d, "lab")
    lab.destroy(d)


def wait_for(mon, pred, timeout=20.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        mon.poll()
        v = pred()
        if v:
            return v
        time.sleep(0.5)
    return None


def alerts(d, sid=None, kind="alert"):
    return analytics.get_db(d).events("lab", kinds=[kind], sid=sid)


def blocked(d, ip, set_name="fac_block4"):
    return ip in ids.kernel_set_elements("fac-fw").get(set_name, set())


def test_engine_running(env):
    _, _, d, _ = env
    st = suricata.status(d, "lab")
    assert st["running"] and st["mode"] == "ids" and st["via"] == "procs"
    assert st["rules_loaded"] >= 15 and st["rules_failed"] == 0
    assert st["nfqueue"]["available"] in (True, False)
    assert "app_control" in system.get_ruleset("fac-fw")["text"] and "fac_block4" in system.get_ruleset("fac-fw")["text"]


def test_web_attack_detected_and_attacker_blocked(env):
    _, _, d, mon = env
    p = lab.http_probe("fac-wan", "203.0.113.1", 80, ua="sqlmap/1.7.2#stable (https://sqlmap.org)")
    assert p["result"]["ok"]  # IDS is out of band: the first request passes
    a = wait_for(mon, lambda: alerts(d, 9000001))
    assert a and a[0]["src"] == "203.0.113.50" and a[0]["dst"] == "172.16.10.10" and a[0]["severity"] == 1
    assert wait_for(mon, lambda: blocked(d, "203.0.113.50"))
    p = lab.http_probe("fac-wan", "203.0.113.1", 80, timeout=1.5)
    assert not p["result"]["ok"]
    assert "fac:ips:block-src" in {h["rule"] for h in p["rule_hits"]}
    bl = ids.BlockManager(d).list("lab")
    e = [x for x in bl["active"] if x["ip"] == "203.0.113.50"][0]
    assert e["source"] == "auto" and e["sid"] == 9000001 and e["in_kernel"] and 0 < e["remaining"] <= 3600
    assert ids.BlockManager(d).remove("lab", "203.0.113.50")["ok"]
    assert not blocked(d, "203.0.113.50")
    assert lab.http_probe("fac-wan", "203.0.113.1", 80)["result"]["ok"]


def test_c2_tls_and_dns_detected_and_connection_cut(env):
    _, _, d, mon = env
    q = lab.dns_probe("fac-lan", "c2.badcat.example", server="203.0.113.50")
    assert q["result"]["answers"] == ["203.0.113.66"]
    t = lab.tls_probe("fac-lan", "203.0.113.66", "c2.badcat.example")
    assert t["result"]["connected"]
    assert wait_for(mon, lambda: alerts(d, 9000010)), "DNS query alert"
    a = wait_for(mon, lambda: alerts(d, 9000011))
    assert a and a[0]["category"] == "Malware Command and Control Activity Detected"
    # the client named the server and FAC's resolver did not confirm it: only this client loses this server
    assert wait_for(mon, lambda: blocked(d, "192.168.10.10 . 203.0.113.66", "fac_cut4"))
    assert not blocked(d, "192.168.10.10") and not blocked(d, "203.0.113.66")
    p = lab.http_probe("fac-lan", "203.0.113.66", 80, host="malware.badcat.example", timeout=1.5)
    assert not p["result"]["ok"] and "fac:ips:cut" in {h["rule"] for h in p["rule_hits"]}
    e = [x for x in ids.BlockManager(d).list("lab")["active"] if x["ip"] == "203.0.113.66"][0]
    assert e["client"] == "192.168.10.10" and e["in_kernel"]
    assert ids.BlockManager(d).remove("lab", "203.0.113.66")["ok"]
    assert lab.http_probe("fac-lan", "203.0.113.66", 80, host="update.catos.example")["result"]["ok"]


def test_app_block_by_address(env):
    p = lab.http_probe("fac-lan", "203.0.113.63", 80, host="chat.meowtalk.example", timeout=1.5)
    assert not p["result"]["ok"]
    assert "fac:app:meowtalk" in {h["rule"] for h in p["rule_hits"]}


def test_app_block_by_tls_sni(env):
    _, _, d, mon = env
    assert lab.http_probe("fac-lan", "203.0.113.62", 80, host="203.0.113.62")["result"]["ok"]  # IP alone: allowed
    lab.tls_probe("fac-lan", "203.0.113.62", "video.streamcat.example")
    assert wait_for(mon, lambda: [a for a in alerts(d, kind="app") if a["app"] == "catvideo"])
    assert wait_for(mon, lambda: blocked(d, "192.168.10.10 . 203.0.113.62 . tcp . 443", "app_catvideo_c4"))
    p = lab.tls_probe("fac-lan", "203.0.113.62", "video.streamcat.example", timeout=1.5)
    assert not p["result"]["connected"] and "fac:app:catvideo" in {h["rule"] for h in p["rule_hits"]}
    assert not blocked(d, "203.0.113.62", "app_catvideo_4")  # a name sent by one client does not take the server from others
    assert lab.http_probe("fac-lan", "203.0.113.62", 80, host="203.0.113.62")["result"]["ok"]
    assert ids.BlockManager(d).remove("lab", "203.0.113.62", "app_catvideo_c4")["ok"]


def test_app_monitor_counts_without_blocking(env):
    _, _, d, mon = env
    p = lab.http_probe("fac-lan", "203.0.113.60", 80, host="www.example.com")
    assert p["result"]["ok"] and "fac:app:lab_web" in {h["rule"] for h in p["rule_hits"]}
    assert wait_for(mon, lambda: [a for a in alerts(d, kind="app") if a["app"] == "lab_web"])
    assert not blocked(d, "203.0.113.60", "app_lab_web_4")


def test_blocks_survive_reapply_and_suricata_reloads(env):
    store, am, d, _ = env
    r = ids.BlockManager(d).add("lab", "198.51.100.9", reason="test", timeout=600)
    assert r["ok"] and blocked(d, "198.51.100.9")
    pid = suricata.status(d, "lab")
    data = store.candidate().model_dump()
    data["ips"]["disabled_sids"] = [9000005]  # rules-only change -> hot reload, same process
    store.save_candidate(FacConfig.model_validate(data))
    res = am.apply(target="lab", confirm_timeout=0)
    assert res["ok"], res
    ips_step = [s for s in res["steps"] if s["engine"] == "ips"][0]
    assert any("reload-rules" in c for c in ips_step["commands"])
    nft_step = [s for s in res["steps"] if s["engine"] == "nftables"][0]
    assert any("blocked addresses loaded with the ruleset" in c for c in nft_step["commands"])  # not only re-added afterwards
    assert blocked(d, "198.51.100.9")  # table was replaced, element restored
    assert suricata.status(d, "lab")["started"] == pid["started"]
    ids.BlockManager(d).remove("lab", "198.51.100.9")


def test_block_list_and_kernel_agree_after_a_rollback(env):
    store, am, d, _ = env
    bm = ids.BlockManager(d)
    assert bm.add("lab", "198.51.100.10", timeout=600)["ok"]
    res = am.apply(target="lab", confirm_timeout=60)
    assert res["ok"] and res["state"] == "pending_confirm", res
    assert bm.remove("lab", "198.51.100.10")["ok"] and bm.add("lab", "198.51.100.11", timeout=600)["ok"]
    r = am.rollback()
    assert r["ok"], r
    assert not blocked(d, "198.51.100.10") and blocked(d, "198.51.100.11")
    bm.remove("lab", "198.51.100.11")


def test_analytics_sampler_in_lab(env):
    store, _, d, _ = env
    s = analytics.Sampler(d, cfg_provider=lambda t: store.running(t))
    s.sample("lab")
    lab.bulk_probe("fac-lan", "203.0.113.60", 80, seconds=1.5)
    live = s.sample("lab")
    assert live["sessions"] >= 1 and live["ruleset_loaded"]
    assert any(t["key"] == "192.168.10.10" for t in live["top_src"])
    assert any(t["key"] == "lab_web" for t in live["top_apps"])
    assert live["interfaces"]["ens34"]["tx_bps"] > 0
    db = analytics.get_db(d)
    now = time.time()
    assert db.top("lab", "talker.src", now - 60, now + 1)[0]["key"] == "192.168.10.10"
    assert db.stat("lab", "sessions", now - 60, now + 1)["samples"] == 1


def test_security_api_against_lab(env, monkeypatch):
    _, _, d, _ = env
    monkeypatch.setattr("fac.app.AUTH_DISABLED", True)
    from fac.app import create_app
    c = TestClient(create_app(d), headers={"X-FAC-Request": "1"})
    st = c.get("/api/security/status", params={"target": "lab"}).json()
    assert st["running"] and st["configured"]["effective_mode"] == "ids" and st["eve_counts"].get("alert", 0) >= 3
    pipe = c.get("/api/security/ids/pipeline", params={"target": "lab"}).json()
    assert [s["id"] for s in pipe["stages"]] == ["capture", "decode", "detect", "alert", "respond", "enforce"]
    assert pipe["stages"][4]["blocks_1h"] >= 2
    al = c.get("/api/security/alerts", params={"target": "lab", "kind": "all"}).json()
    assert len(al["alerts"]) >= 4
    b = c.post("/api/security/blocks", json={"target": "lab", "ip": "198.51.100.77", "timeout": 60},
               headers={"X-FAC-Request": "1"})
    assert b.status_code == 200 and blocked(d, "198.51.100.77")
    lst = c.get("/api/security/blocks", params={"target": "lab"}).json()
    assert any(e["ip"] == "198.51.100.77" for e in lst["active"]) and "fac:ips:block-src" in lst["counters"]
    assert c.delete("/api/security/blocks/198.51.100.77", params={"target": "lab"}).status_code == 200
    apps = c.get("/api/security/apps/stats", params={"target": "lab"}).json()
    assert "meowtalk" in apps["counters"]
    ev = c.get("/api/security/eve/events", params={"target": "lab", "types": "dns,tls"}).json()["events"]
    assert any(e.get("rrname") == "c2.badcat.example" for e in ev)  # DNS query logged by Suricata
    ev = c.get("/api/security/eve/events", params={"target": "lab", "types": "http", "q": "example.com"}).json()["events"]
    assert ev and all(e["type"] == "http" for e in ev)


@pytest.mark.skipif(not shutil.which("ndpiReader"), reason="ndpiReader not installed")
def test_ndpi_offline_report(env):
    _, _, d, _ = env
    from fac.engine import appctl
    stop = threading.Event()

    def traffic():
        while not stop.is_set():
            lab.http_probe("fac-lan", "203.0.113.60", 80, host="www.example.com", timeout=1)
            time.sleep(0.2)

    th = threading.Thread(target=traffic, daemon=True)
    th.start()
    try:
        r = appctl.ndpi_report(d, "fac-fw", "ens34", 3)
    finally:
        stop.set()
        th.join(5)
    assert r["ok"], r
    assert r["flows"] >= 1 and any(p["protocol"].startswith("HTTP") for p in r["protocols"])


def test_ips_mode_inline_or_fallback(env):
    """Cloud (no nft_queue): IPS request degrades to IDS with a warning.
    VMware (generic kernel): Suricata runs inline on NFQUEUE and drops the
    Nikto request itself (drop_sids), without active response."""
    store, am, d, mon = env
    data = store.candidate().model_dump()
    data["ips"].update(mode="ips", drop_sids=[9000002])
    data["ips"]["active_response"]["enabled"] = False
    for p in data["policies"]:
        if p["id"] == 30:  # Internet -> DMZ web (DNAT 203.0.113.1:80)
            p["ips"] = True
    store.save_candidate(FacConfig.model_validate(data))
    res = am.apply(target="lab", confirm_timeout=0)
    assert res["ok"], res
    st = suricata.status(d, "lab")
    if not suricata.nfqueue_capability(refresh=True)["available"]:
        assert st["mode"] == "ids" and st["running"]
        assert any("nft_queue" in w for w in res["warnings"])
        assert " queue " not in system.get_ruleset("fac-fw")["text"]
        return
    # nft >= 1.0.3 lists "queue num 0 bypass", nft 1.0.2 (Ubuntu 22.04) "queue flags bypass to 0"
    rs = system.get_ruleset("fac-fw")["text"]
    assert st["mode"] == "ips" and ("queue num 0 bypass" in rs or "queue flags bypass to 0" in rs)
    assert lab.http_probe("fac-wan", "203.0.113.1", 80)["result"]["ok"]  # inspected inline, accepted
    bad = lab.http_probe("fac-wan", "203.0.113.1", 80, ua="Nikto/2.5.0", timeout=2)
    assert not bad["result"]["ok"]
    a = wait_for(mon, lambda: alerts(d, 9000002))
    assert a and a[0]["action"] == "blocked"
    assert not blocked(d, "203.0.113.50")  # dropped by Suricata itself, not by active response


def test_a_connection_right_after_the_start_is_seen(env):
    # the control socket answers before the capture sockets are open: "started" must mean that nothing is missed any more
    store, _, d, mon = env
    cfg = store.candidate()
    for n in range(4):
        assert suricata.start(cfg, d, "lab", "ids")["ok"]
        name = f"start{n}.example"
        assert lab.http_probe("fac-lan", "203.0.113.60", 80, name)["result"]["ok"]
        assert wait_for(mon, lambda: any(e.get("host") == name for e in mon.recent["http"]), 8), f"start {n}: the connection was not seen"


def test_disable_ids_stops_engine(env):
    store, am, d, _ = env
    data = store.candidate().model_dump()
    data["ips"]["enabled"] = False
    store.save_candidate(FacConfig.model_validate(data))
    res = am.apply(target="lab", confirm_timeout=0)
    assert res["ok"], res
    assert not suricata.running(d, "lab")


def test_rollback_restores_engine_state(env):
    store, am, d, _ = env
    assert not suricata.running(d, "lab")
    data = store.candidate().model_dump()
    data["ips"].update(enabled=True, mode="ids")
    store.save_candidate(FacConfig.model_validate(data))
    res = am.apply(target="lab", confirm_timeout=60)
    assert res["ok"] and res["state"] == "pending_confirm"
    assert suricata.running(d, "lab")
    rb = am.rollback(reason="test")
    assert rb["ok"], rb
    assert not suricata.running(d, "lab")  # back to the pre-apply state (stopped)

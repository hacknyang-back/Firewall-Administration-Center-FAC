"""v0.2.0 cross-engine integration in the real kernel (Practice Lab, needs root).

One lab, *every* engine enabled in one candidate (policies + NAT + Suricata IDS
+ active response + application control + DNS filter + WireGuard road warrior +
QoS + interface address/MTU + static route), then:

validate (all engines ok) -> apply with confirm timeout -> each engine's real
effect probed with lab traffic -> manual rollback restores ALL engines exactly
-> re-apply + confirm -> idempotent re-apply (no restarts) -> auto-rollback by
timer restores -> failure injection mid-apply restores the engines applied
before -> a validation error is reported per engine -> server restart (new
app instance) keeps engines and status endpoints sane -> an unconfirmed apply
interrupted by a "crash" is rolled back at the next start.

Respects FAC_LAB_PREFIX (run with e.g. FAC_LAB_PREFIX=qa)."""
import hashlib
import json
import re
import shutil
import time

import pytest
from fastapi.testclient import TestClient

from conftest import needs_root
from fac.app import create_app
from fac.compiler import services as svc
from fac.engine import dnsfilter, ids, lab, network, procs, qos, runner, suricata, vpn
from fac.models import FacConfig

pytestmark = [needs_root,
              pytest.mark.skipif(not (shutil.which("suricata") and shutil.which("dnsmasq") and shutil.which("wg")),
                                 reason="needs suricata, dnsmasq and wireguard-tools")]
H = {"X-FAC-Request": "1"}
FW = "fac-fw"


# ------------------------------------------------------------------ helpers

def edit(store, fn):
    c = store.candidate().model_dump()
    fn(c)
    store.save_candidate(FacConfig.model_validate(c))


def _norm_nft(text: str) -> str:
    text = re.sub(r"counter packets \d+ bytes \d+", "counter", text)
    text = re.sub(r" expires \S+", "", text)
    text = re.sub(r"elements = \{[^}]*\}", "elements = {}", text, flags=re.S)  # dynamic block/app sets
    return text.strip()


def _routes():
    r = runner.run(["ip", "-j", "route", "show", "table", "main"], ns=FW, record=False)
    return sorted((x.get("dst"), x.get("gateway"), x.get("dev"), x.get("protocol")) for x in json.loads(r.stdout or "[]"))


def _qdiscs():
    out = {}
    for dev in ("ens33", "ens34", "ens35"):
        r = runner.run(["tc", "-j", "qdisc", "show", "dev", dev], ns=FW, record=False)
        out[dev] = sorted((q.get("kind"), q.get("handle"), q.get("parent", "root")) for q in json.loads(r.stdout or "[]"))
    return out


def _digest(p):
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def fingerprint(d) -> dict:
    """Everything a rollback must restore, per engine."""
    st = network.read_state(FW)
    links = {n: (sorted(st["links"][n]["addresses"]), st["links"][n]["mtu"], st["links"][n]["up"])
             for n in ("ens33", "ens34", "ens35")}
    wg = vpn._link("wg0", FW)
    wgconf = runner.run(["wg", "showconf", "wg0"], ns=FW, record=False)
    sp = suricata.paths(d, "lab")
    return {
        "nftables": _norm_nft(runner.run(["nft", "list", "table", "inet", "fac"], ns=FW, record=False).stdout),
        "network": {"links": links, "routes": _routes()},
        "vpn": {"link": bool(wg), "conf": hashlib.sha256(wgconf.stdout.encode()).hexdigest()[:16] if wg else None},
        "dns": {"running": dnsfilter.running("lab", d),
                "conf": _digest(dnsfilter.target_dir("lab", d) / "dnsmasq.conf") if dnsfilter.running("lab", d) else None},
        "qos": _qdiscs(),
        "ips": {"running": suricata.running(d, "lab"),
                "yaml": _digest(sp["yaml"]) if suricata.running(d, "lab") else None},
    }


def assert_same(a: dict, b: dict):
    for k in a:
        assert a[k] == b[k], f"engine {k} differs:\n{a[k]}\n!=\n{b[k]}"


def pid(d, name):
    return procs.status(d, name, FW).get("pid")


def wait_for(fn, timeout=20.0, step=0.5):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def enable_everything(store, client):
    r = client.post("/api/vpn/lab/road/setup", headers=H).json()
    assert r["ok"], r
    zone = r["zone"]

    def f(c):
        c["policies"].insert(0, {"id": 5, "name": "VPN-to-LAN", "src_zone": zone, "dst_zone": "LAN",
                                 "service": ["SSH", "PING"], "action": "accept"})
        c["ips"].update(enabled=True, mode="ids", et_open=False)
        c["ips"]["active_response"].update(enabled=True)
        c["app_control"] = {"enabled": True, "rules": [{"app": "meowtalk", "action": "block"}]}
        c["dns_filter"] = {"enabled": True, "categories": ["ads", "malware"],
                           "blocked_domains": ["video.streamcat.example"]}
        c["qos"] = {"enabled": True, "interface": "ens34", "bandwidth_mbit": 10,
                    "classes": [{"name": "Web", "rate_mbit": 6, "ceil_mbit": 8, "match_service": ["HTTP"]}]}
        c["interfaces"] = [{"name": "ens35", "addresses": ["172.16.10.1/24", "172.16.20.1/24"], "mtu": 1400}]
        c["routes"] = [{"destination": "10.50.0.0/16", "gateway": "172.16.10.10", "metric": 50}]
    edit(store, f)
    return r


def touch_every_engine(c):
    """A second variant of the full config: every engine gets a change."""
    c["policies"][0]["service"] = ["SSH"]
    c["ips"]["disabled_sids"] = [9000002]
    c["app_control"]["rules"].append({"app": "streamcat", "action": "block"})
    c["dns_filter"]["blocked_domains"] = ["files.p2pshare.example"]
    c["qos"]["classes"][0]["ceil_mbit"] = 9
    c["interfaces"][0]["mtu"] = 1450
    c["routes"].append({"destination": "10.60.0.0/16", "gateway": "172.16.10.10"})
    c["wireguard"]["listen_port"] = 51821


# ------------------------------------------------------------------ fixture

@pytest.fixture(scope="module")
def env(tmp_path_factory):
    import fac.app as appmod
    d = tmp_path_factory.mktemp("v02")
    old = appmod.AUTH_DISABLED
    appmod.AUTH_DISABLED = True
    app = create_app(d)
    client = TestClient(app)
    r = lab.create(d)
    assert r["ok"], [s for s in r["steps"] if not s["ok"]]
    am, store = app.state.am, app.state.store
    base = am.apply(target="lab", confirm_timeout=0, message="v02 baseline")  # factory defaults
    assert base["ok"], base
    yield {"app": app, "client": client, "store": store, "am": am, "d": d, "f0": fingerprint(d)}
    try:
        if am.pending:
            am.rollback()
        lab.road_vpn_down(d)
        c = store.candidate().model_dump()
        for k in ("dns_filter", "wireguard", "qos", "ips", "app_control"):
            c[k]["enabled"] = False
        c["interfaces"], c["routes"] = [], []
        store.save_candidate(FacConfig.model_validate(c))
        am.apply(target="lab", confirm_timeout=0)
    finally:
        suricata.stop(d, "lab")
        lab.destroy(d)
        appmod.AUTH_DISABLED = old


# ------------------------------------------------------------------ tests (run in file order)

def test_validate_all_engines_ok(env):
    enable_everything(env["store"], env["client"])
    v = env["client"].post("/api/validate", json={"target": "lab"}, headers=H).json()
    assert v["ok"], v["errors"]
    names = {e["name"] for e in v["engines"]}
    assert {"nftables", "network", "vpn", "appctl", "dns", "ips", "qos"} <= names
    assert all(e["ok"] for e in v["engines"]), [e for e in v["engines"] if not e["ok"]]


def test_apply_everything_and_probe_real_effects(env):
    am, d, client = env["am"], env["d"], env["client"]
    r = client.post("/api/apply", json={"target": "lab", "confirm_timeout": 300}, headers=H).json()
    assert r["ok"] and r["state"] == "pending_confirm", r
    steps = {s["engine"]: s for s in r["steps"]}
    assert {"nftables", "network", "vpn", "appctl", "dns", "ips", "qos"} <= set(steps), list(steps)
    assert all(s["ok"] for s in steps.values())
    env["apply_ms"] = r.get("duration_ms")
    env["step_ms"] = {k: v.get("ms") for k, v in steps.items()}
    # network: address, MTU, route
    st = network.read_state(FW)
    assert "172.16.20.1/24" in st["links"]["ens35"]["addresses"] and st["links"]["ens35"]["mtu"] == 1400
    assert any(x[0] == "10.50.0.0/16" for x in _routes())
    # nftables policy + NAT (DNAT 203.0.113.1:80 -> DMZ :8080)
    p = lab.probe("fac-lan", "tcp", "172.16.10.10", 8080, 2)
    assert p["result"]["ok"] and "fac:pol:20" in {h["rule"] for h in p["rule_hits"]}
    p = lab.http_probe("fac-wan", "203.0.113.1", 80)
    assert p["result"]["ok"] and "fac:nat:100" in {h["rule"] for h in p["rule_hits"]}
    # application control: meowtalk server address blocked
    p = lab.http_probe("fac-lan", "203.0.113.63", 80, host="chat.meowtalk.example", timeout=1.5)
    assert not p["result"]["ok"] and "fac:app:meowtalk" in {h["rule"] for h in p["rule_hits"]}
    # DNS filter: category + custom block, normal answer, bypass redirected
    assert lab.dns_probe("fac-lan", "ads.tracker.example")["result"]["rcode"] == "NXDOMAIN"
    assert lab.dns_probe("fac-lan", "video.streamcat.example")["result"]["rcode"] == "NXDOMAIN"
    assert lab.dns_probe("fac-lan", "www.example.com")["result"]["answers"] == ["203.0.113.60"]
    assert lab.dns_probe("fac-lan", "malware.badcat.example", "203.0.113.50")["result"]["rcode"] == "NXDOMAIN"
    # QoS: download to the LAN shaped below the 8 mbit ceil, classified by nft
    shaped = lab.bulk_probe("fac-lan", "203.0.113.60", 80, 2)
    assert 2 < shaped["result"]["mbps"] < 9.5, shaped["result"]
    assert "fac:qos:Web" in {h["rule"] for h in shaped["rule_hits"]}
    # WireGuard road warrior through the tunnel, policy VPN->LAN
    con = client.post("/api/vpn/lab/road/connect", headers=H).json()
    assert con["ok"], con
    p = client.post("/api/vpn/lab/road/probe", json={"proto": "tcp", "dst": "192.168.10.10", "port": 22},
                    headers=H).json()
    assert p["result"]["ok"] and "fac:pol:5" in {h["rule"] for h in p["rule_hits"]}, p
    client.post("/api/vpn/lab/road/disconnect", headers=H)
    # IDS + active response: web attack from the Internet host -> alert -> attacker quarantined
    mon = ids.get_monitor(d, "lab")
    assert suricata.running(d, "lab")
    lab.http_probe("fac-wan", "203.0.113.1", 80, ua="sqlmap/1.7.2#stable (https://sqlmap.org)")

    def blocked():
        mon.poll()
        return "203.0.113.50" in ids.kernel_set_elements(FW).get("fac_block4", set())
    assert wait_for(blocked, 30), "active response did not block the attacker"
    p = lab.http_probe("fac-wan", "203.0.113.1", 80, timeout=1.5)
    assert not p["result"]["ok"] and "fac:ips:block-src" in {h["rule"] for h in p["rule_hits"]}
    assert ids.BlockManager(d).remove("lab", "203.0.113.50")["ok"]
    # status endpoints agree
    assert client.get("/api/dns/status?target=lab").json()["running"]
    assert client.get("/api/vpn/status?target=lab").json()["up"]
    assert client.get("/api/qos/status?target=lab").json()["applied"]
    assert client.get("/api/security/status?target=lab").json()["running"]
    assert client.get("/api/apply/status?target=lab").json()["pending"]


def test_manual_rollback_restores_every_engine(env):
    client, d = env["client"], env["d"]
    t0 = time.time()
    r = client.post("/api/rollback", headers=H).json()
    env["rollback_ms"] = int((time.time() - t0) * 1000)
    assert r["ok"], r
    assert {x["engine"] for x in r["results"]} >= {"nftables", "network", "vpn", "dns", "ips", "qos"}
    assert_same(env["f0"], fingerprint(d))
    assert not dnsfilter.running("lab", d) and not suricata.running(d, "lab") and not vpn._link("wg0", FW)
    assert lab.probe("fac-lan", "tcp", "172.16.10.10", 8080, 2)["result"]["ok"]  # connectivity back
    assert lab.dns_probe("fac-lan", "ads.tracker.example", "203.0.113.50")["result"]["answers"]  # unfiltered


def test_reapply_confirm_and_idempotent(env):
    am, d, client = env["am"], env["d"], env["client"]
    r = client.post("/api/apply", json={"target": "lab", "confirm_timeout": 120}, headers=H).json()
    assert r["ok"], r
    c = client.post("/api/confirm", headers=H).json()
    assert c["ok"] and c["revision"]
    assert not client.get("/api/apply/status?target=lab").json()["dirty"]
    env["f1"] = fingerprint(d)
    pids = {n: pid(d, n) for n in ("dnsmasq", "suricata", "wireguard-go-wg0")}
    r2 = am.apply(target="lab", confirm_timeout=0, message="same config again")
    assert r2["ok"], r2
    ran = {s["engine"] for s in r2["steps"]}
    assert ran == {"nftables", "ips"}, ran  # only the always-on appliers; nothing drifted
    assert "unchanged" in " ".join(next(s for s in r2["steps"] if s["engine"] == "ips")["commands"])
    assert {n: pid(d, n) for n in pids} == pids  # no restarts
    assert_same(env["f1"], fingerprint(d))


def test_drift_is_repaired_on_apply(env):
    """A dead engine is re-applied even though its config section is unchanged."""
    am, d = env["am"], env["d"]
    dnsfilter.stop("lab", d)
    qos.clear("ens34", "fac-fw")
    r = am.apply(target="lab", confirm_timeout=0, message="repair drift")
    assert r["ok"], r
    ran = {s["engine"] for s in r["steps"]}
    assert {"dns", "qos"} <= ran and "vpn" not in ran, ran
    assert dnsfilter.running("lab", d)
    assert_same(env["f1"], fingerprint(d))


def test_auto_rollback_restores_every_engine(env):
    am, d, store = env["am"], env["d"], env["store"]
    edit(store, touch_every_engine)
    r = am.apply(target="lab", confirm_timeout=3, message="auto rollback")
    assert r["ok"] and r["state"] == "pending_confirm", r
    assert {s["engine"] for s in r["steps"]} >= {"nftables", "network", "vpn", "appctl", "dns", "ips", "qos"}
    assert any(x[0] == "10.60.0.0/16" for x in _routes())
    assert wait_for(lambda: am.last_event and am.last_event.get("type") == "rolled_back", 15, 0.25)
    assert am.last_event["ok"], am.last_event
    assert_same(env["f1"], fingerprint(d))
    assert lab.dns_probe("fac-lan", "ads.tracker.example")["result"]["rcode"] == "NXDOMAIN"


def test_failure_mid_apply_restores_previous_engines(env, monkeypatch):
    am, d = env["am"], env["d"]
    real = svc.tc_plan

    def broken(cfg, caps=None):  # a tc parameter the kernel rejects (QoS is the last applier)
        p = real(cfg, caps)
        p["commands"] = p["commands"] + [["tc", "qdisc", "add", "dev", cfg.qos.interface, "parent", "1:99",
                                          "handle", "99:", "nosuchqdisc"]]
        return p
    monkeypatch.setattr(svc, "tc_plan", broken)
    r = am.apply(target="lab", confirm_timeout=0, message="failure injection")
    assert not r["ok"] and r["failed_engine"] == "qos", r
    applied = [s["engine"] for s in r["steps"]]
    assert applied[-1] == "qos" and {"nftables", "network", "vpn", "dns", "ips"} <= set(applied)
    restored = {x["engine"]: x for x in r["restored"]}
    assert set(restored) == set(applied) and all(x["ok"] for x in restored.values()), r["restored"]
    assert "nosuchqdisc" in json.dumps(r["steps"][-1])
    monkeypatch.setattr(svc, "tc_plan", real)
    assert_same(env["f1"], fingerprint(d))
    assert am.pending is None
    assert lab.dns_probe("fac-lan", "files.p2pshare.example")["result"]["answers"]  # new block never active


def test_validation_error_reported_per_engine(env, monkeypatch):
    am, d, client = env["am"], env["d"], env["client"]
    real = svc.dnsmasq_conf
    monkeypatch.setattr(svc, "dnsmasq_conf", lambda *a, **k: real(*a, **k) + "no-such-dnsmasq-option=1\n")
    v = client.post("/api/validate", json={"target": "lab"}, headers=H).json()
    assert not v["ok"]
    bad = [e for e in v["engines"] if not e["ok"]]
    assert [e["name"] for e in bad] == ["dns"] and "dnsmasq --test" in bad[0]["errors"][0]
    r = am.apply(target="lab", confirm_timeout=0)
    assert not r["ok"] and "[dns]" in r["error"] and not r.get("steps")
    assert any(e["name"] == "dns" and not e["ok"] for e in r["engines"])
    monkeypatch.setattr(svc, "dnsmasq_conf", real)
    assert_same(env["f1"], fingerprint(d))


def test_server_restart_keeps_engines_and_status(env):
    d = env["d"]
    pids = {n: pid(d, n) for n in ("dnsmasq", "suricata", "wireguard-go-wg0")}
    app2 = create_app(d)  # a second server process would see the same data dir and kernel state
    with TestClient(app2) as c2:  # runs the startup hooks (recovery, pollers)
        assert c2.get("/api/dns/status?target=lab").json()["running"]
        vs = c2.get("/api/vpn/status?target=lab").json()
        assert vs["up"] and vs["peers"][0]["name"] == "lab-road"
        assert c2.get("/api/qos/status?target=lab").json()["applied"]
        ss = c2.get("/api/security/status?target=lab").json()
        assert ss["running"] and ss["mode"] == "ids"
        assert c2.get("/api/apply/status?target=lab").json()["pending"] is None
        lab_st = c2.get("/api/lab").json()
        assert lab_st["up"] and all(lab_st["servers"].values())
        assert c2.get("/api/analytics/live?target=lab").status_code == 200
        assert c2.get("/api/dashboard?target=lab").status_code == 200
    assert {n: pid(d, n) for n in pids} == pids  # nothing restarted by the new instance
    assert_same(env["f1"], fingerprint(d))


def test_unconfirmed_apply_rolled_back_after_crash(env):
    am, d, store = env["am"], env["d"], env["store"]
    r = am.apply(target="lab", confirm_timeout=600, message="crash during confirm window")
    assert r["ok"] and r["state"] == "pending_confirm"
    assert (d / "pending-apply-lab.json").exists()
    assert any(x[0] == "10.60.0.0/16" for x in _routes())
    # "crash": the process dies -> timer and in-memory snapshots are gone
    am.pending.timer.cancel()
    am.pending = None
    app3 = create_app(d)
    with TestClient(app3) as c3:
        ev = c3.get("/api/apply/status?target=lab").json()["last_event"]
        assert ev and ev["type"] == "rolled_back" and ev["ok"], ev
    assert not (d / "pending-apply-lab.json").exists()
    assert_same(env["f1"], fingerprint(d))
    # back to the confirmed config in the candidate for the teardown
    store.save_candidate(store.running("lab"))

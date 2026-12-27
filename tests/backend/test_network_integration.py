"""Real-kernel tests of the network service engines in the Practice Lab:
DNS filtering (dnsmasq) + redirect, WireGuard road-warrior tunnel
(wireguard-go when the kernel module is missing), QoS shaping measured with
real traffic, interface/route changes with auto-rollback. Needs root."""
import time

import pytest
from fastapi.testclient import TestClient

from conftest import needs_root
from fac.app import create_app
from fac.engine import dnsfilter, lab, network, qos, vpn
from fac.models import FacConfig

pytestmark = needs_root
H = {"X-FAC-Request": "1"}


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    import fac.app as appmod
    d = tmp_path_factory.mktemp("netlab")
    old = appmod.AUTH_DISABLED
    appmod.AUTH_DISABLED = True
    app = create_app(d)
    client = TestClient(app)
    r = lab.create(d)
    assert r["ok"], [s for s in r["steps"] if not s["ok"]]
    yield app.state.store, app.state.am, d, client
    # disable every engine again, then tear the lab down
    try:
        st = app.state.store
        c = st.candidate().model_dump()
        c["dns_filter"]["enabled"] = False
        c["wireguard"]["enabled"] = False
        c["qos"]["enabled"] = False
        st.save_candidate(FacConfig.model_validate(c))
        app.state.am.apply(target="lab", confirm_timeout=0)
    finally:
        lab.destroy(d)
        appmod.AUTH_DISABLED = old


def edit(store, fn):
    c = store.candidate().model_dump()
    fn(c)
    store.save_candidate(FacConfig.model_validate(c))


def apply(am, timeout=0):
    r = am.apply(target="lab", confirm_timeout=timeout, message="net-engines test")
    assert r["ok"], r
    return r


def test_lab_has_road_host(env):
    assert any(n["id"] == "fac-road" for n in lab.topology()["nodes"])
    p = lab.probe("fac-road", "icmp", "203.0.113.1", None, 2)
    assert p["result"]["ok"], p


def test_dns_filter_blocks_redirects_and_counts(env):
    store, am, d, client = env

    def f(c):
        c["dns_filter"] = {"enabled": True, "categories": ["ads", "malware"],
                           "blocked_domains": ["video.streamcat.example"], "allowed_domains": ["c2.badcat.example"]}
    edit(store, f)
    r = apply(am)
    assert "dns" in {s["engine"] for s in r["steps"]} and all(s["ok"] for s in r["steps"]), r["steps"]
    assert dnsfilter.running("lab", d)
    blocked = lab.dns_probe("fac-lan", "ads.tracker.example")
    assert blocked["result"]["rcode"] == "NXDOMAIN"
    ok = lab.dns_probe("fac-lan", "www.example.com")
    assert ok["result"]["answers"] == ["203.0.113.60"]
    allowed = lab.dns_probe("fac-lan", "c2.badcat.example")
    assert allowed["result"]["answers"] == ["203.0.113.66"]  # allowlist beats the malware category
    # a client asking the Internet resolver directly is redirected to the filter
    direct = lab.dns_probe("fac-lan", "malware.badcat.example", "203.0.113.50")
    assert direct["result"]["rcode"] == "NXDOMAIN"
    assert "fac:dns:redirect" in {h["rule"] for h in direct["rule_hits"]}
    time.sleep(0.3)
    s = dnsfilter.stats("lab", d)
    assert s["blocked"] >= 2 and s["by_category"].get("ads", 0) >= 1 and s["by_category"].get("malware", 0) >= 1
    assert s["top_clients"][0]["client"] == "192.168.10.10"
    # API
    t = client.post("/api/dns/test", json={"target": "lab", "name": "ads.tracker.example"}, headers=H).json()
    assert t["expected"]["blocked"] and t["result"]["rcode"] == "NXDOMAIN"
    assert client.get("/api/dns/status?target=lab").json()["running"]
    q = client.get("/api/dns/queries?target=lab&status=blocked").json()
    assert q and q[0]["status"] == "blocked"


def test_dns_dot_blocked(env):
    p = lab.probe("fac-lan", "tcp", "203.0.113.50", 853, 1)
    assert not p["result"]["ok"]
    assert "fac:dns:dot-block" in {h["rule"] for h in p["rule_hits"]}


def test_wireguard_road_warrior_tunnel(env):
    store, am, d, client = env
    r = client.post("/api/vpn/lab/road/setup", headers=H).json()
    assert r["ok"] and r["zone"]

    def f(c):
        c["policies"].insert(0, {"id": 5, "name": "VPN-to-LAN", "src_zone": r["zone"], "dst_zone": "LAN",
                                 "service": ["SSH", "PING"], "action": "accept"})
    edit(store, f)
    apply(am)
    st = client.get("/api/vpn/status?target=lab").json()
    assert st["up"] and st["public_key"] and st["peers"][0]["name"] == "lab-road"
    con = client.post("/api/vpn/lab/road/connect", headers=H).json()
    assert con["ok"], con
    p = client.post("/api/vpn/lab/road/probe", json={"proto": "tcp", "dst": "192.168.10.10", "port": 22},
                    headers=H).json()
    assert p["result"]["ok"], p
    assert p["result"]["reply"]["seen_src"] == r["address"].split("/")[0]  # came through the tunnel
    assert "fac:pol:5" in {h["rule"] for h in p["rule_hits"]}
    live = client.get("/api/vpn/status?target=lab").json()["peers"][0]["live"]
    assert live["latest_handshake"] and live["rx_bytes"] > 0 and live["endpoint"].startswith("203.0.113.80:")
    # without the tunnel the LAN is unreachable from the Internet side
    client.post("/api/vpn/lab/road/disconnect", headers=H)
    p2 = lab.probe("fac-road", "tcp", "192.168.10.10", 22, 1)
    assert not p2["result"]["ok"]
    # private key never appears in API answers
    assert "PrivateKey" not in str(st)


def test_wireguard_rollback_removes_interface(env):
    store, am, d, client = env
    cfg = store.candidate()
    edit(store, lambda c: c["wireguard"].update(enabled=False))
    apply(am)
    assert vpn._link("wg0", "fac-fw") is None
    edit(store, lambda c: c["wireguard"].update(enabled=True))
    am.apply(target="lab", confirm_timeout=30)
    assert vpn._link("wg0", "fac-fw")
    assert am.rollback()["ok"]
    assert vpn._link("wg0", "fac-fw") is None
    edit(store, lambda c: c["wireguard"].update(enabled=False))


def test_a_new_server_key_starts_with_the_apply_and_leaves_with_the_rollback(env):
    store, am, d, client = env
    edit(store, lambda c: c["wireguard"].update(enabled=True))
    apply(am)
    live = lambda: vpn.live_public_key("wg0", "fac-fw")
    old = live()
    new = client.post("/api/vpn/keys/rotate", json={"target": "lab"}, headers=H).json()["public_key"]
    st = client.get("/api/vpn/status?target=lab").json()
    assert live() == old == st["public_key"] and st["next_public_key"] == new != old
    r = am.apply(target="lab", confirm_timeout=30)
    assert r["ok"] and live() == new
    assert am.rollback()["ok"] and live() == old
    assert vpn.server_key(store.candidate(), d, "lab", staged=False)[1] == old
    apply(am)
    assert live() == new
    edit(store, lambda c: c["wireguard"].update(enabled=False, interface="wg7"))  # renamed and switched off in one step
    apply(am)
    assert vpn._link("wg0", "fac-fw") is None and vpn._made(d, "lab") == []
    edit(store, lambda c: c["wireguard"].update(interface="wg0"))


def test_qos_shapes_real_traffic(env):
    store, am, d, client = env
    base = lab.bulk_probe("fac-lan", "203.0.113.60", 80, 1.5)["result"]["mbps"]

    def f(c):
        c["qos"] = {"enabled": True, "interface": "ens34", "bandwidth_mbit": 10,
                    "classes": [{"name": "Web", "rate_mbit": 6, "ceil_mbit": 8, "match_service": ["HTTP"]}]}
    edit(store, f)
    r = apply(am)
    assert "qos" in {s["engine"] for s in r["steps"]} and all(s["ok"] for s in r["steps"]), r["steps"]
    client.get("/api/qos/stats?target=lab")
    shaped = lab.bulk_probe("fac-lan", "203.0.113.60", 80, 3)
    mbps = shaped["result"]["mbps"]
    assert base > 50 and 5 < mbps < 9.5, (base, mbps)  # ceil 8 mbit
    assert "fac:qos:Web" in {h["rule"] for h in shaped["rule_hits"]}
    s = client.get("/api/qos/stats?target=lab").json()
    web = next(c for c in s["egress"]["classes"] if c["name"] == "Web")
    assert web["bytes"] > 1_000_000 and web["rate_bps"] is not None
    # disable -> qdisc removed, throughput back
    edit(store, lambda c: c["qos"].update(enabled=False))
    apply(am)
    assert qos.read_state(d, "lab") is None
    assert lab.bulk_probe("fac-lan", "203.0.113.60", 80, 1)["result"]["mbps"] > 50


def test_qos_download_shaping_via_ifb(env):
    store, am, d, client = env

    def f(c):
        c["qos"] = {"enabled": True, "interface": "ens33", "bandwidth_mbit": 100, "ingress_enabled": True,
                    "ingress_mbit": 12, "classes": [{"name": "Web", "rate_mbit": 4, "ceil_mbit": 6,
                                                     "match_service": ["HTTP"]}]}
    edit(store, f)
    apply(am)
    mbps = lab.bulk_probe("fac-lan", "203.0.113.60", 80, 3)["result"]["mbps"]
    assert 3.5 < mbps < 7, mbps  # download limited on the WAN *ingress* by the IFB tree (Web ceil 6)
    s = client.get("/api/qos/stats?target=lab").json()
    web = next(c for c in s["ingress"]["classes"] if c["name"] == "Web")
    assert s["ingress"]["dev"] == "ifbens33" and web["bytes"] > 500_000
    edit(store, lambda c: c["qos"].update(enabled=False))
    apply(am)
    assert "ifbens33" not in network.read_state("fac-fw")["links"]


def test_qos_rollback_restores_previous_tree(env):
    store, am, d, client = env
    edit(store, lambda c: c.update(qos={"enabled": True, "interface": "ens34", "bandwidth_mbit": 20}))
    apply(am)
    edit(store, lambda c: c["qos"].update(bandwidth_mbit=5))
    am.apply(target="lab", confirm_timeout=30)
    assert qos.read_state(d, "lab")["commands"][1][-3] == "5mbit"
    assert am.rollback()["ok"]
    assert qos.read_state(d, "lab")["commands"][1][-3] == "20mbit"
    edit(store, lambda c: c["qos"].update(enabled=False))
    apply(am)


def test_network_change_auto_rollback(env):
    store, am, d, client = env
    before = network.read_state("fac-fw")

    def f(c):
        c["interfaces"] = [{"name": "ens35", "addresses": ["172.16.10.1/24", "172.16.20.1/24"], "mtu": 1400}]
        c["routes"] = [{"destination": "10.50.0.0/16", "gateway": "172.16.10.10", "metric": 50}]
    edit(store, f)
    plan = client.post("/api/net/plan", json={"target": "lab"}, headers=H).json()
    assert plan["ok"] and plan["changes"] == 3
    r = am.apply(target="lab", confirm_timeout=2)
    assert r["ok"] and r["state"] == "pending_confirm"
    step = next(s for s in r["steps"] if s["engine"] == "network")
    assert all(c["ok"] for c in step["verify"]), step["verify"]
    mid = network.read_state("fac-fw")
    assert "172.16.20.1/24" in mid["links"]["ens35"]["addresses"] and mid["routes"]
    assert lab.probe("fac-lan", "tcp", "172.16.10.10", 8080, 1)["result"]["ok"]
    time.sleep(3.5)  # confirm timeout expires -> automatic rollback
    assert am.last_event["type"] == "rolled_back" and am.last_event["ok"]
    after = network.read_state("fac-fw")
    assert after["links"]["ens35"] == before["links"]["ens35"]
    assert after["routes"] == before["routes"] == []
    assert lab.probe("fac-lan", "tcp", "172.16.10.10", 8080, 1)["result"]["ok"]
    v = client.post("/api/net/verify", json={"target": "lab", "use_running": True}, headers=H).json()
    assert v["ok"]
    edit(store, lambda c: c.update(interfaces=[], routes=[]))


def test_network_invalid_gateway_rejected(env):
    store, am, d, client = env
    edit(store, lambda c: c.update(routes=[{"destination": "10.70.0.0/16", "gateway": "8.8.8.8"}]))
    r = am.apply(target="lab", confirm_timeout=0)
    assert not r["ok"] and "not on a connected subnet" in r["error"]
    edit(store, lambda c: c.update(routes=[]))

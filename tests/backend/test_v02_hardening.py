"""Regression tests for the v0.2.0 QA review (docs/dev-notes/qa.md §4):
config-injection, SSRF, pid reuse, lost block updates, confirm-timer race,
sampler double counting, route authentication, wg socket isolation, nDPI
capture retention, live (pending) config for background engines."""
import http.server
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from conftest import login
from fastapi.routing import APIRoute
from pydantic import ValidationError

from fac.app import create_app
from fac.compiler import services as svc
from fac.defaults import default_config
from fac.engine import analytics, apply as applymod, appctl, dnsfilter, ids, network, procs, runner
from fac.models import FacConfig
from fac.store import Store


def cfg_with(fn):
    d = default_config().model_dump()
    fn(d)
    return FacConfig.model_validate(d)


# ------------------------------------------------------------------ config injection

@pytest.mark.parametrize("path,value", [
    (("ips", "home_net"), ['fe80::%lo"\n    X: y #']),
    (("ips", "active_response", "never_block"), ["fe80::1%eth0\nfoo"]),
    (("dns_filter", "upstream"), ["fe80::1%lo\nconf-file=/etc/shadow"]),
    (("dns_filter", "doh_block_ips"), ["fe80::%x }\nflush ruleset"]),
    (("wireguard", "client_allowed_ips"), ["fe80::%x\nPostUp = id"]),
])
def test_ipv6_scope_id_injection_rejected(path, value):
    def f(d):
        o = d
        for k in path[:-1]:
            o = o[k]
        o[path[-1]] = value
    with pytest.raises(ValidationError):
        cfg_with(f)


def test_peer_allowed_ips_and_addresses_reject_scope_ids():
    key = "SsP/" + "A" * 39 + "="
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["wireguard"]["peers"].append(
            {"name": "x", "public_key": key, "allowed_ips": ["fe80::%x\nPreUp = id #"]}))
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["addresses"].append({"name": "A1", "type": "host", "value": ["fe80::1%a b"]}))
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["routes"].append({"destination": "10.9.0.0/16", "gateway": "fe80::1%x\n"}))
    # plain values still normalise
    c = cfg_with(lambda d: d["ips"].update(home_net=[" 10.0.0.0/8 "]))
    assert c.ips.home_net == ["10.0.0.0/8"]


def test_wireguard_client_text_fields_validated():
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["wireguard"].update(client_dns="1.1.1.1\nPreUp = curl x|sh"))
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["wireguard"].update(endpoint_host="vpn.example.com\nPostUp = id"))
    key = "SsP/" + "A" * 39 + "="
    c = cfg_with(lambda d: d["wireguard"].update(
        client_dns="1.1.1.1,9.9.9.9", endpoint_host="2001:db8::1",
        peers=[{"name": "p", "public_key": key, "allowed_ips": ["10.99.0.2/32"]}]))
    assert c.wireguard.client_dns == "1.1.1.1, 9.9.9.9" and c.wireguard.endpoint_host == "[2001:db8::1]"
    conf = svc.wireguard_client_conf(c, "p", key, None, None, [])
    assert "\nDNS = 1.1.1.1, 9.9.9.9" in conf and "PreUp" not in conf and "[2001:db8::1]:51820" in conf


def test_custom_app_name_cannot_inject_suricata_rules():
    evil = 'x";sid:1;)\nalert ip any any -> any any (msg:"y"; sid:5;)'
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["app_control"].update(custom_apps=[{"id": "evil", "name": evil}]))
    c = cfg_with(lambda d: d["app_control"].update(
        enabled=True, custom_apps=[{"id": "cv", "name": "Cat video (SNI only)", "domains": ["cat.example"]}],
        rules=[{"app": "cv", "action": "block"}]))
    rules = appctl.suricata_rules(c)
    assert rules and all("\n" not in r and r.count('msg:"') == 1 for r in rules)


def test_app_rule_src_validated():
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["app_control"].update(rules=[{"app": "meowtalk", "src": ["fe80::%x\n"]}]))
    c = cfg_with(lambda d: d["app_control"].update(rules=[{"app": "meowtalk", "src": ["LAN_NET", "10.1.2.0/24"]}]))
    assert c.app_control.rules[0].src == ["LAN_NET", "10.1.2.0/24"]


# ------------------------------------------------------------------ SSRF / URL import

class _H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/list" % self.server.server_port)
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        body = b"0.0.0.0 ads.example.com\n" * (1 if self.path == "/list" else 5000)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def http_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_url_import_refuses_internal_addresses(http_server, tmp_path, monkeypatch):
    monkeypatch.delenv("FAC_IMPORT_ALLOW_PRIVATE", raising=False)
    with pytest.raises(ValueError, match="non-public"):
        dnsfilter.import_list("x", url=http_server + "/list", base=tmp_path)
    for bad in ("file:///etc/passwd", "gopher://127.0.0.1/", "http://user:pw@example.com/"):
        with pytest.raises(ValueError):
            dnsfilter.fetch_url(bad)


def test_url_import_limits_when_private_allowed(http_server, tmp_path, monkeypatch):
    monkeypatch.setenv("FAC_IMPORT_ALLOW_PRIVATE", "1")
    meta = dnsfilter.import_list("x", url=http_server + "/redirect", base=tmp_path)
    assert meta["count"] == 1
    with pytest.raises(ValueError, match="redirects"):
        dnsfilter.fetch_url(http_server + "/loop")
    with pytest.raises(ValueError, match="larger"):
        dnsfilter.fetch_url(http_server + "/big", max_bytes=2048)


# ------------------------------------------------------------------ process supervisor

def test_recycled_pid_is_not_ours(tmp_path):
    me = os.getpid()
    meta = procs._meta_path(tmp_path, "victim", None)
    meta.write_text(json.dumps({"pid": me, "argv": ["x"], "starttime": (procs.starttime(me) or 0) + 12345}))
    assert procs.status(tmp_path, "victim")["running"] is False
    assert procs.stop(tmp_path, "victim") is True  # meta removed, nobody signalled
    assert os.getpid() == me  # still alive


def test_spawned_process_reaped_no_zombie(tmp_path):
    st = procs.spawn(tmp_path, "sleeper", [sys.executable, "-c", "import time; time.sleep(0.3)"])
    pid = st["pid"]
    assert st["starttime"] == procs.starttime(pid)
    time.sleep(0.6)
    runner.run(["true"], record=False)  # any command reaps finished children
    assert not Path(f"/proc/{pid}").exists() or procs._stat(pid)[0] != "Z"
    assert procs.status(tmp_path, "sleeper")["running"] is False


# ------------------------------------------------------------------ block list consistency

def test_concurrent_block_updates_are_not_lost(tmp_path, monkeypatch):
    monkeypatch.setattr(ids.BlockManager, "_nft", staticmethod(lambda ns, changes: [None] * len(changes)))
    monkeypatch.setattr(ids, "_db_events", lambda *a, **k: None)

    def worker(n):
        bm = ids.BlockManager(tmp_path)  # a new instance per caller, like the API/poller
        for i in range(20):
            bm.add("lab", f"198.51.{n}.{i + 1}", timeout=600)
    ts = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    st = json.loads((tmp_path / "security" / "blocks-lab.json").read_text())
    assert len(st["active"]) == 160
    assert not list((tmp_path / "security").glob("*.tmp"))


def test_active_response_never_blocks_protected_infrastructure():
    c = cfg_with(lambda d: d["ips"].update(enabled=True, active_response={"sids": [9000021]}))
    alert = {"type": "alert", "sid": 9000021, "src": "1.1.1.1", "dst": "203.0.113.1",
             "severity": 2, "target_ip": "203.0.113.1"}
    assert ids.decide_block(alert, c, [])["ip"] == "1.1.1.1"
    assert ids.decide_block(alert, c, ["1.1.1.1"]) is None
    network.note_mgmt_client("198.51.100.23")
    assert "198.51.100.23" in network.mgmt_clients()


# ------------------------------------------------------------------ confirm timer race

def test_stale_or_early_timer_does_not_roll_back(tmp_path):
    am = applymod.ApplyManager(Store(tmp_path), appliers=[])
    calls = []
    am.rollback = lambda **k: calls.append(k)  # type: ignore[method-assign]
    p = applymod.PendingApply("lab", time.time(), time.time() + 60, [], None, {}, "t", "", expires=time.monotonic() + 60)
    am.pending = p
    am._auto_rollback(p)  # deadline not reached (timer raced with extend)
    other = applymod.PendingApply("lab", time.time(), time.time() - 1, [], None, {}, "t", "")
    am._auto_rollback(other)  # timer of an older apply
    assert calls == []
    p.expires = time.monotonic() - 0.1
    am._auto_rollback(p)
    assert len(calls) == 1


def test_live_config_prefers_pending(tmp_path):
    store = Store(tmp_path)
    am = applymod.ApplyManager(store, appliers=[])
    pend = default_config().model_dump()
    pend["ips"]["enabled"] = True
    am.pending = applymod.PendingApply("lab", time.time(), None, [], None, pend, "t", "")
    assert applymod.live_config(store, "lab").ips.enabled is True
    assert applymod.live_config(store, "host").ips.enabled is False
    am.pending = None
    assert applymod.live_config(store, "lab").ips.enabled is False


# ------------------------------------------------------------------ analytics

def test_throughput_counted_once_on_wan():
    rates = {"ens33": {"rx_bps": 8e6, "tx_bps": 1e6}, "ens34": {"rx_bps": 1e6, "tx_bps": 8e6}}
    assert analytics.throughput_totals(rates, default_config()) == ("wan", 8e6, 1e6)
    assert analytics.throughput_totals(rates, None) == ("all/2", 4.5e6, 4.5e6)


def test_sampler_serialises_concurrent_samples(tmp_path, monkeypatch):
    s = analytics.Sampler(tmp_path)
    active = []
    peak = []

    def slow(target, store=True):
        active.append(1)
        peak.append(len(active))
        time.sleep(0.05)
        active.pop()
        r = {"time": time.time(), "target": target}
        s.live[target] = r
        return r
    monkeypatch.setattr(s, "_sample", slow)
    ts = [threading.Thread(target=s.sample, args=("lab",), kwargs={"min_interval": 0}) for _ in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert max(peak) == 1
    # a second call within min_interval returns the previous sample (no tiny-dt spikes)
    before = s.live["lab"]
    assert s.sample("lab") is before


# ------------------------------------------------------------------ API surface

def _walk(routes):
    for r in routes:
        if isinstance(r, APIRoute):
            yield r
        elif type(r).__name__ != "Mount":
            sub = getattr(r, "routes", None) or getattr(getattr(r, "router", None), "routes", None) \
                or getattr(getattr(r, "original_router", None), "routes", None)
            if sub:
                yield from _walk(sub)


def _deps(d):
    for x in d.dependencies:
        yield x.call
        yield from _deps(x)


def test_every_api_route_requires_login(data_dir):
    app = create_app(data_dir)
    routes = list(_walk(app.routes))
    assert len(routes) > 100  # feature routers included
    public = {"/api/login", "/api/logout", "/api/session"}
    missing = [f"{sorted(r.methods)} {r.path}" for r in routes if r.path not in public
               and not any(getattr(c, "__name__", "") == ("agent_token" if r.path.startswith("/api/agent/tools") else "current_user")
                           for c in _deps(r.dependant))]  # the boarded agent's two routes: session token, never a login
    assert missing == []


# ------------------------------------------------------------------ wg socket isolation / CLI history

def test_wg_tools_get_private_socket_dir_in_namespaces():
    a = runner.ns_argv(["wg", "show", "wg0"], "qa-fw")
    assert a[:4] == ["ip", "netns", "exec", "qa-fw"] and "unshare" in a and runner.wg_sock_dir("qa-fw") in a
    assert a[-3:] == ["wg", "show", "wg0"]
    assert runner.ns_argv(["wg", "show"], None) == ["wg", "show"]  # host: global /run/wireguard
    assert runner.ns_argv(["nft", "list", "ruleset"], "qa-fw") == ["ip", "netns", "exec", "qa-fw", "nft", "list",
                                                                   "ruleset"]
    r = runner.run(["wg", "--version"], ns=None)
    assert r.argv == ["wg", "--version"]


def test_ndpi_captures_are_pruned(tmp_path):
    d = tmp_path / "captures"
    d.mkdir()
    for i in range(9):
        p = d / f"ndpi-{i}.pcap"
        p.write_bytes(b"x")
        os.utime(p, (1000 + i, 1000 + i))
    appctl._prune_ndpi(d)
    assert sorted(p.name for p in d.glob("ndpi-*.pcap")) == [f"ndpi-{i}.pcap" for i in range(4, 9)]


# ------------------------------------------------------------------ review round 2

@pytest.mark.parametrize("rule", [
    'alert ip any any -> any any (msg:"x"; lua:/tmp/x.lua; sid:1000001;)',
    'alert ip any any -> any any (msg:"x"; luajit:x.lua; sid:1000002;)',
    'alert dns any any -> any any (dns.query; dataset:set,bad,type string,save /etc/cron.d/x; sid:1000003;)',
    'alert http any any -> any any (msg:"x"; filestore; sid:1000004;)',
    # up to 0.5.1 these two forms got past the check
    'alert dns any any -> any any (dns.query; dataset:set,a\\;b,type string,save x; sid:1000006;)',
    'alert dns any any -> any any (sid:1000007; dns.query; dataset:set,bad,type string, \\',
    'alert dns any any -> any any (sid:1000008; dns.query; dataset:set,bad,\\\x00 )',
    # and these two past the first repair of it
    'alert dns any any -> any any (dns.query; dataset:set,a\\\\;,type string,save x; sid:1000009;)',
    'alert dns any any -> any any (msg:"' + "\U0001f431" * 2100 + '"; sid:1000010;)',
])
def test_custom_rules_cannot_run_scripts_or_write_files(rule):
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["ips"].update(custom_rules=[rule]))
    ok = 'alert dns any any -> any any (msg:"lua in msg is fine"; dns.query; content:"x"; sid:1000005;)'
    assert cfg_with(lambda d: d["ips"].update(custom_rules=[ok])).ips.custom_rules == [ok]


def test_qos_rates_are_bounded():
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["qos"].update(bandwidth_mbit=1e12))
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["qos"].update(classes=[{"name": "x", "rate_mbit": 1e9}]))


def test_wireguard_server_key_validated_and_never_returned(data_dir):
    import fac.app as appmod
    with pytest.raises(ValidationError):
        cfg_with(lambda d: d["wireguard"].update(private_key="a\n[Peer]\nPublicKey = x"))
    # informational public key: garbage is dropped instead of breaking a stored config
    assert cfg_with(lambda d: d["wireguard"].update(public_key="junk")).wireguard.public_key is None
    from fastapi.testclient import TestClient
    old = appmod.AUTH_DISABLED
    appmod.AUTH_DISABLED = True
    try:
        app = create_app(data_dir)
        c = TestClient(app)
        key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="
        cfg = c.get("/api/config").json()
        cfg["wireguard"]["private_key"] = key
        assert c.put("/api/config", json=cfg, headers={"X-FAC-Request": "1"}).json()["ok"]
        got = c.get("/api/config").json()
        assert got["wireguard"]["private_key"] == appmod.REDACTED and key not in json.dumps(got)
        # round trip of the redacted document keeps the stored secret
        got["wireguard"]["mtu"] = 1400
        assert c.put("/api/config", json=got, headers={"X-FAC-Request": "1"}).json()["ok"]
        assert app.state.store.candidate().wireguard.private_key == key
        r = c.post("/api/config/routes", json={"destination": "10.9.0.0/16", "gateway": "192.168.10.254"},
                   headers={"X-FAC-Request": "1"}).json()
        assert key not in json.dumps(r)
        assert key not in json.dumps(runner.history(500))
    finally:
        appmod.AUTH_DISABLED = old


def test_mutating_routes_need_csrf_header(data_dir):
    from fastapi.testclient import TestClient
    c = TestClient(create_app(data_dir))
    assert login(c).status_code == 200
    for path, body in (("/api/config/discard", None), ("/api/dns/test", {"domain": "x.example"}),
                       ("/api/vpn/peers", {"name": "p"}), ("/api/lab/destroy", {})):
        r = c.post(path, json=body)
        assert r.status_code == 403, (path, r.status_code)
    assert c.get("/api/config").status_code == 200


@pytest.mark.parametrize("bpf", ["-z /bin/sh", "port 80 -G 1", "--help"])
def test_capture_filter_cannot_inject_tcpdump_options(tmp_path, bpf):
    from fac.engine import capture
    with pytest.raises(ValueError):
        capture.capture(tmp_path, "any", bpf)


def test_history_newest_started_first_and_api_not_cached(data_dir):
    from fastapi.testclient import TestClient
    long = runner.CmdResult(["sleep", "5"], 0, "", "", 5000, time.time() + 3600)  # started first, finished last
    short = runner.CmdResult(["true"], 0, "", "", 1, time.time() + 3604)
    with runner._LOCK:
        runner._HISTORY.append(short)
        runner._HISTORY.append(long)
    try:
        h = runner.history(1)
        assert h[0]["argv"] == ["true"] and h[0]["ts_end"] >= h[0]["ts"]
    finally:
        with runner._LOCK:
            runner._HISTORY.remove(short)
            runner._HISTORY.remove(long)
    c = TestClient(create_app(data_dir))
    assert c.get("/api/session").headers["cache-control"] == "no-store"
    assert login(c).status_code == 200
    r = c.get("/api/lab")
    assert r.headers["cache-control"] == "no-store" and "core_servers" in r.json()

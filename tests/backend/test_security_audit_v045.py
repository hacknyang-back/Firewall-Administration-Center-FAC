"""Regression tests for the weaknesses fixed in v0.4.5 (security audit of 2026-12-23,
docs/security/2026-12-23-cloudflare-security-audit.md). No Lab needed; the kernel side is in the *_integration files."""
import json
import os
import shlex
import socket
import stat
import threading
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import fac.app as appmod
from conftest import login
from fac.api import security as secapi
from fac.app import create_app
from fac.appliers import forwarding
from fac.compiler.nft import AddressResolver, CompileError, compile_config
from fac.defaults import DEFAULT_CONFIG, default_config
from fac.engine import dnsfilter, lab_agent, report, runner, suricata, system, vpn
from fac.engine.analytics import get_db
from fac.engine.apply import ApplyContext, ApplyManager
from fac.engine.runner import CmdResult
from fac.models import FacConfig, QosClass
from fac.store import Store, clean_text

H = {"X-FAC-Request": "1"}


def cfg_with(**over):
    return FacConfig.model_validate({**DEFAULT_CONFIG, **over})


def done(argv=("x",), rc=0, out="", err=""):
    return CmdResult(list(argv), rc, out, err, 0, 0.0)


@pytest.fixture
def client(data_dir, monkeypatch):
    monkeypatch.setattr(appmod, "AUTH_DISABLED", True)
    return TestClient(create_app(data_dir), headers=H)


@pytest.fixture
def locked(data_dir, monkeypatch):
    """The same with a login."""
    monkeypatch.setattr(appmod, "AUTH_DISABLED", False)
    return TestClient(create_app(data_dir), headers=H)


# ------------------------------------------------------------------ rules

def test_a_connection_through_the_firewall_starts_with_a_syn():
    t = compile_config(default_config()).script
    fwd = t[t.index("chain forward"):]
    assert fwd.index("fac:sys:est") < fwd.index("fac:sys:no-syn") < fwd.index("fac:pol:")
    assert 'tcp flags & (fin | syn | rst | ack) != syn counter drop comment "fac:sys:no-syn"' in t


def test_known_doh_servers_are_refused_over_http3_too():
    t = compile_config(cfg_with(dns_filter={"enabled": True, "force_redirect": True, "doh_block_ips": ["1.1.1.1", "2606:4700:4700::1111"]})).script
    for ref in ("doh", "doh6"):
        assert f'tcp dport 443 counter reject with tcp reset comment "fac:dns:{ref}-block"' in t
        assert f'udp dport 443 counter reject comment "fac:dns:{ref}-quic-block"' in t


@pytest.mark.parametrize("bad", ["1.2.3.4 } accept #", "10.0.0.0/8; accept", "fe80::1%eth0 accept", "no such object"])
def test_addresses_in_rules_are_object_names_or_networks(bad):
    with pytest.raises(ValueError):
        QosClass(name="A", rate_mbit=1, match_address=[bad])
    with pytest.raises(CompileError, match="unknown address"):
        AddressResolver(default_config().addresses).expand([bad])


def test_qos_class_accepts_an_object_name_and_a_network():
    assert QosClass(name="A", rate_mbit=1, match_address=["LAN_NET", "10.1.0.0/16"]).match_address == ["LAN_NET", "10.1.0.0/16"]


# ------------------------------------------------------------------ apply: what open connections keep, forwarding

def test_validation_says_what_only_new_connections_notice(data_dir):
    s = Store(data_dir)
    am = ApplyManager(s)
    base = default_config().model_dump()
    s.set_running(FacConfig.model_validate(base), "lab")
    assert am._open_connection_warnings(FacConfig.model_validate(base), "lab") == []
    ips = json.loads(json.dumps(base))
    ips["ips"].update(enabled=True, mode="ips", inline_scope="all")
    ips["dns_filter"].update(enabled=True, force_redirect=True)
    ips["nat"] = [n for n in ips["nat"] if n["type"] != "dnat"]
    w = am._open_connection_warnings(FacConfig.model_validate(ips), "lab")[0]
    assert "inline IPS" in w and "DNS redirect" in w and "port forward" in w


@pytest.fixture
def sysctl(monkeypatch):
    live = {"net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "1"}

    def run(argv, **k):
        if argv[1] == "-n":
            return done(argv, out=live[argv[2]] + "\n")
        key, v = argv[2].split("=")
        live[key] = v
        return done(argv)
    monkeypatch.setattr(forwarding.runner, "run", run)
    return live


def test_forwarding_is_switched_on_by_the_apply_and_put_back(data_dir, sysctl):
    ctx, a, on = ApplyContext(Store(data_dir), data_dir), forwarding.APPLIER, default_config()
    off = cfg_with(settings={**DEFAULT_CONFIG.get("settings", {}), "ip_forward": False})
    snap = a.snapshot("host", None, ctx)
    assert a.apply(on, "host", None, ctx)["ok"] and set(sysctl.values()) == {"1"}
    record = data_dir / "forwarding.before"
    assert "net.ipv4.ip_forward = 0" in record.read_text() and "ipv6" not in record.read_text()  # only what FAC changed
    assert a.apply(on, "host", None, ctx)["commands"] == [] and "ip_forward = 0" in record.read_text()  # a second apply keeps it
    assert a.apply(off, "host", None, ctx)["ok"] and sysctl["net.ipv4.ip_forward"] == "0" and not record.exists()
    a.apply(on, "host", None, ctx)
    assert a.restore(snap, "host", None, ctx)["ok"] and sysctl["net.ipv4.ip_forward"] == "0" and not record.exists()


def test_installer_does_not_make_the_machine_a_router():
    conf = (appmod.FRONTEND.parent / "deploy/90-fac.conf").read_text()
    assert "forward" not in "".join(x for x in conf.splitlines() if not x.startswith("#"))


# ------------------------------------------------------------------ WireGuard server key

@pytest.mark.skipif(not runner.which("wg"), reason="wireguard-tools not installed")
def test_new_server_key_waits_for_the_apply(tmp_path):
    cfg = default_config()
    old, pub = vpn.server_key(cfg, tmp_path, "lab")
    new_pub = vpn.rotate_server_key(cfg, tmp_path, "lab")
    assert vpn.server_key(cfg, tmp_path, "lab", staged=False) == (old, pub) and new_pub != pub
    assert vpn.server_public_key(cfg, tmp_path, "lab") == new_pub
    before = vpn._key_files(cfg.wireguard.interface, tmp_path, "lab")
    vpn._activate_key(cfg.wireguard.interface, tmp_path, "lab")
    assert vpn.server_key(cfg, tmp_path, "lab", staged=False)[1] == new_pub
    assert before["wg0.key"].strip() == old and before["wg0.key.next"]
    assert stat.S_IMODE((tmp_path / "vpn/lab/wg0.key").stat().st_mode) == 0o600


# ------------------------------------------------------------------ requests, login, audit

def test_request_bodies_have_a_limit(locked):
    big = b"x" * (appmod.MAX_BODY_ANONYMOUS + 1)
    assert locked.post("/api/login", content=big).status_code == 413
    assert locked.post("/api/login", content=(big[i:i + 4096] for i in range(0, len(big), 4096))).status_code == 413  # no length given
    assert login(locked).status_code == 200
    assert locked.post("/api/login", content=big).status_code == 422  # a logged-in user may send more ...
    assert locked.post("/api/dns/lists", content=b"y" * (appmod.MAX_BODY + 1)).status_code == 413  # ... but not anything


def test_long_user_names_are_refused_and_throttling_writes_two_lines(locked, monkeypatch):
    from fac import auth
    assert locked.post("/api/login", json={"username": "a" * 65, "password": "x"}).status_code == 422
    now = [time.time()]
    monkeypatch.setattr(auth.time, "time", lambda: now[0])
    for _ in range(auth.LOGIN_MAX_FAILS + 50):
        login(locked, "wrong")
    lines = lambda: [x["detail"] for x in locked.app.state.store.audit_tail(500) if "throttled" in x["detail"]]
    assert len(lines()) == 1
    now[0] += auth.LOGIN_WINDOW_SEC + 1
    login(locked, "wrong")
    assert len(lines()) == 2 and any(x.startswith("50 attempt(s)") for x in lines())


def test_tracked_connections_are_bounded(client, monkeypatch):
    monkeypatch.setattr(appmod, "MAX_CONNECTIONS_TRACKED", 5)
    for p in range(1000, 1050):
        TestClient(client.app, client=("10.0.0.1", p)).get("/api/health")
    track = next(m for m in client.app.user_middleware if m.kwargs.get("dispatch") and m.kwargs["dispatch"].__name__ == "_headers")
    cells = [c.cell_contents for f in [track.kwargs["dispatch"]] for c in f.__closure__]
    conns = next(c.cell_contents for f in cells if callable(f) and getattr(f, "__closure__", None) for c in f.__closure__
                 if isinstance(c.cell_contents, appmod.OrderedDict))
    assert len(conns) <= 5


def test_an_address_of_the_management_interface_is_noted_after_the_login_only(locked, monkeypatch):
    from fac.engine import network
    seen = []
    monkeypatch.setattr(network, "note_mgmt_ip", lambda ip: seen.append(ip))
    locked.get("/api/health")
    locked.get("/api/config")
    assert seen == []
    login(locked)
    locked.get("/api/config")
    assert seen


def test_data_folder_and_files_are_for_the_owner_only(tmp_path):
    d = tmp_path / "data"
    d.mkdir(mode=0o755)
    old = os.umask(0o022)
    try:
        s = Store(d)
        s.save_candidate(default_config())
    finally:
        os.umask(old)
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "candidate.json").stat().st_mode) == 0o600


def test_audit_lines_are_bounded_and_always_valid_text(data_dir):
    s = Store(data_dir)
    s.audit("u" * 9999, "a" * 9999, "broken \ud83d text " + "d" * 99999)
    x = s.audit_tail()[-1]
    assert len(x["user"]) == 64 and len(x["action"]) == 200 and len(x["detail"]) == 4000 and "\ufffd" in x["detail"]
    assert clean_text({"a": ["\ud83d", "\ud83d\ude00", 1]}) == {"a": ["\ufffd", "\U0001f600", 1]}


def test_addresses_with_a_scope_text_are_refused(client):
    evil = "fe80::1%$(id)"
    for path, body in (("/api/sessions/kill", {"target": "lab", "proto": "tcp", "src": evil, "dst": "10.0.0.1"}),
                       ("/api/simulate", {"src": evil, "dst": "10.0.0.1", "proto": "tcp", "dport": 80, "in_iface": "ens34"}),
                       ("/api/security/blocks", {"target": "lab", "ip": evil, "timeout": 60})):
        assert client.post(path, json=body).status_code in (400, 422), path


def test_recorded_commands_can_be_pasted_as_they_are():
    argv = ["nft", "add", "element", "a; rm -rf /", "$(id)"]
    assert shlex.split(done(argv).cmdline) == argv


def test_packet_analysis_leaves_an_audit_line(client, monkeypatch):
    monkeypatch.setattr(secapi.appctl, "ndpi_report", lambda *a, **k: {"ok": True})
    client.post("/api/security/apps/ndpi", json={"target": "lab", "iface": "ens34", "seconds": 5})
    assert any("nDPI" in x["detail"] for x in client.app.state.store.audit_tail())


# ------------------------------------------------------------------ DNS

def test_answers_are_matched_to_the_question(capsys, monkeypatch):
    """A server that first sends a reply with a foreign id, then one for another name, then the real one."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))

    def serve():
        q, peer = srv.recvfrom(512)
        good = lab_agent.dns_answer(q)
        srv.sendto(bytes([q[0] ^ 1]) + good[1:-4] + b"\x06\x06\x06\x06", peer)
        srv.sendto(good.replace(b"\x03www", b"\x03evi")[:-4] + b"\x06\x06\x06\x06", peer)
        srv.sendto(q, peer)  # our own question back
        srv.sendto(good, peer)
    threading.Thread(target=serve, daemon=True).start()

    class ToTestPort(socket.socket):
        def connect(self, addr):
            super().connect(srv.getsockname())
    monkeypatch.setattr(lab_agent.socket, "socket", ToTestPort)
    lab_agent.dns("127.0.0.1", "www.example.com", 2.0)
    r = json.loads(capsys.readouterr().out)
    assert r["answers"] and "6.6.6.6" not in r["answers"]


def test_safe_search_keeps_the_previous_address(tmp_path):
    cfg = cfg_with(dns_filter={"enabled": True, "safe_search": True})
    first = dnsfilter.render(cfg, "lab", tmp_path, resolve_safe=lambda n: "203.0.113.9")
    dnsfilter._write(first)
    again = dnsfilter.render(cfg, "lab", tmp_path, resolve_safe=lambda n: None)
    dnsfilter._write(again)
    assert "203.0.113.9" in (dnsfilter.target_dir("lab", tmp_path) / "safesearch.hosts").read_text() and any("keeps the previous address" in w for w in again["warnings"])


def test_a_name_with_blanks_cannot_pass_for_another_client_or_name():
    head = "Dec 23 10:00:00 dnsmasq[7]: "
    rows = dnsfilter.parse_log([head + "1 192.168.10.10/5000 query[A] a.example from 9.9.9.9 from 192.168.10.10",
                                head + "1 192.168.10.10/5000 config a.example from 9.9.9.9 is NXDOMAIN"])
    assert rows[0]["name"] == '"a.example from 9.9.9.9"' and rows[0]["client"] == "192.168.10.10"


def test_dns_log_is_rotated_without_the_statistics(client, data_dir, monkeypatch):
    log = dnsfilter.target_dir("lab", data_dir) / "dnsmasq.log"
    log.write_text("x" * 100)
    real = dnsfilter.rotate_log
    monkeypatch.setattr(dnsfilter, "rotate_log", lambda t, base=None: real(t, base, limit=50))
    poller = secapi._Poller()
    poller.add(client.app.state.ctx if hasattr(client.app.state, "ctx") else SimpleNamespace(data_dir=data_dir))
    end = time.time() + 5
    while time.time() < end and not log.with_suffix(".log.1").exists():
        time.sleep(0.05)
    poller.stop()
    assert log.with_suffix(".log.1").exists()


def test_lists_in_use_cannot_be_deleted_or_replaced_by_a_practice_lab(client):
    c, store = client, client.app.state.store
    add = lambda content="0.0.0.0 game.example\n", **k: c.post("/api/dns/lists", json={"name": "school", "category": "games", "content": content}, **k)
    assert add().status_code == 200
    assert add("<html>error</html>").status_code == 400  # no domain: the old list stays
    cfg = store.candidate()
    assert cfg.dns_filter.lists == ["school"]
    draft = {"headers": {**H, "X-FAC-Draft": "edu"}}
    assert c.delete("/api/dns/lists/school", **draft).status_code == 409  # the administrator is preparing with it
    assert add("0.0.0.0 other.example\n", **draft).status_code == 409
    store.set_running(cfg, "host")
    r = c.delete("/api/dns/lists/school")
    assert r.status_code == 409 and "host" in r.json()["detail"]
    assert dnsfilter.list_domains("school", store.dir) == ["game.example"]


def test_no_redirect_from_https_to_http(monkeypatch):
    import http.client

    class Conn:
        def __init__(self, *a, **k):
            self.sock = type("S", (), {"getpeername": lambda s: ("93.184.216.34", 443), "settimeout": lambda s, t: None})()

        def connect(self): ...
        def request(self, *a, **k): ...
        def close(self): ...

        def getresponse(self):
            return type("R", (), {"status": 302, "reason": "Found", "getheader": lambda s, n, d=None: "http://lists.example/x"})()
    monkeypatch.setattr(http.client, "HTTPSConnection", Conn)
    monkeypatch.setattr(http.client, "HTTPConnection", Conn)
    with pytest.raises(ValueError, match="https to http"):
        dnsfilter.fetch_url("https://lists.example/x")


# ------------------------------------------------------------------ counts that do not depend on a list limit

def test_reports_and_feed_count_every_alert(client):
    db = get_db(client.app.state.store.dir)
    now = time.time()
    db.add_events("lab", [{"kind": "alert", "ts": now - 60, "severity": 1, "signature": "critical", "src": "1.1.1.1"}] +
                  [{"kind": "alert", "ts": now - 50, "severity": 3, "signature": "noise", "src": "2.2.2.2"} for _ in range(5200)])
    s = report.summary(db, "lab", now - 3600, now, 5)
    assert s["totals"]["alerts"] == 5201 and s["alerts_by_severity"] == {"1": 1, "3": 5200}
    r = client.get("/api/security/alerts?target=lab&kind=all&limit=500").json()
    assert any(a["severity"] == 1 for a in r["alerts"]) and r["missed"] == 5201 - len(r["alerts"]) > 0
    b = client.get(f"/api/analytics/event-buckets?target=lab&start={now - 3600}&step=600&n=6").json()["buckets"]
    assert sum(x["n"] for x in b if x["severity"] == 1) == 1 and sum(x["n"] for x in b) == 5201


# ------------------------------------------------------------------ Suricata by hand

@pytest.fixture
def engine(client, monkeypatch):
    monkeypatch.setattr(suricata, "test_config", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(suricata, "write_config", lambda *a, **k: {})
    return client


def test_inline_start_needs_a_ruleset_that_sends_traffic(engine, monkeypatch):
    monkeypatch.setattr(suricata, "effective_mode", lambda cfg: cfg.ips.mode)
    r = engine.post("/api/security/ids/start", json={"target": "lab", "mode": "ips"})
    assert r.status_code == 409 and "inline" in r.json()["detail"]


def test_failed_start_and_reload_are_errors(engine, monkeypatch):
    monkeypatch.setattr(suricata, "start", lambda *a, **k: {"ok": False, "error": "did not become ready", "log": "why"})
    assert engine.post("/api/security/ids/start", json={"target": "lab", "mode": "ids"}).status_code == 502
    monkeypatch.setattr(suricata, "running", lambda *a: True)
    monkeypatch.setattr(suricata, "sc", lambda d, t, cmd, **k: {"ok": True, "message": [{"rules_loaded": 0}] if "stats" in cmd else "done"})
    r = engine.post("/api/security/ids/reload", json={"target": "lab"})
    assert r.status_code == 502 and "previous rules" in r.json()["detail"]


def test_engine_is_not_touched_while_an_apply_runs(engine):
    with engine.app.state.am.lock:
        t = [None]
        th = threading.Thread(target=lambda: t.__setitem__(0, engine.post("/api/security/ids/stop", json={"target": "lab"}).status_code))
        th.start()
        th.join()
    assert t[0] == 409


def test_fac_knows_what_the_running_engine_has_read(data_dir, monkeypatch):
    p = suricata.paths(data_dir, "lab")
    p["rules"].mkdir(parents=True)
    p["yaml"].write_text("a")
    (p["rules"] / "x.rules").write_text("r1")
    suricata._save_state(p, suricata._loaded(p))
    assert suricata.outdated(data_dir, "lab") is None
    (p["rules"] / "x.rules").write_text("r2")
    assert suricata.outdated(data_dir, "lab") == "rules"
    monkeypatch.setattr(suricata, "sc", lambda d, t, cmd, **k: {"ok": True, "message": [{"rules_loaded": 0}]})
    assert not suricata.reload_rules(data_dir, "lab")["ok"] and suricata.outdated(data_dir, "lab") == "rules"  # tried again next time
    monkeypatch.setattr(suricata, "sc", lambda d, t, cmd, **k: {"ok": True, "message": [{"rules_loaded": 5}]})
    assert suricata.reload_rules(data_dir, "lab")["ok"] and suricata.outdated(data_dir, "lab") is None
    p["yaml"].write_text("b")
    assert suricata.outdated(data_dir, "lab") == "yaml"


# ------------------------------------------------------------------ whose log line it is, and edits at the same time

def test_lab_log_lines_say_so(data_dir, client, monkeypatch):
    lab_rules = client.get("/api/compile?target=lab").json()["script"]
    host_rules = client.get("/api/compile").json()["script"]
    assert 'log prefix "FAC:P90:D LAB "' in lab_rules and "LAB" not in host_rules
    assert lab_rules.replace(" LAB ", " ") == host_rules
    line = "2026-12-23T08:00:00+0900 vm kernel: FAC:P90:D {}IN=ens33 OUT=ens35 SRC={} DST=172.16.10.10 LEN=60 PROTO=TCP SPT=1 DPT=22"
    text = "\n".join([line.format("LAB ", "203.0.113.9"), line.format("", "2001:0db8:0000:0000:0000:0000:0000:0005")])
    monkeypatch.setattr(system.runner, "which", lambda b: "/usr/bin/" + b)
    monkeypatch.setattr(system.runner, "run", lambda argv, **k: runner.CmdResult(argv, 0, text, "", 1, 0.0))
    get = lambda q: [(e["target"], e["src"]) for e in client.get("/api/logs/firewall" + q).json()["entries"]]
    assert get("?target=lab") == [("lab", "203.0.113.9")] and get("?target=host") == [("host", "2001:db8::5")]
    assert len(get("")) == 2


def test_two_saves_at_the_same_time_both_count(data_dir):
    store = Store(data_dir)
    real = store.candidate

    def slow():
        cfg = real()
        time.sleep(0.05)  # the other request reads now
        return cfg
    store.candidate = slow
    add = lambda n: store.edit(lambda d: d["addresses"].append({"name": n, "type": "host", "value": ["10.9.9.9"]}))
    ts = [threading.Thread(target=add, args=(f"TAB_{i}",)) for i in range(4)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert {f"TAB_{i}" for i in range(4)} <= {a.name for a in real().addresses}


def test_one_section_is_saved_without_sending_the_rest(client):
    ips = {**client.get("/api/config").json()["ips"], "home_net": ["10.1.0.0/16"]}
    assert client.put("/api/settings/ips", json=ips).json()["config"]["ips"]["home_net"] == ["10.1.0.0/16"]
    for name in ("app_control", "analytics"):
        assert client.put(f"/api/settings/{name}", json=client.get("/api/config").json()[name]).status_code == 200

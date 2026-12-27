"""Safety net of apply, rollback and start-up restore, with failures injected.

``hostns``: the *host* code path in a throw-away network namespace (tests/agent/run_rootless.sh:
root of an unprivileged user namespace). It never runs as the real root, so it cannot touch a real host."""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from apart import isolated
from conftest import ROOT, needs_root
from fastapi.testclient import TestClient

from fac.app import create_app
from fac.appliers.forwarding import ForwardingApplier
from fac.compiler.nft import compile_config, compile_lockdown, mgmt_access
from fac.defaults import DEFAULT_CONFIG, default_config
from fac.engine import ids, live, network, runner, system
from fac.engine.apply import Applier, ApplyManager, NftApplier
from fac.models import FacConfig
from fac.store import Store

H = {"X-FAC-Request": "1"}
ISOLATED = isolated()


class Fake(Applier):
    """An auxiliary engine whose steps can be made to fail."""
    name, order, sections = "aux", 60, ("dns_filter",)

    def __init__(self):
        self.fail: set[str] = set()
        self.state, self.calls, self.gone = 0, [], False

    def _do(self, step):
        self.calls.append(step)
        if step in self.fail:
            raise RuntimeError(f"injected {step} failure")

    def validate(self, cfg, target, ns):
        return {"errors": ["injected validate failure"] if "validate" in self.fail else [], "warnings": []}

    def snapshot(self, target, ns, ctx):
        self._do("snapshot")
        return self.state

    def apply(self, cfg, target, ns, ctx):
        self._do("apply")
        self.state += 1
        self.gone = False
        return {"ok": True, "error": None, "commands": []}

    def restore(self, snap, target, ns, ctx):
        self._do("restore")
        self.state = snap
        return {"ok": True, "error": None}

    def drifted(self, cfg, target, ns, ctx):
        return self.gone


def sh(*argv, ns=None, ok=True):
    r = subprocess.run([*(["ip", "netns", "exec", ns] if ns else []), *argv], capture_output=True, text=True)
    assert r.returncode == 0 or not ok, r.stderr
    return r


SIDES = {"ens33": ("t-wan", "203.0.113.1", "203.0.113.60"), "ens34": ("t-lan", "192.168.10.1", "192.168.10.10")}


@pytest.fixture
def host(tmp_path, monkeypatch):
    """This namespace is the firewall: WAN ens33 and LAN ens34, one client behind each."""
    if not ISOLATED:
        pytest.skip("host-target tests run only in an isolated namespace (tests/agent/run_rootless.sh)")
    sh("ip", "link", "add", "ens35", "type", "veth", "peer", "name", "ens35-peer")  # some kernels have no dummy device
    for dev, (ns, fw, peer) in SIDES.items():
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "addr", "add", f"{fw}/24", "dev", dev)
        sh("ip", "link", "set", dev, "up")
        sh("ip", "addr", "add", f"{peer}/24", "dev", "eth0", ns=ns)
        sh("ip", "link", "set", "eth0", "up", ns=ns)
        sh("ip", "route", "add", "default", "via", fw, ns=ns)
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1")
    aux = Fake()
    am = ApplyManager(Store(tmp_path / "data"), [NftApplier(), aux])
    yield am, aux
    if am.pending:
        am.pending.timer and am.pending.timer.cancel()
    sh("nft", "delete", "table", "inet", "fac", ok=False)
    for dev, (ns, _f, _p) in SIDES.items():
        sh("ip", "link", "del", dev)
        sh("ip", "netns", "del", ns)
    sh("ip", "link", "del", "ens35")
    network._CLIENTS.clear()


def listen(port, ns=None):
    """A tiny TCP server in ``ns`` (None = the firewall itself)."""
    code = ("import socket;s=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',%d));s.listen();print(1,flush=True)\n"
            "while 1: c,_=s.accept();c.sendall(b'hi')" % port)
    p = subprocess.Popen([*(["ip", "netns", "exec", ns] if ns else []), "python3", "-c", code], stdout=subprocess.PIPE)
    p.stdout.readline()
    return p


def reach(ns, addr, port):
    return sh("python3", "-c", f"import socket;socket.create_connection(('{addr}',{port}),0.6).recv(2)", ns=ns,
              ok=False).returncode == 0


def edit(am, fn):
    c = am.store.candidate().model_dump()
    fn(c)
    am.store.save_candidate(FacConfig.model_validate(c))


def fail_nft(monkeypatch, when):
    """nft calls for which ``when(argv, input)`` is true fail like a broken kernel interface."""
    real = runner.run

    def run(argv, ns=None, input=None, **kw):
        if argv[0] == "nft" and when(argv, input or ""):
            return runner.CmdResult(list(argv), 1, "", "netlink: Error: cache initialization failed", 1, time.time())
        return real(argv, ns=ns, input=input, **kw)
    monkeypatch.setattr(runner, "run", run)
    return lambda: monkeypatch.setattr(runner, "run", real)


def state():
    return system.table_state()["state"]



# ------------------------------------------------------------------ apply
def test_unreadable_state_stops_the_apply_before_any_change(host, monkeypatch):
    am, aux = host
    undo = fail_nft(monkeypatch, lambda a, i: a[1] == "list")
    r = am.apply(confirm_timeout=30)
    undo()
    assert not r["ok"] and "nothing was changed" in r["error"] and r["steps"] == []
    assert state() == "absent" and am.pending is None and not am._marker("host").exists()
    aux.fail = {"snapshot"}
    assert am.apply(confirm_timeout=30)["failed_engine"] == "aux" and state() == "absent" and "apply" not in aux.calls


def test_marker_and_snapshot_are_on_disk_before_the_first_change(host, monkeypatch):
    am, aux = host
    assert am.apply(confirm_timeout=0)["state"] == "committed"
    seen = {}
    monkeypatch.setattr(NftApplier, "apply", lambda self, *a: seen.update(json.loads(am._marker("host").read_text()))
                        or {"ok": True, "error": None, "commands": []})
    r = am.apply(confirm_timeout=30)
    assert r["state"] == "pending_confirm" and "fac:pol:10" in seen["nft"] and seen["id"] == r["id"]
    assert am.rollback()["ok"] and not am._marker("host").exists()


def test_undoing_the_first_apply_leaves_no_open_router(host):
    """Nothing was ever confirmed: forwarding goes back to what it was before the ruleset is taken away."""
    am, aux = host
    fwd = lambda: sh("sysctl", "-n", "net.ipv4.ip_forward").stdout.strip()
    sh("sysctl", "-qw", "net.ipv4.ip_forward=0")
    am = ApplyManager(am.store, [NftApplier(), ForwardingApplier(), aux])
    r = am.apply(confirm_timeout=30)
    assert r["ok"] and fwd() == "1"
    assert am.rollback()["ok"] and state() == "absent" and fwd() == "0"
    assert am.apply(confirm_timeout=30)["ok"] and fwd() == "1"
    am.pending.timer.cancel()  # killed inside the confirm window; the next start finds the marker
    am2 = ApplyManager(am.store, [NftApplier(), ForwardingApplier(), Fake()])
    assert am2.recover()["ok"] and state() == "absent" and fwd() == "0"
    am.pending = None


def test_the_ruleset_stays_when_an_engine_cannot_be_switched_off(host):
    am, aux = host
    assert am.apply(confirm_timeout=30)["ok"]
    am.pending.timer.cancel()
    broken = Fake()
    broken.fail = {"apply"}
    am2 = ApplyManager(am.store, [NftApplier(), broken])
    r = am2.recover()
    assert not r["ok"] and state() != "absent" and am2.status()["alerts"][0]["kind"] == "engines"
    am.pending = None


def test_full_disk_changes_nothing(host, monkeypatch):
    am, aux = host
    monkeypatch.setattr(am, "_write_marker", lambda p: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    r = am.apply(confirm_timeout=30)
    assert not r["ok"] and r["failed_engine"] == "marker" and state() == "absent" and "apply" not in aux.calls


def test_killed_in_the_middle_of_an_apply_is_restored_at_start(host, monkeypatch):
    am, aux = host
    assert am.apply(confirm_timeout=0)["ok"]
    edit(am, lambda c: (c["policies"].pop(0), c["dns_filter"].update(blocked_domains=["x.example"])))

    class Killed(BaseException):
        pass
    monkeypatch.setattr(Fake, "apply", lambda self, *a: (_ for _ in ()).throw(Killed()))
    with pytest.raises(Killed):
        am.apply(confirm_timeout=30)
    monkeypatch.undo()
    assert "fac:pol:10" not in sh("nft", "list", "table", "inet", "fac").stdout  # the new policy set is live
    am2 = ApplyManager(am.store, [NftApplier(), Fake()])
    r = am2.recover()
    assert r["ok"] and "fac:pol:10" in sh("nft", "list", "table", "inet", "fac").stdout
    assert not am2._marker("host").exists() and am2.status()["alerts"] == []


def test_default_confirm_window_is_armed_and_rolls_back(host, monkeypatch):
    """No explicit timeout: the saved setting (60 s) is what protects the operator."""
    am, aux = host
    armed = []

    class Timer(threading.Timer):
        def __init__(self, seconds, fn, args=()):
            armed.append(seconds)
            super().__init__(0.2, fn, args)  # do not wait a minute; the requested value is checked below
    monkeypatch.setattr("fac.engine.apply.threading.Timer", Timer)
    r = am.apply()
    assert armed == [60] and 59 < r["deadline"] - time.time() <= 60
    am.pending.expires = 0  # the minute has passed
    for _ in range(50):
        if am.pending is None:
            break
        time.sleep(0.1)
    assert am.last_event["type"] == "rolled_back" and am.last_event["ok"] and state() == "absent"


def test_confirm_must_name_the_pending_apply(host):
    am, _ = host
    r = am.apply(confirm_timeout=30)
    for fn in (am.confirm, am.rollback, am.extend):
        assert not fn(apply_id="something-else")["ok"]
    assert am.pending is not None and am.confirm(apply_id=r["id"])["ok"]


def test_unsaved_running_config_is_not_reported_as_committed(host, monkeypatch):
    am, _ = host
    monkeypatch.setattr(am.store, "set_running", lambda *a: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    r = am.apply(confirm_timeout=30)
    assert not am.confirm(apply_id=r["id"])["ok"]
    assert am.pending.timer.is_alive()  # still rolls back on time
    am.rollback()
    r = am.apply(confirm_timeout=0)
    assert not r["ok"] and am.pending is None and state() == "absent"


# ------------------------------------------------------------------ failed restore
def test_failed_rollback_locks_down_and_stays_visible(host, monkeypatch):
    am, _ = host
    gui, web = listen(8443), listen(80, "t-wan")
    try:
        assert am.apply(confirm_timeout=0)["ok"]
        assert reach("t-lan", "192.168.10.1", 8443) and reach("t-lan", "203.0.113.60", 80)
        edit(am, lambda c: c["policies"].pop(0))
        am.apply(confirm_timeout=30)
        undo = fail_nft(monkeypatch, lambda a, i: "fac:pol:10" in i)  # the previous table does not load
        r = am.rollback()
        assert not r["ok"] and r["state"] == "rollback_failed" and state() == "lockdown"
        assert am._marker("host").exists() and am.status()["alerts"][0]["kind"] == "lockdown"
        # new management connections work, everything else does not
        assert reach("t-lan", "192.168.10.1", 8443)
        assert not reach("t-wan", "203.0.113.1", 8443) and not reach("t-lan", "203.0.113.60", 80)
        undo()  # cause repaired
        assert am.restore_confirmed("admin", "host", "retry")["ok"]
        assert state() == "loaded" and reach("t-lan", "203.0.113.60", 80)
        assert am.status()["alerts"] == [] and not am._marker("host").exists()
    finally:
        gui.kill(), web.kill()


def test_failed_engine_restore_keeps_marker_without_lockdown(host):
    am, aux = host
    assert am.apply(confirm_timeout=0)["ok"]
    edit(am, lambda c: c["dns_filter"].update(blocked_domains=["x.example"]))
    am.apply(confirm_timeout=30)
    aux.fail = {"restore"}
    assert not am.rollback()["ok"]
    assert state() == "loaded" and am.status()["alerts"][0]["kind"] == "engines" and am._marker("host").exists()
    aux.fail = set()
    assert am.recover()["ok"] and am.status()["alerts"] == []


# ------------------------------------------------------------------ boot
def boot(am):
    """What a reboot leaves: no FAC table, then the command of fac-lockdown.service."""
    sh("nft", "delete", "table", "inet", "fac", ok=False)
    unit = (ROOT / "deploy" / "fac-lockdown.service").read_text()
    cond = next(l for l in unit.splitlines() if l.startswith("ConditionPathExists=")).split("=", 1)[1]
    cmd = next(l for l in unit.splitlines() if l.startswith("ExecStart=")).split("-c ", 1)[1].strip("'")

    def here(x):
        return x.replace("/var/lib/fac", str(am.store.dir)).replace("/opt/fac", str(ROOT))
    if Path(here(cond)).exists():
        sh("sh", "-c", here(cmd))


def test_boot_without_fac_is_locked_down_but_manageable(host):
    am, _ = host
    boot(am)
    assert state() == "absent"  # nothing was ever confirmed: a fresh machine stays untouched
    assert am.apply(confirm_timeout=0)["ok"]
    boot(am)
    gui, web = listen(8443), listen(80, "t-wan")
    try:
        assert state() == "lockdown" and reach("t-lan", "192.168.10.1", 8443)
        assert not reach("t-wan", "203.0.113.1", 8443) and not reach("t-lan", "203.0.113.60", 80)
        (am.store.dir / "fallback.nft").write_text("not a ruleset")
        boot(am)  # damaged file: the fixed minimum, console only
        assert state() == "lockdown" and not reach("t-lan", "192.168.10.1", 8443)
        assert am.ensure_running()["ok"] and state() == "loaded" and reach("t-lan", "203.0.113.60", 80)
    finally:
        gui.kill(), web.kill()


@pytest.mark.parametrize("step", ["validate", "apply"])
def test_auxiliary_engine_failure_at_boot_keeps_the_firewall(host, step):
    am, aux = host
    assert am.apply(confirm_timeout=0)["ok"]
    boot(am)
    aux.gone, aux.fail = True, {step}
    r = am.ensure_running()
    assert not r["ok"] and state() == "loaded"
    al = am.status()["alerts"][0]
    assert al["kind"] == "engines" and al["failed"][0]["engine"] == "aux"


def test_boot_with_a_ruleset_that_does_not_load(host, monkeypatch):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"]
    boot(am)
    undo = fail_nft(monkeypatch, lambda a, i: "fac:pol:10" in i)
    assert am.ensure_running()["action"] == "reapply" and state() == "lockdown"
    undo()
    (am.store.dir / "running.json").write_text("{ damaged")
    r = am.ensure_running()
    assert not r["ok"] and state() == "lockdown" and am.status()["alerts"][0]["kind"] == "lockdown"
    assert am.apply(confirm_timeout=0)["ok"]  # a new apply repairs it
    assert state() == "loaded" and am.status()["alerts"] == []


def test_boot_with_renamed_interfaces_is_locked_down(host):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"]
    boot(am)
    sh("ip", "link", "set", "ens33", "down")
    sh("ip", "link", "set", "ens33", "name", "enp9s0")
    try:
        assert not am.ensure_running()["ok"] and state() == "lockdown"
    finally:
        sh("ip", "link", "set", "enp9s0", "name", "ens33")


def test_disable_still_removes_the_table(host):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"] and am.disable()["ok"]
    assert state() == "absent" and am.status()["live"] == {"state": "absent", "error": None, "expected": True}


# ------------------------------------------------------------------ confirm = new connections work
CLIENT = """
import http.client, json, sys, time
def conn():
    return http.client.HTTPConnection("192.168.10.1", 8443, timeout=1.5)
def post(c, path, body):
    c.request("POST", "/api" + path, json.dumps(body), {"X-FAC-Request": "1", "Content-Type": "application/json"})
    r = c.getresponse(); return json.loads(r.read())
for _ in range(80):
    try: idle, main = conn(), conn(); idle.connect(); main.connect(); break
    except OSError: time.sleep(0.1)
for c in (idle, main):  # two keep-alive connections, as in a browser
    c.request("GET", "/api/session"); c.getresponse().read()
post(main, "/validate", {"target": "host"})
a = post(main, "/apply", {"target": "host", "confirm_timeout": 20})
out = {"apply": a["ok"], "closed": main.sock is None, "idle": post(idle, "/confirm", {"id": a["id"]})}
try: out["new"] = post(conn(), "/confirm", {"id": a["id"]})["ok"]
except OSError as e: out["new"] = type(e).__name__
print(json.dumps(out))
"""


@pytest.mark.parametrize("ports,new", [([22, 8443], True), ([22], "TimeoutError")])
def test_only_a_new_connection_can_confirm(host, ports, new):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"]  # conntrack knows the connections made from here on
    edit(am, lambda c: c["settings"].update(allow_mgmt_ports=ports))
    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--host", "0.0.0.0",
                            "--port", "8443", "--log-level", "warning"], cwd=ROOT / "backend",
                           env=dict(os.environ, FAC_DATA_DIR=str(am.store.dir), FAC_AUTH="off"))
    try:
        r = json.loads(sh("python3", "-c", CLIENT, ns="t-lan").stdout)
    finally:
        srv.kill(), srv.wait()
    assert r["apply"] and r["closed"] and not r["idle"]["ok"] and r["idle"]["retry"] and r["new"] == new


# ------------------------------------------------------------------ interfaces and management access
def test_host_apply_refuses_zones_on_missing_interfaces(host):
    am, _ = host
    edit(am, lambda c: c["zones"][1].update(interfaces=["ens99"]))
    r = am.apply(confirm_timeout=0)
    assert not r["ok"] and "ens99" in r["error"] and "ens33" in r["error"] and state() == "absent"
    # an interface this configuration creates itself is fine (it does not exist before the apply, or after a reboot)
    edit(am, lambda c: (c["zones"][1].update(interfaces=["ens34", "ens34.20", "wg0"]), c.update(
        interfaces=[{"name": "ens34.20", "vlan_parent": "ens34", "vlan_id": 20, "addresses": ["192.168.20.1/24"]}])))
    assert am.validate()["ok"]


def test_operator_is_warned_before_losing_access(host):
    am, _ = host
    network.note_mgmt_client("192.168.10.10")
    assert not [w for w in am.validate()["warnings"] if "could not reconnect" in w]
    edit(am, lambda c: c["settings"].update(allow_mgmt_ports=[22]))
    assert [w for w in am.validate()["warnings"] if "could not reconnect" in w and "ens34" in w]


def test_management_rule_without_a_known_wan():
    c = json.loads(json.dumps(DEFAULT_CONFIG))
    c["zones"][0]["role"] = "dmz"
    cfg = FacConfig.model_validate(c)
    rule = next(l for l in compile_config(cfg).script.splitlines() if "fac:sys:mgmt" in l)
    assert "!=" not in rule and "ens34" in rule and "ens33" not in rule
    assert mgmt_access(cfg, "ens34", 8443) and not mgmt_access(cfg, "ens33", 8443)
    assert mgmt_access(default_config(), "ens34", 22) and not mgmt_access(default_config(), "ens33", 22)
    for z in c["zones"]:
        z["interfaces"] = []
    assert "fac:sys:mgmt" not in compile_config(FacConfig.model_validate(c)).script


def test_shipped_minimum_ruleset_is_current():
    assert (ROOT / "deploy" / "fallback-min.nft").read_text() == compile_lockdown(None)


# ------------------------------------------------------------------ API
def test_api_limits_and_single_apply_path(data_dir):
    c = TestClient(create_app(data_dir))
    c.app.state.auth_disabled = True
    assert c.post("/api/apply", headers=H, json={"target": "lab", "confirm_timeout": -1}).status_code == 422
    assert c.post("/api/apply", headers=H, json={"target": "lab", "confirm_timeout": 99999}).status_code == 422
    assert c.post("/api/network/apply", headers=H, json={"target": "lab"}).status_code in (404, 405)
    assert not c.post("/api/confirm", headers=H, json={"id": "x"}).json()["ok"]


@needs_root
def test_audit_failure_does_not_stop_the_caller(data_dir):
    s = Store(data_dir)
    (s.dir / "audit.log").mkdir()
    s.audit("admin", "apply")


# ------------------------------------------------------------------ practice draft
E = H | {"X-FAC-Draft": "edu"}


def test_a_lab_cannot_touch_or_lose_the_real_configuration(data_dir):
    c = TestClient(create_app(data_dir))
    c.app.state.auth_disabled = True
    c.post("/api/config/addresses", headers=H, json={"name": "MINE", "type": "host", "value": ["10.9.8.7"]})
    mine = c.get("/api/config").json()
    assert c.get("/api/config", headers=E).json() == mine  # a lab starts from the real one
    assert not c.get("/api/config/draft").json()["active"]
    c.put("/api/config", headers=E, json=default_config().model_dump())
    c.delete("/api/config/policies/10", headers=E)
    c.put("/api/security/apps/rules", headers=E, json={"enabled": True, "rules": []})  # feature routers too
    assert c.get("/api/config").json() == mine and c.get("/api/me").headers["x-fac-draft"] == "open"
    lab = c.get("/api/config", headers=E).json()
    assert len(lab["policies"]) == len(mine["policies"]) - 1 and lab["app_control"]["enabled"]
    r = c.post("/api/apply", headers=E, json={"target": "host"}).json()
    assert not r["ok"] and "practice" in r["error"]
    # the browser is closed here, the server restarts: nothing to bring back
    c2 = TestClient(create_app(data_dir))
    c2.app.state.auth_disabled = True
    assert c2.get("/api/config").json() == mine and c2.get("/api/config/draft").json()["active"]
    assert c2.delete("/api/config/draft", headers=H).json()["ok"] and c2.get("/api/config", headers=E).json() == mine


# ---- found by the review of 0.6.0
POL = {"name": "p", "src_zone": "LAN", "dst_zone": "WAN", "src": ["any"], "dst": ["any"], "service": ["any"]}


def test_a_snapshot_that_does_not_load_is_compiled_again(host, monkeypatch):
    """nft 1.0.2 prints some time windows in a form it refuses to read (time zones west of UTC)."""
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"]
    before = live.shape(sh("nft", "list", "table", "inet", "fac").stdout)
    cfg = am.store.candidate()
    cfg.policies[0].enabled = False
    am.store.save_candidate(cfg)
    assert am.apply(confirm_timeout=30)["ok"]
    saved = next(snap for a, snap in am.pending.snapshots if isinstance(a, NftApplier))
    undo = fail_nft(monkeypatch, lambda a, i: saved in i)
    r = am.rollback()
    undo()
    assert r["ok"] and state() == "loaded" and am.status()["alerts"] == [] and live.shape(sh("nft", "list", "table", "inet", "fac").stdout) == before


def test_a_window_of_new_york_survives_a_rollback(host, monkeypatch):
    am, _ = host
    monkeypatch.setenv("TZ", "America/New_York"), time.tzset()
    try:
        cfg = am.store.candidate()
        cfg.app_control = type(cfg.app_control).model_validate({"enabled": True, "rules": [
            {"id": 1, "name": "night", "app": "youtube", "action": "block", "schedule": {"days": [], "start": "22:00", "end": "06:00"}}]})
        am.store.save_candidate(cfg)
        assert am.apply(confirm_timeout=0)["ok"] and "meta hour" in sh("nft", "list", "table", "inet", "fac").stdout
        cfg.policies[0].enabled = False
        am.store.save_candidate(cfg)
        assert am.apply(confirm_timeout=30)["ok"] and am.rollback()["ok"]
        assert am.status()["live"]["state"] == "loaded"
    finally:
        monkeypatch.undo(), time.tzset()


def test_while_the_engines_are_switched_nothing_is_called_different(host, monkeypatch):
    am, aux = host
    assert am.apply(confirm_timeout=0)["ok"]
    cfg, seen, aux.always = am.store.candidate(), [], True
    cfg.policies[0].enabled = False
    am.store.save_candidate(cfg)
    look = lambda real: lambda *a, **k: (seen.append(am.status()["live"]["state"]), real(*a, **k))[1]  # noqa: E731
    monkeypatch.setattr(aux, "apply", look(aux.apply)), monkeypatch.setattr(aux, "restore", look(aux.restore))
    monkeypatch.setattr(aux, "restored", look(aux.restored))
    assert am.apply(confirm_timeout=30)["ok"] and am.rollback()["ok"]
    assert seen == ["loaded"] * 3


def test_the_status_changes_at_once_when_fac_changed_the_rules(host):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"] and am.status()["live"]["state"] == "loaded"
    assert am.lockdown("host", am.store.candidate())["ok"] and am.status()["live"]["state"] == "lockdown"
    assert am.apply(confirm_timeout=0)["ok"] and am.status()["live"]["state"] == "loaded"
    assert am.disable()["ok"] and am.status()["live"]["state"] == "absent"


def test_a_block_that_comes_during_a_load_is_in_the_new_table(host, monkeypatch):
    am, _ = host
    mon, real, late = ids.get_monitor(am.store.dir, "host"), NftApplier._load, []

    def load(self, script, ns):
        t = threading.Thread(target=lambda: mon.blocks.add("host", "198.51.100.9"))
        late.append(t), t.start(), time.sleep(.3)
        return real(self, script, ns)
    assert am.apply(confirm_timeout=0)["ok"]
    monkeypatch.setattr(NftApplier, "_load", load)
    assert am.apply(confirm_timeout=0)["ok"]
    [t.join() for t in late]
    assert "198.51.100.9" in ids.kernel_set_elements(None)["fac_block4"]


@pytest.mark.parametrize("change, says", [
    (lambda c: c["policies"].insert(0, POL | {"id": 190, "action": "accept"}), False),
    (lambda c: c["policies"].insert(0, POL | {"id": 190, "action": "drop"}), True),
    (lambda c: c["policies"].remove(next(p for p in c["policies"] if p["action"] == "accept")), True),
    (lambda c: c["policies"].remove(next(p for p in c["policies"] if p["action"] == "drop")), False),
    (lambda c: next(p for p in c["policies"] if p["action"] == "drop").update(action="accept"), False)])
def test_the_warning_about_open_connections_only_when_something_gets_stricter(change, says):
    old = default_config().model_dump()
    old["policies"].insert(1, POL | {"id": 191, "action": "drop"})
    new = json.loads(json.dumps(old))
    change(new)
    assert bool(ApplyManager._tightened(FacConfig.model_validate(old), FacConfig.model_validate(new))) == says


def damaged_and_unreadable(am, monkeypatch, times):
    """The list of blocks is cut off, and the next ``times`` reads of the kernel's sets fail."""
    (am.store.dir / "security" / "blocks-host.json").write_text('{"active": {"fac_bl')
    left = [times]

    def when(a, _i):
        left[0] -= (hit := a[1:3] == ["-j", "list"] and left[0] > 0)
        return hit
    return fail_nft(monkeypatch, when)


def test_an_apply_does_not_release_blocks_that_it_cannot_read(host, monkeypatch):
    am, _ = host
    blocks = ids.get_monitor(am.store.dir, "host").blocks
    assert am.apply(confirm_timeout=0)["ok"] and blocks.add("host", "198.51.100.9")["ok"]
    undo = damaged_and_unreadable(am, monkeypatch, 1)
    r = am.apply(confirm_timeout=30)
    undo()
    assert not r["ok"] and "nothing was changed" in r["error"] and not am.pending
    assert [e["ip"] for e in blocks.list("host")["active"]] == ["198.51.100.9"] and "198.51.100.9" in ids.kernel_set_elements(None)["fac_block4"]


def test_a_rollback_does_not_need_the_list(host, monkeypatch):
    am, _ = host
    blocks = ids.get_monitor(am.store.dir, "host").blocks
    assert am.apply(confirm_timeout=0)["ok"] and blocks.add("host", "198.51.100.9")["ok"] and am.apply(confirm_timeout=30)["ok"]
    undo = damaged_and_unreadable(am, monkeypatch, 1)
    r = am.rollback()
    undo()
    assert r["ok"] and state() == "loaded" and "198.51.100.9" in ids.kernel_set_elements(None)["fac_block4"]
    assert am.status()["alerts"][0]["failed"][0]["engine"] == "blocks"      # blocks of the last minute may be missing
    assert am.apply(confirm_timeout=0)["ok"] and am.status()["alerts"] == []


@pytest.mark.parametrize("before", ["nothing", "lockdown"])
def test_a_damaged_list_after_a_reboot_is_said(host, before):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"] and ids.get_monitor(am.store.dir, "host").blocks.add("host", "198.51.100.9", timeout=0)["ok"]
    boot(am)
    if before == "lockdown":
        am.lockdown("host", am.store.candidate())
    (am.store.dir / "security" / "blocks-host.json").write_text('{"active": {"fac_bl')
    r = am.ensure_running()
    assert not r["ok"] and state() == "loaded" and am.status()["alerts"][0]["failed"][0]["engine"] == "blocks"
    assert am.restore_confirmed("admin", "host", "seen")["ok"] and am.status()["alerts"] == []


def test_going_back_with_blocks_is_one_load(host, monkeypatch):
    """nft 1.0.9 died of the text that emptied the sets of the saved ruleset, and the second best way left a moment without the blocks."""
    am, _ = host
    blocks = ids.get_monitor(am.store.dir, "host").blocks
    assert am.apply(confirm_timeout=0)["ok"] and blocks.add("host", "198.51.100.9", timeout=600)["ok"] and blocks.add("host", "198.51.100.8", timeout=600)["ok"]
    assert am.apply(confirm_timeout=30)["ok"]
    assert blocks.remove("host", "198.51.100.8")["ok"] and blocks.add("host", "198.51.100.7", timeout=0)["ok"]
    real, loads = NftApplier._load, []

    def load(self, script, ns):
        r = real(self, script, ns)
        loads.append((r.rc, set(ids.kernel_set_elements(None)["fac_block4"])))
        return r
    monkeypatch.setattr(NftApplier, "_load", load)
    assert am.rollback("admin")["ok"]
    assert loads == [(0, {"198.51.100.9", "198.51.100.7"})]


def test_the_blocks_of_an_older_ruleset_are_taken_out_and_nothing_else():
    text = """table inet fac {
\tset fac_block4 {
\t\ttype ipv4_addr
\t\tflags timeout
\t\telements = { 10.0.0.1 timeout 50m expires 49m,
\t\t\t     10.0.0.2 }
\t}

\tset app_7_c4 {
\t\ttype ipv4_addr . ipv4_addr . inet_proto . inet_service
\t\telements = { 10.0.0.1 . 10.0.0.2 . tcp . 443 }
\t}

\tset fac_never4 {
\t\ttype ipv4_addr
\t\telements = { 10.0.0.3 }
\t}
}
"""
    gone = ("\t\telements = { 10.0.0.1 timeout 50m expires 49m,\n\t\t\t     10.0.0.2 }\n", "\t\telements = { 10.0.0.1 . 10.0.0.2 . tcp . 443 }\n")
    assert all(g in text for g in gone)
    assert ids.without_blocks(text) == text.replace(gone[0], "").replace(gone[1], "")


def test_the_banner_says_stopped_only_while_it_is(host, monkeypatch):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"]
    with monkeypatch.context() as m:
        m.setattr(NftApplier, "apply", lambda *a: {"ok": False, "error": "injected"})
        assert not am.restore_confirmed("admin", "host", "test")["ok"]
    kinds = lambda: [a["kind"] for a in am.status()["alerts"]]
    assert state() == "lockdown" and kinds() == ["lockdown"]
    assert am.apply(confirm_timeout=30)["ok"] and kinds() == []             # tried now, not stopped
    assert am.rollback("admin")["ok"] and kinds() == ["lockdown"]
    sh("nft", "delete", "table", "inet", "fac")
    live.forget()
    assert kinds() == ["unprotected"]


def test_one_failed_command_does_not_cost_the_way_in(host, monkeypatch):
    am, _ = host
    real, left = runner.run, [1]
    monkeypatch.setattr(runner, "run", lambda argv, **k: runner.CmdResult(argv, 124, "", "timeout", 1, 0)
                        if argv[:2] == ["nft", "-f"] and left and left.pop() else real(argv, **k))
    assert am.lockdown("host", am.store.candidate())["ok"]
    assert "fac:sys:mgmt" in sh("nft", "list", "table", "inet", "fac").stdout


def test_a_start_without_the_list_says_that_blocks_may_be_gone(host, monkeypatch):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"] and ids.get_monitor(am.store.dir, "host").blocks.add("host", "198.51.100.9")["ok"]
    undo = damaged_and_unreadable(am, monkeypatch, 1)
    r = am.restore_confirmed("admin", "host", "start")
    undo()
    assert not r["ok"] and state() == "loaded" and am.status()["alerts"][0]["failed"][0]["engine"] == "blocks"
    assert am.restore_confirmed("admin", "host", "start")["ok"] and am.status()["alerts"] == []


def test_an_answer_from_before_a_change_is_not_kept(host, monkeypatch):
    am, _ = host
    assert am.apply(confirm_timeout=0)["ok"]
    live.forget()
    real = system.table_state

    def slow(ns=None):
        out = real(ns)
        monkeypatch.setattr(system, "table_state", real)
        am.disable()            # while somebody waits for the answer
        return out
    monkeypatch.setattr(system, "table_state", slow)
    am.status()
    assert am.status()["live"]["state"] == "absent"


def test_another_time_zone_is_another_text(host, monkeypatch):
    am, _ = host
    monkeypatch.setenv("TZ", "UTC"), time.tzset()
    try:
        cfg = am.store.candidate()
        cfg.app_control = type(cfg.app_control).model_validate({"enabled": True, "rules": [
            {"id": 1, "name": "night", "app": "youtube", "action": "block", "schedule": {"days": [], "start": "22:00", "end": "06:00"}}]})
        am.store.save_candidate(cfg)
        assert am.apply(confirm_timeout=30)["ok"] and am.confirm()["ok"]
        monkeypatch.setenv("TZ", "America/New_York")        # the machine; this process keeps the zone it started with
        assert am.apply(confirm_timeout=30)["ok"] and am.confirm()["ok"]
    finally:
        monkeypatch.undo(), time.tzset()


def test_a_confirm_that_could_not_compare_says_so(host, monkeypatch):
    am, _ = host
    assert am.apply(confirm_timeout=30)["ok"]
    monkeypatch.setattr(live, "_reference", lambda s: (None, "no namespace"))
    assert am.confirm()["ok"] and am.status()["live"]["state"] == "unknown"
    assert "could not be compared" in (am.store.dir / "audit.log").read_text()

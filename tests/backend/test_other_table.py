"""The second table of the academy lab "one accepts, another drops": fixed contents, only inside the Lab's firewall
namespace, never left behind, and never a change to ``table inet fac``."""
import pytest
from fastapi.testclient import TestClient

from conftest import needs_root
from fac.app import create_app
from fac.engine import lab, other_table, runner

HDR = {"X-FAC-Request": "1", "X-FAC-Draft": "edu"}


def client(monkeypatch, d):
    monkeypatch.setattr("fac.app.AUTH_DISABLED", True)
    return TestClient(create_app(d), headers=HDR)


@pytest.fixture
def calls(monkeypatch):
    """every nft command that is started, without starting it"""
    seen = []

    def run(argv, ns=None, input=None, **kw):
        seen.append((argv, ns, input))
        return runner.CmdResult(list(argv), int("-j" in argv), "", "", 0, 0)
    monkeypatch.setattr(other_table.runner, "run", run)
    return seen


# ------------------------------------------------------------------ what is refused

@pytest.mark.parametrize("body, code", [
    ({"preset": "drop-after", "target": "host"}, 400),
    ({"preset": "drop-after", "target": "fac-lan"}, 400),
    ({"preset": "flush ruleset"}, 400),
    ({"preset": ""}, 400),
    ({}, 422),
    ({"preset": "drop-after", "rule": "drop"}, 422),                # there is no field for a rule
    ({"preset": "drop-after", "ns": "x"}, 422),
])
def test_refused_before_any_command(monkeypatch, tmp_path, calls, body, code):
    monkeypatch.setattr(lab, "_exists", lambda *a, **k: True)
    c = client(monkeypatch, tmp_path)
    calls.clear()
    assert c.post("/api/lab/other-table", json=body).status_code == code
    assert not calls


def test_needs_the_csrf_header_and_a_login(monkeypatch, tmp_path, calls):
    monkeypatch.setattr("fac.app.AUTH_DISABLED", True)
    c = TestClient(create_app(tmp_path))
    assert c.post("/api/lab/other-table", json={"preset": "drop-after"}).status_code == 403
    assert c.delete("/api/lab/other-table").status_code == 403
    monkeypatch.setattr("fac.app.AUTH_DISABLED", False)
    c = TestClient(create_app(tmp_path / "b"), headers=HDR)
    for r in (c.get("/api/lab/other-table"), c.post("/api/lab/other-table", json={"preset": "drop-after"}), c.delete("/api/lab/other-table")):
        assert r.status_code == 401
    assert not [x for x in calls if x[0][0] == "nft"]


def test_no_lab_no_command(monkeypatch, tmp_path, calls):
    monkeypatch.setattr(lab, "_exists", lambda *a, **k: False)
    c = client(monkeypatch, tmp_path)
    r = c.post("/api/lab/other-table", json={"preset": "drop-after"})
    assert r.status_code == 409
    assert c.delete("/api/lab/other-table").json() == {"ok": True, "removed": False}
    assert c.get("/api/lab/other-table").json()["preset"] is None
    assert not [x for x in calls if x[0][0] == "nft"]


def test_every_command_goes_into_the_lab_firewall_and_names_only_its_own_table(monkeypatch, calls):
    monkeypatch.setattr(lab, "_exists", lambda *a, **k: True)
    for p in other_table.PRESETS:
        other_table.put(p)
    other_table.remove()
    assert calls
    for argv, ns, text in calls:
        assert ns == lab.FW
        said = " ".join(argv) + (text or "")
        assert "inet fac_practice" in said and "inet fac " not in said and "flush" not in said


# ------------------------------------------------------------------ the real kernel

@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("other")
    with pytest.MonkeyPatch.context() as m:
        m.setattr("fac.app.AUTH_DISABLED", True)
        with TestClient(create_app(d), headers=HDR) as c:
            assert c.post("/api/lab/create").json()["ok"]
            assert c.post("/api/apply", json={"target": "lab", "confirm_timeout": 0, "message": "t"}).json()["ok"]
            yield c, d
            c.post("/api/lab/destroy")


def http(c):
    r = c.post("/api/lab/probe", json={"src": "fac-lan", "proto": "tcp", "dst": "203.0.113.50", "port": 80}).json()
    return r["result"]["ok"], {x["rule"] for x in r["rule_hits"]}


def tables():
    return runner.run(["nft", "list", "tables"], ns=lab.FW).stdout.split("\n")


def packets(c):
    return sum(r["packets"] for r in c.get("/api/lab/other-table").json()["rules"])


@needs_root
def test_accepted_by_fac_then_dropped_by_the_other_table(env):
    c, _ = env
    fac = runner.run(["nft", "-s", "list", "table", "inet", "fac"], ns=lab.FW).stdout
    assert http(c)[0]
    r = c.post("/api/lab/other-table", json={"preset": "drop-after"}).json()
    assert r["ok"] and r["preset"] == "drop-after" and "priority filter + 5" in r["text"]
    ok, hits = http(c)
    assert not ok and "fac:pol:10" in hits and packets(c) > 0
    sim = c.post("/api/simulate", json={"src": "192.168.10.10", "dst": "203.0.113.50", "dport": 80, "in_if": "ens34", "target": "lab"}).json()
    assert sim["verdict"] == "accept"                               # the simulator knows only FAC's table
    c.delete("/api/lab/other-table")
    assert http(c)[0] and not any("fac_practice" in t for t in tables())
    assert runner.run(["nft", "-s", "list", "table", "inet", "fac"], ns=lab.FW).stdout == fac


@needs_root
def test_dropped_before_fac_sees_it(env):
    c, _ = env
    c.post("/api/lab/other-table", json={"preset": "drop-before"})
    ok, hits = http(c)
    assert not ok and "fac:pol:10" not in hits and packets(c) > 0


@needs_root
def test_an_accept_of_the_other_table_does_not_open_fac(env):
    c, _ = env
    c.post("/api/lab/other-table", json={"preset": "accept-before"})
    r = c.post("/api/lab/probe", json={"src": "fac-lan", "proto": "tcp", "dst": "203.0.113.50", "port": 22}).json()
    assert not r["result"]["ok"] and "fac:sys:fwd-default" in {x["rule"] for x in r["rule_hits"]} and packets(c) > 0


@needs_root
def test_a_second_preset_replaces_the_first(env):
    c, _ = env
    c.post("/api/lab/other-table", json={"preset": "drop-before"})
    r = c.post("/api/lab/other-table", json={"preset": "drop-after"}).json()
    assert len(r["rules"]) == 1 and sum("fac_practice" in t for t in tables()) == 1


@needs_root
def test_it_goes_away_by_itself(env, monkeypatch):
    import time
    c, _ = env
    monkeypatch.setattr(other_table, "KEEP_SEC", 0.5)
    c.post("/api/lab/other-table", json={"preset": "drop-after"})
    time.sleep(1.2)
    assert not any("fac_practice" in t for t in tables())


@needs_root
def test_a_new_server_start_removes_what_a_crash_left(env):
    c, d = env
    c.post("/api/lab/other-table", json={"preset": "drop-after"})
    other_table.forget_timer()                                      # the old process is gone, and its timer with it
    with TestClient(create_app(d), headers=HDR):
        assert not any("fac_practice" in t for t in tables())


@needs_root
def test_a_stopped_server_leaves_nothing(env, tmp_path):
    with TestClient(create_app(tmp_path), headers=HDR) as c2:
        c2.post("/api/lab/other-table", json={"preset": "drop-after"})
    assert not any("fac_practice" in t for t in tables())

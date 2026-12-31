"""Regression tests for defects found in the functional audit (docs/verification/REMEDIATION_REPORT.md)."""
import os
import time

from fac.engine import analytics, system
from fac.engine.runner import CmdResult


def _res(rc, out="", err=""):
    return CmdResult(argv=["nft"], rc=rc, stdout=out, stderr=err, duration_ms=0, ts=0.0)


def test_ruleset_read_failure_is_an_error_not_an_empty_firewall(monkeypatch):
    # AUD-02: "no permission" used to come back as {"text": ""} and the GUI said "no inet fac table"
    cases = {
        "loaded": (_res(0, "table inet fac {\n}\n"), True, None),
        "absent": (_res(1, err="Error: No such file or directory\nlist table inet fac\n"), False, None),
        "no root": (_res(1, err="Operation not permitted (you must be root)"), False, "Operation not permitted (you must be root)"),
        "no netns": (_res(255, err='Cannot open network namespace "t1-fw": No such file or directory'), False,
                     'Cannot open network namespace "t1-fw": No such file or directory'),
        "silent": (_res(1), False, "nft exited 1"),
    }
    for name, (res, loaded, error) in cases.items():
        monkeypatch.setattr(system.runner, "run", lambda *a, _r=res, **k: _r)
        got = system.get_ruleset()
        assert (got["loaded"], got["error"]) == (loaded, error), name


def test_unreadable_conntrack_is_not_stored_as_zero_sessions(tmp_path, monkeypatch):
    # AUD-03: a failed conntrack read was recorded as a measured 0 sessions
    monkeypatch.setattr(system, "get_sessions", lambda ns, limit: {"source": "conntrack", "count": 0, "sessions": [],
                                                                     "error": "Operation not permitted"})
    monkeypatch.setattr(system, "get_counters", lambda ns: {"loaded": False, "counters": {}, "error": "x"})
    s = analytics.Sampler(tmp_path)
    s.sample("host", min_interval=0)
    time.sleep(1.1)
    live = s.sample("host", min_interval=0)  # second sample: rows are stored only once a previous sample exists
    assert live["sessions"] is None and live["nat_sessions"] is None
    now = time.time()
    assert s.db.stat("host", "sessions", now - 60, now + 60)["samples"] == 0
    assert s.db.stat("host", "throughput.rx_bps", now - 60, now + 60)["samples"] >= 1  # the readable data is still kept
    assert "sessions" in s.errors["host"]


def test_discard_without_running_config_is_refused(data_dir, monkeypatch):
    # AUD-04: discard returned ok and the GUI said "Changes discarded" although nothing was reverted
    from fastapi.testclient import TestClient

    from fac.app import create_app
    monkeypatch.setattr("fac.app.AUTH_DISABLED", True)
    c = TestClient(create_app(data_dir))
    H = {"X-FAC-Request": "1"}
    assert c.post("/api/config/addresses", json={"name": "A", "type": "host", "value": ["10.0.0.1"]}, headers=H).status_code == 200
    r = c.post("/api/config/discard?target=lab", headers=H)
    assert r.status_code == 409 and "nothing has been applied" in r.json()["detail"]
    assert any(a["name"] == "A" for a in c.get("/api/config").json()["addresses"])  # candidate untouched


def test_net_verify_fails_when_target_state_is_unreadable(monkeypatch):
    # AUD-05: /api/net/verify said ok with zero checks when the lab namespace did not exist
    from fac.engine import network
    from fac.store import default_config
    monkeypatch.setattr(network.runner, "run", lambda argv, **k: CmdResult(
        argv=argv, rc=255, stdout="", stderr='Cannot open network namespace "fa-fw": No such file or directory', duration_ms=0, ts=0.0))
    checks = network.verify(default_config(), "fa-fw")
    assert len(checks) == 1 and checks[0]["ok"] is False and "Cannot open network namespace" in checks[0]["detail"]


def test_doctor_without_root_reports_unreadable_secrets_instead_of_crashing(tmp_path):
    # AUD-06: `./run.sh --doctor` is allowed without root but died with PermissionError on /var/lib/fac/users.json
    import os

    from fac import doctor
    d = tmp_path / "data"
    d.mkdir()
    d.chmod(0o600)  # no search permission: users.json inside cannot even be stat()ed by a normal user
    try:
        rep = doctor.check("en", str(d))
    finally:
        d.chmod(0o700)
    perms = [i for i in rep.items if i["section"] == "perms"]
    if os.geteuid() != 0:
        assert any(i["id"] == "secret_noperm" for i in perms), perms
        assert not any(i["id"] == "secret_ok" for i in perms)  # nothing was checked, so nothing is "OK"


def test_simulator_predicts_lab_without_running_lab(data_dir, monkeypatch):
    # AUD-07: with the Practice Lab down every lab prediction was "drop: no route"
    from fastapi.testclient import TestClient

    from fac.app import create_app
    monkeypatch.setattr("fac.app.AUTH_DISABLED", True)
    monkeypatch.setattr(system, "get_links", lambda ns=None: [])
    monkeypatch.setattr(system, "route_get", lambda dst, ns=None: None)
    c = TestClient(create_app(data_dir))
    sim = lambda **b: c.post("/api/simulate", json={"target": "lab", "proto": "tcp", **b}, headers={"X-FAC-Request": "1"}).json()
    r = sim(src="192.168.10.10", dst="203.0.113.50", dport=443, in_if="ens34")
    assert r["verdict"] == "accept", r
    assert sim(src="172.16.10.10", dst="192.168.10.10", dport=22, in_if="ens35")["verdict"] == "drop"
    r = sim(src="203.0.113.50", dst="203.0.113.1", dport=80, in_if="ens33")  # DNAT to the DMZ web server
    assert r["verdict"] == "accept" and r["final"]["dst"] == "172.16.10.10", r


def test_unknown_revision_is_404_not_500(data_dir, monkeypatch):
    # AUD-08: GET/restore of a revision that does not exist raised FileNotFoundError -> 500
    from fastapi.testclient import TestClient

    from fac.app import create_app
    monkeypatch.setattr("fac.app.AUTH_DISABLED", True)
    c = TestClient(create_app(data_dir), raise_server_exceptions=False)
    assert c.get("/api/revisions/999").status_code == 404
    assert c.post("/api/revisions/999/restore", headers={"X-FAC-Request": "1"}).status_code == 404


def test_lab_observe_returns_this_connections_conntrack_entry_among_many(monkeypatch):
    # AUD-10: after many earlier labs the probe's own entry fell outside the first 10 -> "no conntrack entry";
    # v0.4.5: and outside the first 2000 after a speed test with many short connections
    from fac.engine import lab
    old = [{"proto": "tcp", "orig": {"src": "192.168.10.10", "dst": "203.0.113.50", "sport": str(30000 + i), "dport": "80"},
            "reply": {"src": "203.0.113.50"}} for i in range(2500)]
    mine = {"proto": "udp", "orig": {"src": "192.168.10.10", "dst": "203.0.113.50", "sport": "54321", "dport": "53"},
            "reply": {"src": "203.0.113.50"}}
    monkeypatch.setattr(system, "get_counters", lambda ns=None: {"counters": {}})
    monkeypatch.setattr(system, "get_sessions", lambda ns=None, limit=2000: {"sessions": [*old, mine][:limit], "error": None})
    r = lab._observe("fac-lan", "203.0.113.50", lambda: ({"ok": True, "local": ["192.168.10.10", 54321]}, "dig"))
    assert r["conntrack"][0] is mine and len(r["conntrack"]) == 10


def test_ruleset_viewer_sees_no_difference_when_only_nft_printing_differs(tmp_path):
    # AUD-11: identical rulesets showed "+4 / -10 lines" (multi-line sets, `tcp dport`, dropped `meta nfproto ipv4`)
    import shutil
    import subprocess
    from pathlib import Path

    import pytest

    from fac.compiler.nft import compile_config
    from fac.defaults import default_config
    node = os.environ.get("FAC_TEST_NODE") or shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    root = Path(__file__).resolve().parents[2]
    fx = root / "tests/backend/fixtures"
    cand = tmp_path / "cand.nft"
    cand.write_text(compile_config(default_config()).script)
    run = lambda c: subprocess.run([node, str(fx / "ruleset_diff.mjs"), str(fx / "kernel_ruleset_default_nft102.nft"), str(c)],
                                   cwd=root, capture_output=True, text=True, check=True).stdout
    assert run(cand).strip().endswith("differences: 0")
    cand.write_text(cand.read_text().replace('comment "fac:pol:90"', 'comment "fac:pol:90"\n\t\tip saddr 1.2.3.4 drop comment "fac:pol:91"'))
    assert "+ ip saddr 1.2.3.4 drop" in run(cand)  # a real change is still shown

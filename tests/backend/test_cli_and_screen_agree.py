"""The course shows the same state twice: in the terminal and on FAC's screens. Both have to say the same.
Each test reads the kernel with the ordinary command and compares it with what the API gives to the screen."""
import json
import re
import subprocess

import pytest
from fastapi.testclient import TestClient

from conftest import needs_root
from fac.app import create_app
from fac.engine import runner

pytestmark = needs_root
HDR = {"X-FAC-Request": "1"}


@pytest.fixture(scope="module")
def c(tmp_path_factory):
    with pytest.MonkeyPatch.context() as m:
        m.setattr("fac.app.AUTH_DISABLED", True)
        with TestClient(create_app(tmp_path_factory.mktemp("cli")), headers=HDR) as c:
            assert c.post("/api/lab/create").json()["ok"]
            assert c.post("/api/apply", json={"target": "lab", "confirm_timeout": 0, "message": "t"}).json()["ok"]
            at("fac-lan", "curl", "-s", "-m", "3", "http://203.0.113.50/")               # allowed, through NAT
            at("fac-lan", "curl", "-s", "-m", "2", "http://203.0.113.50:22/")            # blocked by default
            at("fac-wan", "curl", "-s", "-m", "3", "http://203.0.113.1/")                # port forwarding
            yield c
            c.post("/api/lab/destroy")


def at(ns, *argv):
    return subprocess.run(["ip", "netns", "exec", runner.labns(ns), *argv], capture_output=True, text=True).stdout


def test_rule_counters(c):
    listed = {}
    for n, k in re.findall(r'counter packets (\d+) bytes \d+.*comment "(fac:(?:pol|nat):\d+|fac:sys:fwd-default)"', at("fac-fw", "nft", "list", "table", "inet", "fac")):
        listed[k] = listed.get(k, 0) + int(n)
    shown = c.get("/api/counters?target=lab").json()["counters"]
    assert listed["fac:pol:10"] and listed["fac:nat:100"] and listed["fac:nat:200"] and listed["fac:sys:fwd-default"]
    assert {k: shown[k]["packets"] for k in listed} == listed


def test_sessions_and_nat(c):
    out = at("fac-fw", "conntrack", "-L", "-p", "tcp")
    if not out:
        pytest.skip("conntrack is not installed")
    cli = {tuple(re.findall(r"(?:src|dst|sport|dport)=(\S+)", x)[:8]) for x in out.splitlines() if x.startswith("tcp")}
    rows = c.get("/api/sessions?target=lab").json()
    rows = rows["sessions"] if isinstance(rows, dict) else rows
    shown = {tuple(str(d[k]) for d in (r["orig"], r["reply"]) for k in ("src", "dst", "sport", "dport")) for r in rows if r["proto"] == "tcp"}
    assert len(cli) >= 2 and shown == cli
    assert any(r["snat"] for r in rows) and any(r["dnat"] for r in rows)


def test_routes(c):
    cli = json.loads(at("fac-fw", "ip", "-j", "route"))
    shown = c.get("/api/routes?target=lab").json()
    shown = shown["routes"] if isinstance(shown, dict) else shown
    assert cli and {(r["dst"], r["dev"]) for r in cli} == {(r.get("dst"), r.get("dev")) for r in shown if ":" not in str(r.get("dst"))}


def test_interfaces(c):
    cli = {x["ifname"]: {f'{a["local"]}/{a["prefixlen"]}' for a in x["addr_info"] if a["family"] == "inet"} for x in json.loads(at("fac-fw", "ip", "-j", "addr")) if x["ifname"].startswith("ens")}
    shown = c.get("/api/interfaces?target=lab").json()
    shown = {x.get("name") or x.get("ifname"): json.dumps(x) for x in (shown["interfaces"] if isinstance(shown, dict) else shown)}
    assert set(cli) == {"ens33", "ens34", "ens35"}
    for name, addrs in cli.items():
        assert addrs and all(f'"{a}"' in shown[name] or f'"{a.split("/")[0]}"' in shown[name] for a in addrs), name


def test_ruleset(c):
    strip = lambda s: re.sub(r"packets \d+ bytes \d+|handle \d+|\s+", "", s)
    shown = c.get("/api/ruleset?target=lab").json()
    assert strip(at("fac-fw", "nft", "list", "table", "inet", "fac")) in strip(shown.get("ruleset") or shown.get("text") or shown.get("stdout") or json.dumps(shown))

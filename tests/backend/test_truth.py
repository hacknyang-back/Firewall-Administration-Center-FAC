"""The answer sheet of tests/truth against the simulator and the real kernel: a short run at every test run.
The long one: tests/truth/score.sh. What was found with it stays below as ordinary tests."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from truth import grade, make  # noqa: E402
from truth.oracle import Pkt, answer, in_window  # noqa: E402

from fac.compiler.nft import CompileError, compile_config  # noqa: E402
from fac.engine.simulator import Packet, simulate  # noqa: E402
from fac.models import FacConfig  # noqa: E402

BASE = {"settings": {}, "zones": [{"name": "WAN", "role": "wan", "interfaces": ["ens33"]}, {"name": "LAN", "role": "lan", "interfaces": ["ens34"]},
                                  {"name": "DMZ", "role": "dmz", "interfaces": ["ens35"]}], "addresses": [], "services": [], "policies": [], "nat": []}
NONE = dict.fromkeys(grade.KINDS, 0)


@pytest.fixture(scope="module")
def wire():
    from truth.wire import Wire
    if os.geteuid():
        pytest.skip("needs root of a namespace (tests/agent/run_rootless.sh)")
    w = Wire()
    yield w
    w.close()


def pol(**kw):
    return {"id": 1, "name": "p", "src_zone": "LAN", "dst_zone": "WAN", "src": ["any"], "dst": ["any"], "service": ["any"], "action": "accept", **kw}


def check(wire, raw, pkts, **kw):
    """Simulator and kernel say the same as the answer sheet."""
    raw = {**BASE, **raw}
    cfg = FacConfig.model_validate(raw)
    assert grade.grade_simulator(cfg, raw, pkts) == []
    assert grade.grade_kernel(wire, compile_config(cfg).script, raw, pkts, **kw) == []


def test_simulator_agrees_with_the_answers():
    r = grade.run(120, 40, 11)
    assert r["simulator"] == NONE, r["examples"][:3]
    assert min(r["expected"][k] for k in ("accept", "drop", "reject", "local-accept", "local-drop")) > 20


@pytest.mark.parametrize("kind", [{}, {"apps": True}, {"blocks": True}, {"opened": True}, {"clock": True}], ids=lambda k: next(iter(k), "policies"))
def test_kernel_agrees_with_the_answers(wire, kind):
    r = grade.run(25, 40, 12, wire, **kind)
    assert (r["refused_configs"], r["kernel"]) == (0, NONE), r["examples"][:3]
    assert sum(r["expected"].get(k, 0) for k in ("accept", "open")) > 50        # there was something to get wrong


# ---- the grader notices when a rule is missing or wrong
@pytest.mark.parametrize("change, kind", [
    (lambda s: s.replace(" drop comment \"fac:pol:1\"", " accept comment \"fac:pol:1\""), "leaked"),
    (lambda s: s.replace("192.168.0.0/16", "192.168.0.1-192.168.255.255"), "wrongly_stopped"),
    (lambda s: s.replace("masquerade", "snat ip to 203.0.113.77"), "wrong_address"),
    (lambda s: s.replace("fac:pol:2", "fac:pol:9"), "wrong_rule")])
def test_the_grader_has_teeth(wire, change, kind):
    raw = {**BASE, "addresses": [{"name": "SRV", "type": "host", "value": ["198.51.100.7"]}, {"name": "NET", "type": "network", "value": ["192.168.0.0/16"]}],
           "policies": [pol(dst=["SRV"], action="drop"), pol(id=2, src=["NET"])],
           "nat": [{"id": 5, "name": "out", "type": "masquerade", "out_interface": "ens33"}]}
    script = compile_config(FacConfig.model_validate(raw)).script
    pkts = [Pkt("ens34", "192.168.0.0", "198.51.100.7", "tcp", 0, 80), Pkt("ens34", "192.168.0.0", "198.51.100.8", "tcp", 0, 80)]
    assert grade.grade_kernel(wire, script, raw, pkts) == []
    assert change(script) != script
    assert kind in {b["kind"] for b in grade.grade_kernel(wire, change(script), raw, pkts)}


# ---- found with it, up to version 0.5.1
def test_a_range_of_one_address_or_port_is_loaded(wire):
    raw = {"addresses": [{"name": "ONE", "type": "range", "value": ["192.168.0.5-192.168.0.5"]}],
           "services": [{"name": "S", "protocol": "tcp", "ports": ["80-80", "443"]}], "policies": [pol(src=["ONE"], service=["S"])],
           "nat": [{"id": 5, "name": "in", "type": "dnat", "in_interface": "ens33", "src": "ONE", "protocol": "tcp", "dport": "81-81", "to_address": "172.16.0.10"}]}
    check(wire, raw, [Pkt("ens34", f"192.168.0.{n}", "198.51.100.7", "tcp", 0, p) for n in (4, 5, 6) for p in (79, 80, 81, 443)])


def test_any_protocol_with_ports_means_these_ports(wire):
    raw = {"services": [{"name": "S", "protocol": "any", "ports": ["443"]}], "policies": [pol(service=["S"])],
           "nat": [{"id": 5, "name": "out", "type": "masquerade", "out_interface": "ens33", "protocol": "any", "dport": "443"}]}
    check(wire, raw, [Pkt("ens34", "192.168.0.5", "198.51.100.7", *x) for x in (("tcp", 0, 443), ("udp", 0, 443), ("tcp", 0, 22), ("udp", 0, 53), ("icmp",))])


def test_an_application_rule_does_not_stop_answers(wire):
    """The client's own port (or address) may be one that an application uses, too."""
    raw = {**BASE, "policies": [pol()], "app_control": {"enabled": True, "custom_apps": [{"id": "one", "name": "one", "tcp_ports": ["1024-65535"], "ips": ["192.168.0.0/16"]}],
                                                       "rules": [{"app": "one", "action": "block"}]}}
    assert grade.grade_kernel(wire, compile_config(FacConfig.model_validate(raw)).script, raw,
                              [Pkt("ens34", "192.168.0.5", "198.51.100.7", "tcp", 0, 80), Pkt("ens34", "192.168.0.5", "198.51.100.7", "tcp", 0, 8080)]) == []


def test_overlapping_values_in_named_sets_are_loaded(wire):
    raw = {**BASE, "app_control": {"enabled": True, "custom_apps": [{"id": "one", "name": "one", "ips": ["198.51.100.0/24", "198.51.100.7", "2001:db8::/32", "2001:db8:c::1"]}],
                                   "rules": [{"app": "one", "action": "block"}]}}
    assert wire.load(compile_config(FacConfig.model_validate(raw)).script) is None


@pytest.mark.parametrize("dport", ["90-80", "0", "70000", "1-65536"])
def test_impossible_nat_port_is_named(dport):
    raw = {**BASE, "nat": [{"id": 5, "name": "in", "type": "dnat", "protocol": "tcp", "dport": dport, "to_address": "172.16.0.10"}]}
    try:
        cfg = FacConfig.model_validate(raw)
    except ValueError:
        return
    with pytest.raises(CompileError, match="NAT rule 5"):
        compile_config(cfg)


def test_fields_without_effect_are_said():
    raw = {**BASE, "nat": [{"id": 5, "name": "a", "type": "snat", "in_interface": "ens34", "to_address": "203.0.113.99"},
                           {"id": 6, "name": "b", "type": "dnat", "out_interface": "ens34", "to_address": "172.16.0.10"}]}
    w = " ".join(compile_config(FacConfig.model_validate(raw)).warnings)
    assert "NAT rule 5" in w and "in_interface" in w and "NAT rule 6" in w and "out_interface" in w


def test_simulator_knows_every_own_address_and_the_block_list():
    cfg = FacConfig.model_validate({**BASE, "policies": [pol(dst_zone="any")]})
    p = Packet("2001:db8:a::5", "2001:db8:f::1", "tcp", 1, 443, "ens34")
    assert simulate(cfg, p, lambda d: "ens33", lambda i: "203.0.113.1", own={"2001:db8:f::1"})["verdict"] == "local"
    p = Packet("192.168.0.5", "198.51.100.7", "tcp", 1, 443, "ens34")
    r = simulate(cfg, p, lambda d: "ens33", lambda i: "203.0.113.1", blocked=lambda s, d: "fac:ips:block-src" if s == "192.168.0.5" else None)
    assert (r["verdict"], r["steps"][-1]["rule"]) == ("drop", "fac:ips:block-src")
    r = simulate(cfg, Packet("192.168.0.5", "192.168.0.1", "tcp", 1, 80, "ens34"), lambda d: "ens34", lambda i: "192.168.0.1", own={"192.168.0.1"},
                 blocked=lambda s, d: "fac:ips:block-src" if s == "192.168.0.5" else None)
    assert r["verdict"] == "local" and r["steps"][-1]["rule"] == "fac:ips:block-src"


def test_the_answer_sheet_itself():
    """Time windows: the first minute is in, the last is not, 23:59 is midnight, a night belongs to the evening it starts on."""
    day = {"days": ["mon"], "start": "09:00", "end": "18:00"}
    assert [in_window(day, m) for m in (539, 540, 1079, 1080, 540 + 1440)] == [False, True, True, False, False]
    night = {"days": ["sun"], "start": "22:00", "end": "06:00"}
    assert [in_window(night, m) for m in (6 * 1440 + 1319, 6 * 1440 + 1320, 0, 359, 360)] == [False, True, True, True, False]
    assert in_window({"days": [], "start": "00:00", "end": "23:59"}, 1439)
    a = answer({**BASE, "policies": [pol(action="drop", enabled=False), pol(id=2)]}, Pkt("ens34", "192.168.0.5", "198.51.100.7", "tcp", 5, 80), make.WORLD)
    assert (a.verdict, a.rule) == ("accept", "fac:pol:2")


@pytest.mark.parametrize("clock", [False, True])
def test_a_ruleset_reads_the_same_after_its_own_listing_was_loaded(wire, clock):
    """That is what a rollback does. Up to the review of 0.6.0 values that merged ("80" and "80-90") made it look different."""
    from random import Random

    from fac.engine import live
    from truth.wire import _sh
    odd = same = 0
    for n in range(40):
        try:
            script = compile_config(FacConfig.model_validate(make.config(Random(f"list:{n}"), apps=clock))).script
        except CompileError:
            continue
        if wire.load(script):
            continue
        first = _sh("nft", "list", "table", "inet", "fac", ns=wire.fw).stdout
        if wire.load("table inet fac\ndelete table inet fac\n" + first):
            odd += 1            # nft 1.0.2 and its hours: then the configuration is compiled again (test_safe_apply.py)
            continue
        assert live.shape(_sh("nft", "list", "table", "inet", "fac", ns=wire.fw).stdout) == live.shape(first)
        same += 1
    assert same > 25 and (clock or not odd)

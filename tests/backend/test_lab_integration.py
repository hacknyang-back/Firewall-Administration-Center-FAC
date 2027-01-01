"""End-to-end tests against the real Linux kernel using the namespace Practice
Lab: compile -> nft -c -> atomic load -> real traffic -> counters/conntrack ->
rollback. Requires root (runs in CI containers and on the VMware VM)."""
import time

import pytest

from conftest import needs_root
from fac.engine import lab, runner, system
from fac.engine.apply import ApplyManager
from fac.engine.simulator import Packet, simulate
from fac.models import FacConfig
from fac.store import Store

pytestmark = needs_root


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab")
    store = Store(d)
    am = ApplyManager(store)
    r = lab.create(d)
    assert r["ok"], r["steps"]
    yield store, am, d
    lab.destroy(d)


def probe(*a):
    return lab.probe(*a, timeout=1)


def test_validate_and_apply(env):
    store, am, _ = env
    v = am.validate(target="lab")
    assert v["ok"], v["errors"]
    r = am.apply(target="lab", confirm_timeout=0, message="test")
    assert r["ok"] and r["state"] == "committed"
    assert not store.dirty("lab")
    assert "fac:pol:10" in system.get_ruleset("fac-fw")["text"]


def test_allow_and_masquerade(env):
    p = probe("fac-lan", "tcp", "203.0.113.50", 80)
    assert p["result"]["ok"]
    assert p["result"]["reply"]["seen_src"] == "203.0.113.1"  # masqueraded
    rules = {h["rule"] for h in p["rule_hits"]}
    assert {"fac:pol:10", "fac:nat:200"} <= rules


def test_default_deny(env):
    p = probe("fac-lan", "tcp", "203.0.113.50", 22)
    assert not p["result"]["ok"]
    assert {h["rule"] for h in p["rule_hits"]} - {"fac:sys:icmpv6"} == {"fac:sys:fwd-default"}     # IPv6 hosts look for neighbours at any time


def test_dnat_port_forward_and_conntrack(env):
    p = probe("fac-wan", "tcp", "203.0.113.1", 80)
    assert p["result"]["ok"] and p["result"]["reply"]["server"] == "fac-dmz"
    assert p["result"]["reply"]["port"] == 8080
    assert p["conntrack"] and all(s["dnat"] and s["reply"]["src"] == "172.16.10.10" for s in p["conntrack"])


def test_a_packet_from_the_middle_of_an_unknown_connection_is_dropped(env):
    """An allowed service, but no SYN: conntrack calls it new, the policy must not see it."""
    code = ("import socket, struct\n"
            "s, d = socket.inet_aton('192.168.10.10'), socket.inet_aton('203.0.113.50')\n"
            "def seg(flags, sport):\n"
            "    h = struct.pack('>HHIIBBHHH', sport, 80, 1, 1, 80, flags, 1024, 0, 0)\n"
            "    p = s + d + struct.pack('>BBH', 0, 6, 20) + h\n"
            "    c = sum(struct.unpack('>16H', p))\n"
            "    c = (c & 0xffff) + (c >> 16); c = ~((c & 0xffff) + (c >> 16)) & 0xffff\n"
            "    return h[:16] + struct.pack('>H', c) + h[18:]\n"
            "r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)\n"
            "r.sendto(seg(0x10, 45001), ('203.0.113.50', 0)); r.sendto(seg(0x18, 45002), ('203.0.113.50', 0))\n")
    hits = lambda: system.get_counters("fac-fw")["counters"]["fac:sys:no-syn"]["packets"]
    before = hits()
    r = runner.run(["python3", "-c", code], ns="fac-lan")
    assert r.ok, r.stderr
    time.sleep(0.2)
    assert hits() == before + 2
    assert not {"45001", "45002"} & set(runner.run(["conntrack", "-L"], ns="fac-fw").stdout.replace("sport=", " ").split())
    assert probe("fac-lan", "tcp", "203.0.113.50", 80)["result"]["ok"]


def test_zone_isolation(env):
    p = probe("fac-dmz", "icmp", "192.168.10.10", None)
    assert not p["result"]["ok"]
    assert {h["rule"] for h in p["rule_hits"]} - {"fac:sys:icmpv6"} == {"fac:pol:90"}


def test_conntrack_accounting_enabled(env):
    probe("fac-lan", "tcp", "203.0.113.50", 443)
    s = system.get_sessions("fac-fw")["sessions"]
    assert s and all(x["packets"] > 0 for x in s), [x for x in s if not x["packets"]]


@pytest.mark.parametrize("src,proto,dst,port,in_if", [
    ("fac-lan", "tcp", "203.0.113.50", 80, "ens34"),
    ("fac-lan", "tcp", "203.0.113.50", 22, "ens34"),
    ("fac-lan", "udp", "203.0.113.50", 53, "ens34"),
    ("fac-wan", "tcp", "203.0.113.1", 80, "ens33"),
    ("fac-dmz", "icmp", "192.168.10.10", None, "ens35"),
    ("fac-lan", "icmp", "172.16.10.10", None, "ens34"),
])
def test_simulator_agrees_with_kernel(env, src, proto, dst, port, in_if):
    store, _, _ = env
    links = {l["name"]: l["addresses"][0].split("/")[0] for l in system.get_links("fac-fw") if l["addresses"]}
    src_ip = lab.HOSTS[src]["ip"].split("/")[0]

    def route(d):
        r = system.route_get(d, "fac-fw")
        return r["dev"] if r else None

    sim = simulate(store.candidate(), Packet(src_ip, dst, proto, 40000, port, in_if), route, links.get)
    real = probe(src, proto, dst, port)
    assert (sim["verdict"] == "accept") == bool(real["result"]["ok"]), (sim["reason"], real["result"])


def test_bad_ruleset_rejected_before_load(env):
    store, am, _ = env
    before = system.get_ruleset("fac-fw")["text"]
    cfg = store.candidate()
    d = cfg.model_dump()
    d["zones"][0]["interfaces"] = ['x"; flush ruleset; "']  # rejected by model validation
    with pytest.raises(Exception):
        FacConfig.model_validate(d)
    assert system.get_ruleset("fac-fw")["text"] == before


def test_manual_rollback_restores_previous(env):
    store, am, _ = env
    d = store.candidate().model_dump()
    d["policies"] = []  # would break LAN web access
    store.save_candidate(FacConfig.model_validate(d))
    r = am.apply(target="lab", confirm_timeout=30)
    assert r["state"] == "pending_confirm"
    assert not probe("fac-lan", "tcp", "203.0.113.50", 80)["result"]["ok"]
    assert am.rollback(reason="test")["ok"]
    assert probe("fac-lan", "tcp", "203.0.113.50", 80)["result"]["ok"]


def test_auto_rollback_on_timeout(env):
    store, am, _ = env
    r = am.apply(target="lab", confirm_timeout=1)
    assert r["state"] == "pending_confirm"
    time.sleep(2.5)
    assert am.pending is None and am.last_event["type"] == "rolled_back"
    assert probe("fac-lan", "tcp", "203.0.113.50", 80)["result"]["ok"]  # previous (working) ruleset back
    # restore candidate for other tests
    store.save_candidate(store.running("lab"))


def test_only_owner_can_reuse_or_remove_lab(env, tmp_path):
    _, _, owner = env
    original = lab._read_pids(owner)
    assert lab.status(owner)["owned"] is True
    assert lab.status(tmp_path)["owned"] is False
    assert not lab.create(tmp_path)["ok"]
    assert not lab.destroy(tmp_path)["ok"]
    same = lab.create(owner)
    assert same["ok"] and same["reused"] and not same["steps"]
    assert lab._read_pids(owner) == original and all(same["status"]["servers"].values())

from fac.defaults import default_config
from fac.engine.simulator import Packet, simulate

LAB_IF = {"ens33": "203.0.113.1", "ens34": "192.168.10.1", "ens35": "172.16.10.1"}
NETS = {"203.0.113.": "ens33", "192.168.10.": "ens34", "172.16.10.": "ens35"}


def route(dst):
    return next((i for p, i in NETS.items() if dst.startswith(p)), "ens33")


def run(*a):
    return simulate(default_config(), Packet(*a), route, LAB_IF.get)


def rules(r):
    """Every rule that is said to have matched, in order."""
    return [s["rule"] for s in r["steps"] if s.get("rule")]


def test_lan_web_allowed_and_masqueraded():
    r = run("192.168.10.10", "203.0.113.50", "tcp", 40000, 80, "ens34")
    assert r["verdict"] == "accept"
    assert r["final"]["src"] == "203.0.113.1"
    assert rules(r) == ["fac:pol:10", "fac:nat:200"]


def test_lan_ssh_to_internet_default_drop():
    r = run("192.168.10.10", "203.0.113.50", "tcp", 40000, 22, "ens34")
    assert r["verdict"] == "drop" and r["steps"][-1]["rule"] == "fac:sys:fwd-default"


def test_dnat_port_forward():
    r = run("203.0.113.50", "203.0.113.1", "tcp", 40000, 80, "ens33")
    assert r["verdict"] == "accept"
    assert r["final"]["dst"] == "172.16.10.10" and r["final"]["dport"] == 8080
    assert rules(r) == ["fac:nat:100", "fac:pol:30"]


def test_dmz_to_lan_denied_by_policy_90():
    r = run("172.16.10.10", "192.168.10.10", "icmp", 0, None, "ens35")
    assert r["verdict"] == "drop" and rules(r) == ["fac:pol:90"]


def test_to_firewall_itself_is_local():
    r = run("192.168.10.10", "192.168.10.1", "tcp", 40000, 22, "ens34")
    assert r["verdict"] == "local"

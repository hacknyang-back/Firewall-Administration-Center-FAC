"""Unit tests for QoS: tc plan with capability fallbacks, nft classification
fragment, tc statistics parsers."""
import os
import shutil
import subprocess

import pytest
from conftest import needs_root

from fac.compiler import services
from fac.compiler.fragments import qos as qfrag
from fac.compiler.nft import compile_config
from fac.defaults import DEFAULT_CONFIG
from fac.engine import qos
from fac.models import FacConfig

QOS = {"enabled": True, "interface": "ens34", "bandwidth_mbit": 20,
       "classes": [{"name": "Web", "rate_mbit": 10, "ceil_mbit": 20, "match_service": ["HTTP", "HTTPS"]},
                   {"name": "Voice", "rate_mbit": 2, "priority": 1, "match_dscp": "ef", "set_dscp": "ef"},
                   {"name": "Dmz", "rate_mbit": 3, "match_address": ["DMZ_NET"]}]}
POOR = {"qdisc:htb": True, "qdisc:pfifo": True, "filter:u32": True, "ifb": True, "qdisc:ingress": True,
        "action:mirred": True}


def cfg(**q):
    return FacConfig.model_validate({**DEFAULT_CONFIG, "qos": {**QOS, **q}})


def test_ideal_plan_uses_fq_codel_and_flower():
    p = services.tc_plan(cfg())
    cmds = [" ".join(c) for c in p["commands"]]
    assert p["leaf"] == "fq_codel" and p["classifier"] == "flower"
    assert "tc qdisc add dev ens34 root handle 1: htb default 99" in cmds
    assert any("classid 1:a htb rate 10mbit ceil 20mbit prio 4" in c for c in cmds)
    assert [c.split("flower ")[1] for c in cmds if "flower" in c] == [      # everything a class asks for, and nothing else
        *(f"ip_proto tcp {way}_port {port} classid 1:a" for port in (80, 443) for family in (4, 6) for way in ("dst", "src")),
        "ip_tos 0xb8/0xfc classid 1:b", "ip_tos 0xb8/0xfc classid 1:b", "dst_ip 172.16.10.0/24 classid 1:c", "src_ip 172.16.10.0/24 classid 1:c"]
    assert cmds[-1] == "tc qdisc add dev ens34 parent 1:99 handle 99: fq_codel"


def test_fallback_pfifo_u32_and_ingress_ifb():
    p = services.tc_plan(cfg(ingress_enabled=True, ingress_mbit=50), POOR)
    cmds = [" ".join(c) for c in p["commands"]]
    assert p["leaf"] == "pfifo" and p["classifier"] == "u32" and p["ifb"] == "ifbens34"
    assert any("fq_codel is not available" in n for n in p["notes"])
    assert "tc qdisc add dev ens34 parent 1:a handle a: pfifo limit 1000" in cmds
    assert any("u32 match ip protocol 6 0xff match ip dport 443 0xffff flowid 1:a" in c for c in cmds)
    assert "ip link add ifbens34 type ifb" in cmds
    assert any("mirred egress redirect dev ifbens34" in c for c in cmds)
    assert "tc class add dev ifbens34 parent 1: classid 1:1 htb rate 50mbit ceil 50mbit quantum 200000" in cmds
    none = services.tc_plan(cfg(), {"qdisc:htb": True, "qdisc:pfifo": True})
    assert none["classifier"] == "nft-only"


def test_explicit_leaf_falls_back():
    leaf, notes = services.choose_leaf(cfg(leaf_qdisc="sfq"), POOR)
    assert leaf == "pfifo" and notes


def test_tc_commands_backward_compatible_preview():
    c = cfg()
    assert services.tc_commands(c)[0] == ["tc", "qdisc", "del", "dev", "ens34", "root"]
    off = FacConfig.model_validate({**DEFAULT_CONFIG, "qos": {**QOS, "enabled": False}})
    assert services.tc_commands(off) == [["tc", "qdisc", "del", "dev", "ens34", "root"]]


def test_nft_fragment_classifies_both_directions():
    f = qfrag.fragment(cfg())
    body = f["chains"][0]
    assert "type filter hook postrouting priority mangle" in body
    assert 'oifname "ens34" meta l4proto tcp ct original proto-dst { 80, 443 } meta priority set 1:a counter accept comment "fac:qos:Web"' in body
    assert 'ip dscp ef ip dscp set ef meta priority set 1:b' in body
    assert 'ip6 dscp ef ip6 dscp set ef meta priority set 1:b' in body
    assert 'ip daddr 172.16.10.0/24 meta priority set 1:c' in body
    assert "ip daddr 172.16.10.0/24 ip6" not in body  # impossible family mix dropped
    assert qfrag.fragment(FacConfig.model_validate(DEFAULT_CONFIG)) == {}


@pytest.mark.skipif(not shutil.which("nft") or os.geteuid() != 0, reason="nft -c needs root")
def test_kernel_accepts_qos_chain(tmp_path):
    p = tmp_path / "r.nft"
    p.write_text(compile_config(cfg()).script)
    r = subprocess.run(["nft", "-c", "-f", str(p)], capture_output=True, text=True)
    # nft 1.0.2 (Ubuntu 22.04) exits 1 with an empty stderr for -c without CAP_NET_ADMIN
    if r.returncode != 0 and ("Operation not permitted" in r.stderr or (os.geteuid() != 0 and not r.stderr.strip())):
        pytest.skip("no CAP_NET_ADMIN")
    assert r.returncode == 0, r.stderr


def test_model_validation():
    with pytest.raises(ValueError):
        cfg(classes=[{"name": "A", "rate_mbit": 5, "ceil_mbit": 2}])
    with pytest.raises(ValueError):
        cfg(classes=[{"name": "A", "rate_mbit": 5}, {"name": "A", "rate_mbit": 5}])
    with pytest.raises(ValueError):
        cfg(classes=[{"name": "A", "rate_mbit": 5, "set_dscp": "bogus"}])


TC_CLASS = """class htb 1:1 root rate 10Mbit ceil 10Mbit burst 1600b cburst 1600b 
 Sent 3867440 bytes 2556 pkt (dropped 0, overlimits 78 requeues 0) 
 backlog 0b 0p requeues 0
 lended: 151 borrowed: 0 giants: 0
 tokens: 19781 ctokens: 19781

class htb 1:a parent 1:1 leaf a: prio 4 rate 8Mbit ceil 10Mbit burst 1600b cburst 1600b 
 Sent 3867440 bytes 2556 pkt (dropped 12, overlimits 151 requeues 0) 
 backlog 15140b 10p requeues 0
 lended: 2405 borrowed: 151 giants: 0
 tokens: 24375 ctokens: 19500

class htb 1:99 parent 1:1 leaf 99: prio 7 rate 1Mbit ceil 10Mbit burst 1600b cburst 1600b 
 Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) 
 backlog 0b 0p requeues 0
"""


def test_parse_tc_class_text():
    cl = {c["classid"]: c for c in qos.parse_tc_class_text(TC_CLASS)}
    assert set(cl) == {"1:1", "1:a", "1:99"}
    a = cl["1:a"]
    assert a["parent"] == "1:1" and a["leaf"] == "a:" and a["prio"] == 4
    assert a["rate_bits"] == 8_000_000 and a["ceil_bits"] == 10_000_000
    assert (a["bytes"], a["packets"], a["drops"], a["overlimits"]) == (3867440, 2556, 12, 151)
    assert (a["backlog_bytes"], a["backlog_packets"], a["borrowed"]) == (15140, 10, 151)
    assert cl["1:1"]["parent"] is None


def test_parse_tc_qdisc_json():
    q = qos.parse_tc_qdisc_json([{"kind": "htb", "handle": "1:", "root": True, "bytes": 5, "packets": 1,
                                  "drops": 0, "overlimits": 3, "backlog": 0, "qlen": 0,
                                  "options": {"default": "0x99"}}])
    assert q[0]["kind"] == "htb" and q[0]["root"] and q[0]["overlimits"] == 3


@needs_root
@pytest.mark.parametrize("classifier", ["flower", "u32"])
def test_the_kernel_takes_every_filter_for_both_families(classifier):
    """0.5.1 gave the IPv4 and the IPv6 networks of one class the same priority: the kernel refused it, and the whole apply with it."""
    c = FacConfig.model_validate({**DEFAULT_CONFIG, "addresses": [*DEFAULT_CONFIG["addresses"], {"name": "BOTH", "type": "network", "value": ["10.9.0.0/16", "2001:db8:9::/64"]}],
                                  "qos": {**QOS, "interface": "ens34", "classes": [{"name": "A", "rate_mbit": 5, "match_address": ["BOTH"]}, {"name": "V", "rate_mbit": 5, "match_dscp": "ef"}]}})
    plan = [" ".join(x) for x in services.tc_plan(c, None if classifier == "flower" else POOR)["commands"]]
    script = "\n".join(["set -e", "ip link add ens34 type dummy", "ip link set ens34 up", *plan])
    r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    v6 = [x for x in plan if "protocol ipv6" in x]
    assert len(v6) == 3 and all(classifier in x for x in v6), v6      # to the network, from the network, the DSCP value

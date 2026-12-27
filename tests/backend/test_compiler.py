import os
import shutil
import subprocess

import pytest

from fac.compiler import services
from fac.compiler.nft import compile_config
from fac.defaults import DEFAULT_CONFIG, default_config
from fac.models import FacConfig


def cfg_with(**over):
    d = {**DEFAULT_CONFIG, **over}
    return FacConfig.model_validate(d)


def test_structure_and_atomic_replace():
    s = compile_config(default_config()).script
    assert s.splitlines()[2:4] == ["table inet fac", "delete table inet fac"]
    for ch in ("chain input", "chain forward", "chain output", "chain prerouting", "chain postrouting"):
        assert ch in s


def test_policy_rules_and_order():
    r = compile_config(default_config())
    pol = [x for x in r.rules if x.kind == "pol"]
    ids = [x.ref for x in pol]
    assert ids == sorted(ids, key=[10, 20, 30, 90].index)  # first-match order preserved
    lan = 'iifname "ens34" oifname "ens33" ip saddr 192.168.10.0/24 '
    assert [x.text for x in pol if x.ref == 10] == [f'{lan}{what} counter accept comment "fac:pol:10"'      # these and nothing wider
                                                    for what in ("tcp dport { 80, 443, 53 }", "udp dport 53", "meta l4proto icmp")]
    drop = [x for x in pol if x.ref == 90][0].text
    assert drop.startswith('iifname "ens35" oifname "ens34"') and " drop " in drop


def test_logging_is_rate_limited_and_separate():
    s = compile_config(default_config()).script
    log_lines = [l.strip() for l in s.splitlines() if "log prefix" in l]
    assert log_lines and all("limit rate" in l and " accept" not in l and " drop" not in l for l in log_lines)


def test_nat_rules():
    s = compile_config(default_config()).script
    assert 'iifname "ens33" meta l4proto tcp th dport 80 counter dnat ip to 172.16.10.10:8080' in s
    assert "masquerade" in s and "192.168.0.0/16" in s


def test_mgmt_ports_not_exposed_on_wan():
    r = compile_config(default_config())
    mg = [l for l in r.script.splitlines() if "fac:sys:mgmt" in l][0]
    assert 'iifname != "ens33"' in mg


def test_ips_marks_connection_and_queues_all_packets(monkeypatch):
    monkeypatch.setenv("FAC_NFQUEUE", "on")  # kernel capability forced (see fragments/ips.py)
    d = {**DEFAULT_CONFIG, "policies": [dict(DEFAULT_CONFIG["policies"][0], ips=True)],
         "ips": {"enabled": True, "mode": "ips"}}
    s = compile_config(FacConfig.model_validate(d)).script
    assert "ct mark set ct mark or 0x00000001 accept" in s
    assert "chain ips" in s and "priority filter + 10" in s and "queue num 0 bypass" in s


def test_ips_without_nfqueue_degrades_to_warning(monkeypatch):
    monkeypatch.setenv("FAC_NFQUEUE", "off")
    d = {**DEFAULT_CONFIG, "policies": [dict(DEFAULT_CONFIG["policies"][0], ips=True)],
         "ips": {"enabled": True, "mode": "ips"}}
    r = compile_config(FacConfig.model_validate(d))
    assert "queue num" not in r.script and "chain ips" not in r.script
    assert any("nft_queue" in w for w in r.warnings)


def test_group_and_range_and_ipv6_split():
    d = {**DEFAULT_CONFIG}
    d["addresses"] = DEFAULT_CONFIG["addresses"] + [
        {"name": "R", "type": "range", "value": ["192.168.10.5-192.168.10.9"]},
        {"name": "V6", "type": "network", "value": ["2001:db8::/64"]},
        {"name": "G", "type": "group", "value": ["R", "V6"]},
    ]
    d["policies"] = [{"id": 1, "name": "g", "src_zone": "LAN", "dst_zone": "WAN", "src": ["G"], "service": ["HTTPS"]}]
    r = compile_config(FacConfig.model_validate(d))
    texts = [x.text for x in r.rules if x.kind == "pol"]
    assert len(texts) == 2 and all("tcp dport 443" in t for t in texts), texts      # one rule for each family, none without an address
    assert "ip saddr 192.168.10.5-192.168.10.9 " in texts[0] and "ip6 saddr 2001:db8::/64 " in texts[1]


def test_disabled_policy_skipped():
    d = {**DEFAULT_CONFIG, "policies": [dict(p, enabled=False) for p in DEFAULT_CONFIG["policies"]]}
    r = compile_config(FacConfig.model_validate(d))
    assert not [x for x in r.rules if x.kind == "pol"]


@pytest.mark.skipif(not shutil.which("nft") or os.geteuid() != 0, reason="nft -c needs root")
def test_kernel_accepts_ruleset(tmp_path):
    p = tmp_path / "r.nft"
    p.write_text(compile_config(default_config()).script)
    r = subprocess.run(["nft", "-c", "-f", str(p)], capture_output=True, text=True)
    # nft 1.0.2 (Ubuntu 22.04) exits 1 with an empty stderr for -c without CAP_NET_ADMIN
    if r.returncode != 0 and ("Operation not permitted" in r.stderr or (os.geteuid() != 0 and not r.stderr.strip())):
        pytest.skip("no CAP_NET_ADMIN")
    assert r.returncode == 0, r.stderr


def test_service_generators():
    d = {**DEFAULT_CONFIG,
         "qos": {"enabled": True, "interface": "ens33", "bandwidth_mbit": 100,
                 "classes": [{"name": "Web", "rate_mbit": 50, "match_service": ["HTTPS"]}]},
         "dns_filter": {"enabled": True, "blocked_domains": ["Ads.Example.com."]}}
    cfg = FacConfig.model_validate(d)
    tc = [" ".join(c) for c in services.tc_commands(cfg)]
    assert [c for c in tc if " htb default " in c] == ["tc qdisc add dev ens33 root handle 1: htb default 99"]
    assert [c.split("flower ")[1] for c in tc if "flower" in c] == ["ip_proto tcp dst_port 443 classid 1:a", "ip_proto tcp src_port 443 classid 1:a"] * 2  # IPv4, IPv6
    conf = services.dnsmasq_conf(cfg)
    assert "address=/ads.example.com/" in conf and "interface=ens34" in conf
    assert "[Interface]" in services.wireguard_conf(cfg)

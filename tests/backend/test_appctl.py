"""Application control: catalogue, nft fragment, dnsmasq nftset lines, Suricata
app rules, visibility classification, nDPI CSV parsing (no root needed
except the kernel dry-run test)."""
import json
import os
import subprocess

import pytest

from conftest import NETNS
from fac.compiler.nft import compile_config
from fac.defaults import DEFAULT_CONFIG
from fac.engine import appctl, lab, lab_agent, suricata
from fac.models import FacConfig

NDPI_CSV = ("#flow_id,protocol,first_seen,last_seen,duration,src_ip,src_port,dst_ip,dst_port,ndpi_proto_num,ndpi_proto,"
            "server_name_sni,c_to_s_pkts,c_to_s_bytes,c_to_s_goodput_bytes,s_to_c_pkts,s_to_c_bytes\n"
            "0,6,1.0,1.0,0.0,192.168.10.10,45292,203.0.113.62,443,91.0,TLS,video.streamcat.example,5,379,41,5,378\n"
            "1,6,1.0,1.0,0.0,192.168.10.10,45293,203.0.113.60,80,7.124,HTTP.YouTube,www.youtube.com,5,1000,41,5,2000\n"
            "2,17,1.0,1.0,0.0,192.168.10.11,5353,203.0.113.50,53,5,DNS,,1,80,0,1,120\n")


def cfg(app_control=None, **over):
    return FacConfig.model_validate({**DEFAULT_CONFIG, "app_control": app_control or {}, **over})


def test_catalog_is_consistent_and_covers_categories():
    apps = appctl.catalog()
    assert 25 <= len(apps) <= 60
    assert appctl.validate_catalog(apps) == []
    cats = {a["category"] for a in apps}
    for c in ("web", "video", "messenger", "p2p", "social", "gaming", "remote-access", "vpn-proxy", "update", "ads",
              "malware"):
        assert c in cats


def test_catalog_matches_practice_lab_sites():
    cl = appctl.Classifier()
    for ip, site in lab.SITES.items():
        app = cl.by_name(site["name"])
        assert app, site
        assert ip in cl.apps[app]["ips"], (ip, app)
        assert cl.by_ip(ip) == app
    for name in lab_agent.ZONE:
        assert cl.by_name(name), name  # every lab DNS name maps to an app


def test_classifier():
    cl = appctl.Classifier()
    assert cl.by_name("rr3---sn-x.googlevideo.com") == "youtube"
    assert cl.by_name("YOUTUBE.COM.") == "youtube"
    assert cl.by_name("notyoutube.com") is None
    assert cl.by_port("udp", 6890) is None and cl.by_port("tcp", 6881) == "bittorrent"
    assert cl.by_port("tcp", 3389) == "rdp"
    assert cl.flow("tcp", "8.8.8.8", 443, name="cdn.streamcat.example") == "streamcat"
    assert appctl.service_name("tcp", 443) == "https" and appctl.service_name("udp", 9999) == "udp/9999"


def test_custom_apps_merge_and_validation():
    c = cfg({"enabled": True, "custom_apps": [{"id": "intranet", "domains": ["*.Corp.Example"], "tcp_ports": ["8443"]}],
             "rules": [{"app": "intranet", "action": "block"}]})
    idx = appctl.app_index(c)
    assert idx["intranet"]["domains"] == ["corp.example"] and idx["intranet"]["custom"]
    assert appctl.validate_catalog(list(idx.values())) == []
    with pytest.raises(ValueError):
        cfg({"custom_apps": [{"id": "Bad-Id"}]})
    with pytest.raises(ValueError):
        cfg({"rules": [{"app": "x y"}]})


def test_dnsmasq_nftset_lines():
    c = cfg({"enabled": True, "rules": [{"app": "streamcat"}, {"app": "youtube", "action": "monitor"},
                                        {"app": "ssh", "action": "block"}]})
    lines = appctl.dnsmasq_nftset_lines(c)
    assert "nftset=/streamcat.example/4#inet#fac#app_streamcat_4,6#inet#fac#app_streamcat_6" in lines
    assert any(l.startswith("nftset=/youtube.com/googlevideo.com/") for l in lines)
    assert not any("ssh" in l for l in lines)  # no domains
    assert appctl.blocked_domains(c) == ["streamcat.example"]
    assert appctl.dnsmasq_nftset_lines(cfg({"enabled": False, "rules": [{"app": "streamcat"}]})) == []
    assert appctl.dnsmasq_nftset_lines(cfg({"enabled": True, "dns_learning": False, "rules": [{"app": "streamcat"}]})) == []


def test_suricata_app_rules_are_valid_and_unique():
    c = cfg({"enabled": True, "rules": [{"app": a["id"], "action": "block" if i % 2 else "monitor"}
                                        for i, a in enumerate(appctl.catalog())]})
    rules = [suricata.parse_rule(l) for l in appctl.suricata_rules(c)]
    assert all(rules)
    sids = [r["sid"] for r in rules]
    assert len(sids) == len(set(sids)) and min(sids) >= appctl.SID_BASE
    st = {r["metadata"]["fac_app"]: r for r in rules}
    assert st["streamcat"]["metadata"].get("fac_action") is None  # index 2 -> monitor
    assert any(r["metadata"].get("fac_action") == "block" for r in rules)
    assert all(r["classtype"] == "fac-app" for r in rules)


def test_fragment_rules_and_verdicts(monkeypatch):
    from fac.compiler.fragments import appctl as frag
    schedule = frag._schedule
    monkeypatch.setattr(frag, "_schedule", lambda r: schedule(r, 0))  # the result depends on the machine's time zone
    c = cfg({"enabled": True, "block_quic": True, "rules": [
        {"app": "youtube", "action": "allow", "src": ["LAN_NET"]},
        {"app": "streamcat", "action": "block"},
        {"app": "meowtalk", "action": "monitor", "src_zone": "LAN"},
        {"app": "bittorrent", "action": "block", "schedule": {"days": ["sat", "sun"], "start": "09:00", "end": "18:00"}},
        {"app": "ghost", "action": "block"}]})
    r = compile_config(c)
    s = r.script
    assert 'jump app_control comment "fac:app:jump"' in s
    assert "set app_streamcat_s4 { type ipv4_addr; flags interval; elements = { 203.0.113.62 } }" in s
    assert "set app_streamcat_4 { type ipv4_addr; flags timeout; timeout 3600s; }" in s
    body = s.split("chain app_control {")[1]
    assert body.index("fac:app:quic") < body.index("fac:app:youtube") < body.index("fac:app:streamcat")
    assert 'ip saddr 192.168.10.0/24 ip daddr @app_youtube_4 counter return comment "fac:app:youtube"' in body
    assert 'ip daddr @app_streamcat_s4 counter reject with icmpx admin-prohibited comment "fac:app:streamcat"' in body
    assert 'iifname "ens34" ip daddr @app_meowtalk_s4 counter comment "fac:app:meowtalk"' in body
    assert 'meta day { "Saturday", "Sunday" } meta hour "09:00:00"-"17:59:59" tcp dport 6881-6889 counter reject' in body
    assert any("ghost" in w for w in r.warnings)
    assert "app_control" not in compile_config(cfg({"enabled": False, "rules": [{"app": "streamcat"}]})).script


@pytest.mark.skipif(not NETNS, reason="needs root + nft")
def test_fragment_passes_kernel_dry_run(tmp_path):
    c = cfg({"enabled": True, "block_quic": True, "custom_apps": [{"id": "v6app", "ips": ["2001:db8::/64"],
                                                                    "domains": ["v6.example"]}],
             "rules": [{"app": a["id"], "action": "block"} for a in appctl.catalog()] +
                      [{"app": "v6app", "src": ["LAN_NET", "10.9.0.0/16"],
                        "schedule": {"days": ["mon"], "start": "22:00", "end": "06:00"}}]})
    p = tmp_path / "r.nft"
    p.write_text(compile_config(c).script)
    ns = "fac-appctl-dry"
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        r = subprocess.run(["ip", "netns", "exec", ns, "nft", "-c", "-f", str(p)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
    finally:
        subprocess.run(["ip", "netns", "del", ns])


def _when(days, start, end, offset_min=0):
    from fac.compiler.fragments.appctl import _schedule
    c = cfg({"enabled": True, "rules": [{"app": "streamcat", "action": "block", "schedule": {"days": days, "start": start, "end": end}}]})
    return [x.strip() for x in _schedule(c.app_control.rules[0], offset_min)]


def test_schedule_names_the_utc_day_of_each_part():
    assert _when(["fri"], "22:00", "06:00") == ['meta day "Friday" meta hour "22:00:00"-"23:59:59"', 'meta day "Saturday" meta hour "00:00:00"-"05:59:59"']
    assert _when(["sun", "mon"], "23:00", "01:00")[1] == 'meta day { "Monday", "Tuesday" } meta hour "00:00:00"-"00:59:59"'
    assert _when([], "22:00", "00:00") == ['meta hour "22:00:00"-"23:59:59"']
    assert _when([], "00:00", "23:59") == [""]
    # Seoul: Monday starts while it is still Sunday in UTC; New York: Friday evening is already Saturday in UTC
    assert _when(["mon"], "00:00", "23:59", 540) == ['meta day "Sunday" meta hour "00:00:00"-"08:59:59"', 'meta day "Monday" meta hour "09:00:00"-"23:59:59"']
    assert _when(["fri"], "22:00", "06:00", 540) == ['meta day "Friday" meta hour "22:00:00"-"05:59:59"']
    assert _when(["fri"], "18:00", "23:00", -300) == ['meta day "Friday" meta hour "18:00:00"-"18:59:59"', 'meta day "Saturday" meta hour "19:00:00"-"22:59:59"']


@pytest.mark.skipif(not NETNS, reason="needs root + nft")
@pytest.mark.parametrize("tz", ["Asia/Seoul", "UTC", "America/New_York", "Asia/Kolkata", "Pacific/Kiritimati"])
def test_schedule_matches_local_time_in_the_kernel(tz):
    """The kernel agrees with the local wall clock and weekday, also in zones far from UTC."""
    from datetime import datetime, timedelta
    from zoneinfo import ZoneInfo
    now = datetime.now(ZoneInfo(tz))
    off = int(now.utcoffset().total_seconds() // 60)
    at = lambda m: (now + timedelta(minutes=m)).strftime("%H:%M")  # noqa: E731
    names = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
    on = lambda m: [names[(now + timedelta(minutes=m)).weekday()]]  # noqa: E731
    other = lambda m: [d for d in names if d not in on(m)]  # noqa: E731
    # name: days, window; "y_" must match now, "n_" must not. A window belongs to the day on which it starts.
    cases = {"y_long": ([], at(-600), at(10)), "n_rest": ([], at(10), at(-10)), "y_now": ([], at(-10), at(10)), "n_later": ([], at(120), at(240)),
             "y_day": (on(-10), at(-10), at(10)), "n_otherday": (other(-10), at(-10), at(10)),
             "y_daylong": (on(-600), at(-600), at(10)), "n_daylong": (other(-600), at(-600), at(10)),
             "y_allday": (on(0), "00:00", "23:59"), "n_allday": (other(0), "00:00", "23:59")}
    script = "table inet t {\n chain o {\n type filter hook output priority 0;\n" + "".join(
        f'{w} counter comment "{n}"\n' for n, c in cases.items() for w in _when(*c, off)) + "}\n}\n"
    ns = "fac-sched"
    subprocess.run(["ip", "netns", "add", ns], check=True)
    try:
        run = lambda *a, **k: subprocess.run(["ip", "netns", "exec", ns, *a], capture_output=True, text=True, check=True,  # noqa: E731
                                             env={**os.environ, "TZ": tz}, **k).stdout
        run("ip", "link", "set", "lo", "up")
        run("nft", "-f", "-", input=script)
        run("ping", "-c1", "127.0.0.1")
        hits = dict.fromkeys(cases, 0)
        for x in json.loads(run("nft", "-j", "list", "table", "inet", "t"))["nftables"]:
            if "rule" in x:
                hits[x["rule"]["comment"]] += next(e["counter"]["packets"] for e in x["rule"]["expr"] if "counter" in e)
        wrong = [n for n, v in hits.items() if bool(v) != n.startswith("y_")]
        assert not wrong, (tz, now.isoformat(), wrong, script)
    finally:
        subprocess.run(["ip", "netns", "del", ns])


def test_simulator_names_what_it_does_not_evaluate():
    from fac.engine.simulator import not_evaluated
    assert not_evaluated(cfg({"enabled": False})) == []
    assert not_evaluated(cfg({"enabled": True, "rules": [{"app": "streamcat", "action": "block"}]})) == ["app_control"]


def test_app_stats_from_events_attributes_flows():
    evs = [
        {"type": "tls", "flow_id": 1, "sni": "video.streamcat.example", "src": "192.168.10.10"},
        {"type": "flow", "flow_id": 1, "proto": "tcp", "dst": "203.0.113.62", "dport": 443, "bytes": 5000, "packets": 9,
         "src": "192.168.10.10"},
        {"type": "flow", "flow_id": 2, "proto": "tcp", "dst": "203.0.113.63", "dport": 80, "bytes": 700, "packets": 4},
        {"type": "flow", "flow_id": 3, "proto": "udp", "dst": "8.8.8.8", "dport": 53, "bytes": 90, "packets": 2,
         "app_proto": "dns"},
        {"type": "dns", "rrname": "www.youtube.com", "src": "192.168.10.11"},
        {"type": "alert", "app_id": "streamcat"},
    ]
    st = appctl.app_stats_from_events(evs, cfg({"enabled": True, "rules": [{"app": "streamcat"}]}))
    by = {a["app"]: a for a in st["apps"]}
    assert by["streamcat"]["bytes"] == 5000 and by["streamcat"]["hits"] == 2 and by["streamcat"]["action"] == "block"
    assert by["meowtalk"]["bytes"] == 700  # by address
    assert by["unknown:dns"]["flows"] == 1
    assert by["youtube"]["hits"] == 1 and by["youtube"]["bytes"] == 0
    assert st["apps"][0]["app"] == "streamcat"
    assert {c["category"] for c in st["categories"]} >= {"video", "messenger"}


def test_conntrack_app_stats():
    sess = [{"proto": "tcp", "orig": {"src": "192.168.10.10", "dst": "203.0.113.64", "dport": "443"}, "bytes": 900,
             "packets": 3},
            {"proto": "tcp", "orig": {"src": "192.168.10.10", "dst": "1.1.1.1", "dport": "6881"}, "bytes": 100,
             "packets": 1},
            {"proto": "tcp", "orig": {"src": "192.168.10.12", "dst": "1.1.1.1", "dport": "443"}, "bytes": 50,
             "packets": 1}]
    st = appctl.conntrack_app_stats(sess)
    by = {a["app"]: a for a in st["apps"]}
    assert by["p2pshare"]["bytes"] == 900 and by["unknown:https"]["sessions"] == 1
    assert by["bittorrent"]["bytes"] == 100 and st["source"] == "conntrack"


def test_parse_ndpi_csv():
    r = appctl.parse_ndpi_csv(NDPI_CSV)
    assert r["flows"] == 3
    by = {p["protocol"]: p for p in r["protocols"]}
    assert by["HTTP.YouTube"]["bytes"] == 3000 and by["TLS"]["hosts"] == ["video.streamcat.example"]
    assert r["protocols"][0]["protocol"] == "HTTP.YouTube"

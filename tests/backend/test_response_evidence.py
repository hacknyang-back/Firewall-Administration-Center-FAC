"""Active response acts on what the firewall itself saw (conntrack, its own DNS answers), not on what a packet claims."""
import json

import pytest

from fac.compiler.nft import compile_config
from fac.defaults import DEFAULT_CONFIG
from fac.engine import appctl, ids, suricata
from fac.models import FacConfig

CLIENT, SERVER = "192.168.10.10", "203.0.113.66"


def cfg_with(**over):
    return FacConfig.model_validate({**DEFAULT_CONFIG, **over})


def alert(sid=9000003, src="203.0.113.50", dst="172.16.10.10", sport=40000, dport=80, proto="TCP", app_proto="http",
          source=None, target=None, severity=1, meta=None, **extra):
    a = {"signature_id": sid, "signature": f"rule {sid}", "severity": severity, "category": "c", "metadata": meta or {}}
    if source:
        a |= {"source": {"ip": source}, "target": {"ip": target}}
    return ids.parse_event({"timestamp": "2026-12-23T08:00:00.000000+0000", "event_type": "alert", "src_ip": src, "dest_ip": dst,
                            "src_port": sport, "dest_port": dport, "proto": proto, "app_proto": app_proto, "alert": a, **extra})


class Seen:
    """Evidence stand-in: the connections both sides took part in, and the names FAC's resolver answered."""

    def __init__(self, *conns, dns=()):
        self.conns, self.dns = conns, set(dns)

    def connection(self, a):
        for c in self.conns:
            if {a["src"], a["dst"]} == {c["client"], c["server"]}:
                return c
        return None

    def resolved(self, name, ip):
        return (name, ip) in self.dns


def conn(client, server, port=443, proto="tcp"):
    return {"client": client, "server": server, "proto": proto, "port": port}


BLOCK = {"fac_action": ["block"]}
NAME_RULE = {"fac_action": ["block"], "fac_match": ["name"]}
IDS_ON = {"ips": {"enabled": True}}


def c2(host="c2.badcat.example", **kw):
    return alert(9000011, CLIENT, SERVER, dport=443, app_proto="tls", source=SERVER, target=CLIENT, meta=NAME_RULE, tls={"sni": host}, **kw)


# ------------------------------------------------------------------ who may be quarantined

def test_an_attacker_is_quarantined_only_after_a_two_way_connection():
    a = alert(meta=BLOCK, source="203.0.113.50", target="172.16.10.10")
    cfg = cfg_with(**IDS_ON)
    assert ids.decide_block(a, cfg, []) is None
    assert ids.decide_block(a, cfg, [], Seen()) is None
    d = ids.decide_block(a, cfg, [], Seen(conn("203.0.113.50", "172.16.10.10", 80)))
    assert d["ip"] == "203.0.113.50" and d["set"] == "fac_block4" and d["reason"] == "rule-metadata" and d["conn"] is None


@pytest.mark.parametrize("ar", [{"severity_threshold": 1}, {"categories": ["c"]}])
def test_udp_and_dns_alerts_never_quarantine_by_severity_or_category(ar):
    cfg = cfg_with(ips={"enabled": True, "active_response": ar})
    udp = alert(1, CLIENT, SERVER, dport=9999, proto="UDP", app_proto=None)
    assert ids.decide_block(udp, cfg, [], Seen(conn(CLIENT, SERVER, 9999, "udp"))) is None
    q = alert(9000010, CLIENT, "203.0.113.50", dport=53, proto="UDP", app_proto="dns", source="203.0.113.50", target=CLIENT)
    assert ids.decide_block(q, cfg, [], Seen(conn(CLIENT, "203.0.113.50", 53, "udp"))) is None


def test_a_sid_chosen_by_the_administrator_may_block_on_connection_attempts():
    scan = alert(9000021, "198.51.100.7", "192.168.10.5", app_proto=None)
    assert ids.decide_block(scan, cfg_with(**IDS_ON), []) is None
    chosen = cfg_with(ips={"enabled": True, "active_response": {"sids": [9000021]}})
    assert ids.decide_block(scan, chosen, [])["ip"] == "198.51.100.7"
    # a rule about content still needs the connection the content came from
    http = alert(9000003, "198.51.100.7", "192.168.10.5")
    assert ids.decide_block(http, cfg_with(ips={"enabled": True, "active_response": {"sids": [9000003]}}), []) is None


# ------------------------------------------------------------------ servers named by a client

def test_a_name_sent_by_the_client_cuts_only_its_own_connection():
    d = ids.decide_block(c2(), cfg_with(**IDS_ON), [], Seen(conn(CLIENT, SERVER)))
    assert d["set"] == "fac_cut4" and d["ip"] == SERVER and d["conn"] == conn(CLIENT, SERVER)


def test_a_server_is_quarantined_when_the_resolver_of_fac_gave_that_name_its_address():
    d = ids.decide_block(c2(), cfg_with(**IDS_ON), [], Seen(conn(CLIENT, SERVER), dns=[("c2.badcat.example", SERVER)]))
    assert d["set"] == "fac_block4" and d["ip"] == SERVER and d["conn"] is None


def test_content_returned_by_a_server_does_not_quarantine_the_server():
    cfg = cfg_with(ips={"enabled": True, "active_response": {"severity_threshold": 1}})
    a = alert(9000013, SERVER, CLIENT, sport=80, dport=40000, source=SERVER, target=CLIENT, http={"hostname": "files.example"})
    d = ids.decide_block(a, cfg, [], Seen(conn(CLIENT, SERVER, 80), dns=[("files.example", SERVER)]))
    assert d["set"] == "fac_cut4" and d["conn"]["client"] == CLIENT


def test_never_block_and_protected_addresses_hold_for_cut_connections_too():
    seen = Seen(conn(CLIENT, SERVER))
    assert ids.decide_block(c2(), cfg_with(**IDS_ON), [SERVER], seen) is None
    for never in (SERVER, CLIENT):
        cfg = cfg_with(ips={"enabled": True, "active_response": {"never_block": [never + "/32"]}})
        assert ids.decide_block(c2(), cfg, [], seen) is None


# ------------------------------------------------------------------ application control

def app_cfg(*rules, **ac):
    return cfg_with(app_control={"enabled": True, "rules": list(rules), **ac})


def app_alert(app="youtube", sni="www.youtube.com", sport=40000, dport=443, **kw):
    return alert(9200000, CLIENT, SERVER, sport=sport, dport=dport, app_proto=kw.pop("app_proto", "tls"), source=SERVER, target=CLIENT,
                 severity=3, meta={"fac_app": [app], "fac_action": ["block"]}, tls={"sni": sni}, **kw)


def test_app_control_learns_a_server_only_from_a_confirmed_name():
    cfg = app_cfg({"app": "youtube", "action": "block"})
    assert ids.decide_block(app_alert(), cfg, []) is None
    d = ids.decide_block(app_alert(), cfg, [], Seen(conn(CLIENT, SERVER)))
    assert d["set"] == "app_youtube_c4" and d["conn"] == conn(CLIENT, SERVER) and d["app"] == "youtube"
    d = ids.decide_block(app_alert(), cfg, [], Seen(conn(CLIENT, SERVER), dns=[("www.youtube.com", SERVER)]))
    assert d["set"] == "app_youtube_4" and d["ip"] == SERVER and d["conn"] is None


def test_a_protocol_alert_never_blocks_the_whole_server():
    cfg = app_cfg({"app": "ssh", "action": "block"})
    a = alert(9200709, SERVER, CLIENT, sport=2222, dport=40000, app_proto="ssh", source=SERVER, target=CLIENT, meta={"fac_app": ["ssh"], "fac_action": ["block"]})
    d = ids.decide_block(a, cfg, [], Seen(conn(CLIENT, SERVER, 2222)))
    assert d["set"] == "app_ssh_c4" and d["conn"]["port"] == 2222


def test_port_53_as_source_or_destination_is_not_a_way_around_app_control():
    cfg = app_cfg({"app": "youtube", "action": "block"})
    for sport, dport in ((53, 443), (40000, 53)):
        assert ids.decide_block(app_alert(sport=sport, dport=dport), cfg, [], Seen(conn(CLIENT, SERVER, dport)))
    assert ids.decide_block(app_alert(app_proto="dns", dport=53), cfg, [], Seen(conn(CLIENT, SERVER, 53))) is None


def test_a_block_rule_counts_even_when_an_allow_rule_for_the_same_app_comes_first():
    cfg = app_cfg({"app": "youtube", "action": "allow", "src": ["10.0.0.5"]}, {"app": "youtube", "action": "block"})
    assert appctl.app_action(cfg, "youtube") == "block"
    assert all("fac_action block" in r for r in appctl.suricata_rules(cfg) if "DNS query" not in r)
    chain = compile_config(cfg).script.split("chain app_control {")[1]
    # the learned connections stay subject to the order of the rules: the allowed address returns before the block
    lines = [l for l in chain.splitlines() if "@app_youtube_c4" in l]
    assert "10.0.0.5" in lines[0] and "return" in lines[0] and "reject" in lines[1]


def test_every_domain_of_an_app_gets_rules_and_the_first_sids_stay():
    cfg = app_cfg({"app": "youtube", "action": "block"})
    app = appctl.app_index(cfg)["youtube"]
    assert len(app["domains"]) > 3
    rules = [suricata.parse_rule(l) for l in appctl.suricata_rules(cfg)]
    for d in app["domains"]:
        assert {r["proto"] for r in rules if r["msg"].endswith(" " + d)} == {"tls", "http", "dns"}
    sids = [r["sid"] for r in rules]
    assert len(set(sids)) == len(sids) and sids[0] == 9_200_000 + app["num"] * 10
    assert all(appctl.sid_app_num(s) == app["num"] for s in sids)


def test_protocol_rules_wait_for_the_answer_of_the_server_and_fire_once_per_connection():
    rule = next(l for l in appctl.suricata_rules(app_cfg({"app": "ssh", "action": "block"})) if "app-layer-protocol" in l)
    assert "flow:to_client" in rule and "threshold" not in rule and "flowbits:isnotset,fac_ssh" in rule


# ------------------------------------------------------------------ numbers of custom apps

def custom(*ids_, disabled=(), nums=None):
    apps = [{"id": i, "domains": [f"{i}.example"], **({"num": nums[i]} if nums else {})} for i in ids_]
    return cfg_with(ips={"disabled_sids": list(disabled)}, app_control={"enabled": True, "custom_apps": apps, "rules": [{"app": i} for i in ids_]})


def test_custom_apps_keep_their_number_when_another_one_is_deleted():
    c = custom("aaa", "bbb")
    nums = {a.id: a.num for a in c.app_control.custom_apps}
    assert nums == {"aaa": 900, "bbb": 901}  # the numbers earlier releases gave by position
    d = c.model_dump()
    d["app_control"]["custom_apps"] = d["app_control"]["custom_apps"][1:]
    d["app_control"]["rules"] = [{"app": "bbb"}]
    assert FacConfig.model_validate(d).app_control.custom_apps[0].num == 901


def test_disabled_rules_of_a_deleted_app_are_forgotten_and_never_passed_on():
    sid = 9_200_000 + 9000
    c = custom("aaa", disabled=[sid, 2_000_001])
    d = c.model_dump()
    # deleted and replaced in one save: the new app does not take over the number that has a disabled rule
    d["app_control"].update(custom_apps=[{"id": "ccc", "domains": ["ccc.example"]}, {"id": "bbb", "num": 950, "domains": ["bbb.example"]}], rules=[])
    n = FacConfig.model_validate(d)
    assert n.app_control.custom_apps[0].num == 901 and n.ips.disabled_sids == [2_000_001]


# ------------------------------------------------------------------ local rules

def local_rules():
    return {r["sid"]: (r, l) for l in suricata.LOCAL_RULES.read_text().splitlines() if (r := suricata.parse_rule(l))}


def test_web_attack_rules_look_only_at_requests_to_our_servers():
    for sid, (_, line) in local_rules().items():
        if 9000001 <= sid <= 9000006:
            assert line.startswith("alert http $EXTERNAL_NET any -> $HOME_NET any "), sid


def test_the_port_scan_rule_only_reports():
    assert "fac_action" not in local_rules()[9000021][0]["metadata"]


# ------------------------------------------------------------------ evidence from conntrack and the resolver

CT = """\
ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.10.10 dst=203.0.113.66 sport=40000 dport=443 src=203.0.113.66 dst=203.0.113.1 sport=443 dport=61000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 118 TIME_WAIT src=203.0.113.50 dst=203.0.113.1 sport=5000 dport=80 src=172.16.10.10 dst=203.0.113.50 sport=8080 dport=5000 [ASSURED] mark=0 use=1
ipv4     2 tcp      6 59 SYN_RECV src=192.168.10.77 dst=203.0.113.60 sport=4000 dport=22 src=203.0.113.60 dst=203.0.113.1 sport=22 dport=4000 mark=0 use=1
ipv4     2 udp      17 29 src=192.168.10.10 dst=203.0.113.61 sport=6881 dport=6881 [UNREPLIED] src=203.0.113.61 dst=203.0.113.1 sport=6881 dport=6881 mark=0 use=1
ipv6     10 tcp      6 100 ESTABLISHED src=2001:db8::1 dst=2001:db8:0:1::5 sport=1 dport=443 src=2001:db8:0:1::5 dst=2001:db8::1 sport=443 dport=1 [ASSURED] mark=0 use=1
"""


def test_evidence_matches_an_alert_to_the_real_ends_of_its_connection(monkeypatch, tmp_path):
    from fac.engine import system
    monkeypatch.setattr(system, "get_sessions", lambda ns, limit: {"sessions": system.parse_conntrack(CT)})
    ev = ids.Evidence(tmp_path, "lab")
    assert ev.connection(alert(1, CLIENT, SERVER, dport=443)) == conn(CLIENT, SERVER)
    assert ev.connection(alert(1, SERVER, CLIENT, sport=443, dport=40000)) == conn(CLIENT, SERVER)  # an alert on the answer
    assert ev.connection(alert(1, "203.0.113.50", "172.16.10.10", sport=5000, dport=8080)) == conn("203.0.113.50", "172.16.10.10", 8080)
    assert ev.connection(alert(1, "192.168.10.77", "203.0.113.60", sport=4000, dport=22)) is None      # never finished
    assert ev.connection(alert(1, CLIENT, "203.0.113.61", sport=6881, dport=6881, proto="UDP")) is None  # never answered
    long = alert(1, "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:0db8:0000:0001:0000:0000:0000:0005", sport=1, dport=443)
    assert ev.connection(long)["client"] == "2001:db8::1"


def test_evidence_reads_the_answers_of_the_own_resolver(tmp_path):
    from fac.engine import dnsfilter
    log = dnsfilter.target_dir("lab", tmp_path) / "dnsmasq.log"
    log.write_text("\n".join([
        "Dec 23 08:00:00 dnsmasq[12]: 5 192.168.10.10/5353 query[A] c2.badcat.example from 192.168.10.10",
        "Dec 23 08:00:00 dnsmasq[12]: 5 192.168.10.10/5353 forwarded c2.badcat.example to 1.1.1.1",
        "Dec 23 08:00:00 dnsmasq[12]: 5 192.168.10.10/5353 reply c2.badcat.example is <CNAME>",
        "Dec 23 08:00:00 dnsmasq[12]: 5 192.168.10.10/5353 reply edge.example is 203.0.113.66",
        "Dec 23 08:00:00 dnsmasq[12]: 6 192.168.10.10/5354 query[A] x is 203.0.113.60 from 192.168.10.10",
        "Dec 23 08:00:00 dnsmasq[12]: 6 192.168.10.10/5354 reply x is 203.0.113.60 is NXDOMAIN"]) + "\n")
    ev = ids.Evidence(tmp_path, "lab")
    assert ev.resolved("C2.badcat.example", SERVER)
    assert not ev.resolved("c2.badcat.example", "203.0.113.60") and not ev.resolved("x", "203.0.113.60")


# ------------------------------------------------------------------ the monitor

class Nft:
    """nft stand-in that keeps the sets the commands describe."""

    def __init__(self, *names):
        self.sets = {n: {} for n in names}
        self.calls = []

    def __call__(self, argv, ns=None, input=None, timeout=15, record=True):
        from fac.engine.runner import CmdResult
        self.calls.append(list(argv))
        rc, out = 0, ""
        if argv[:3] == ["nft", "-j", "list"]:
            def val(e):
                p = e.split(" . ")
                return {"concat": [int(x) if x.isdigit() else x for x in p]} if len(p) > 1 else e
            out = json.dumps({"nftables": [{"set": {"table": "fac", "name": n, "elem": [{"elem": {"val": val(e)}} for e in els]}} for n, els in self.sets.items()]})
        elif argv[0] == "nft" and "element" in " ".join(argv) + (input or ""):
            for line in (input.splitlines() if input else [" ".join(argv[1:])]):
                verb, _, _, _, name, _, rest = line.split(" ", 6)
                if name not in self.sets:
                    return CmdResult(list(argv), 1, "", "Error: No such file or directory", 0, 0)
                for el in rest.rstrip(" }").split(", "):
                    k = el.split(" timeout ")[0]
                    self.sets[name].pop(k, None) if verb == "delete" else self.sets[name].__setitem__(k, el)
        return CmdResult(list(argv), rc, out, "", 0, 0)


def eve(path, *events):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a") as f:
        f.writelines(json.dumps(e) + "\n" for e in events)


def raw(src, dst="172.16.10.10", sid=9000001, **kw):
    return {"timestamp": "2026-12-23T08:00:00.000000+0000", "event_type": "alert", "src_ip": src, "dest_ip": dst, "src_port": 1, "dest_port": 80,
            "proto": "TCP", "app_proto": "http", "alert": {"signature_id": sid, "signature": "x", "severity": 1, "category": "c", "metadata": BLOCK}, **kw}


@pytest.fixture
def monitor(tmp_path, monkeypatch):
    nft = Nft("fac_block4", "fac_block6", "fac_cut4", "fac_cut6")
    monkeypatch.setattr(ids.runner, "run", nft)
    monkeypatch.setattr(ids.Evidence, "connection", lambda self, a: conn(a["src"], a["dst"], a["dport"]))
    cfg = cfg_with(**IDS_ON)
    m = ids.EveMonitor(tmp_path, "lab", cfg_provider=lambda: cfg)
    m._protected_cache = (9e18, [])
    return m, nft


def test_alerts_are_not_consumed_before_the_configuration_is_known(monitor, tmp_path):
    m, nft = monitor
    provider, m.cfg_provider = m.cfg_provider, None
    eve(m.path, raw("203.0.113.50"))
    assert m.poll()["lines"] == 0
    m.cfg_provider = provider
    assert [b["ip"] for b in m.poll()["blocks"]] == ["203.0.113.50"]


def test_one_poll_writes_its_blocks_once_and_repeated_ipv6_alerts_do_not_block_again(monitor, monkeypatch):
    m, nft = monitor
    saves = []
    save = m.blocks._save
    monkeypatch.setattr(m.blocks, "_save", lambda t, st: saves.append(1) or save(t, st))
    eve(m.path, *[raw(f"203.0.113.{i}") for i in range(1, 60)], *[raw("2001:0db8:0000:0000:0000:0000:0000:0007", "2001:0db8:0000:0000:0000:0000:0000:0001")] * 3)
    r = m.poll()
    assert len(r["blocks"]) == 60 and len(saves) == 1 and set(nft.sets["fac_block6"]) == {"2001:db8::7"}
    eve(m.path, raw("2001:0db8:0000:0000:0000:0000:0000:0007", "2001:0db8:0000:0000:0000:0000:0000:0001"))
    assert m.poll()["blocks"] == []


def test_automatic_blocks_are_bounded_and_manual_ones_are_kept(monitor, monkeypatch):
    m, nft = monitor
    monkeypatch.setattr(ids, "MAX_AUTO_BLOCKS", 5)
    m.blocks.add("lab", "198.51.100.1", timeout=60)
    eve(m.path, *[raw(f"203.0.113.{i}") for i in range(1, 9)])
    m.poll()
    ips = {e["ip"] for e in m.blocks.list("lab")["active"]}
    assert ips == {"198.51.100.1"} | {f"203.0.113.{i}" for i in range(4, 9)} == set(nft.sets["fac_block4"])


def test_ipv6_gateways_are_protected(tmp_path, monkeypatch):
    from fac.engine.runner import CmdResult

    def run(argv, ns=None, **kw):
        out = '[{"dst": "default", "gateway": "fe80::1"}, {"dst": "2001:db8:9::/48", "gateway": "2001:db8::fe"}]' if "-6" in argv else "[]"
        return CmdResult(list(argv), 0, out, "", 0, 0)
    monkeypatch.setattr(ids.runner, "run", run)
    assert "2001:db8::fe" in ids.EveMonitor(tmp_path, "lab")._protected(cfg_with())


# ------------------------------------------------------------------ the list of blocks and the kernel

def test_resync_makes_the_kernel_match_the_list(tmp_path, monkeypatch):
    nft = Nft("fac_block4", "fac_block6", "fac_cut4", "fac_cut6")
    monkeypatch.setattr(ids.runner, "run", nft)
    bm = ids.BlockManager(tmp_path)
    bm.add("lab", "198.51.100.1", timeout=600)
    bm.add("lab", SERVER, set_name="fac_cut4", conn=conn(CLIENT, SERVER), source="auto", timeout=600)
    nft.sets["fac_block4"] = {"198.51.100.9": ""}  # an old table came back: one block lost, one released address blocked again
    nft.sets["fac_cut4"] = {}
    r = bm.resync("lab")
    assert r["restored"] == 2 and r["failed"] == 0
    assert set(nft.sets["fac_block4"]) == {"198.51.100.1"} and set(nft.sets["fac_cut4"]) == {f"{CLIENT} . {SERVER}"}


def test_resync_releases_automatic_blocks_of_addresses_that_may_not_be_blocked(tmp_path, monkeypatch):
    monkeypatch.setattr(ids.runner, "run", Nft("fac_block4", "fac_block6"))
    bm = ids.BlockManager(tmp_path)
    bm.add("lab", "198.51.100.1", source="auto")
    bm.add("lab", "198.51.100.2", source="manual")
    bm.resync("lab", never_block=["198.51.100.0/24"])
    assert [e["ip"] for e in bm.list("lab")["active"]] == ["198.51.100.2"]


def test_removing_a_server_also_removes_the_cut_connections_to_it(tmp_path, monkeypatch):
    nft = Nft("fac_block4", "fac_cut4", "app_youtube_c4")
    monkeypatch.setattr(ids.runner, "run", nft)
    bm = ids.BlockManager(tmp_path)
    bm.add("lab", SERVER, set_name="fac_cut4", conn=conn(CLIENT, SERVER), source="auto")
    bm.add("lab", SERVER, set_name="app_youtube_c4", conn=conn(CLIENT, SERVER), source="auto", app="youtube")
    assert set(nft.sets["app_youtube_c4"]) == {f"{CLIENT} . {SERVER} . tcp . 443"}
    e = bm.list("lab")["active"]
    assert all(x["in_kernel"] and x["client"] == CLIENT for x in e)
    assert bm.remove("lab", SERVER)["ok"] and bm.list("lab")["active"] == [] and not nft.sets["fac_cut4"]


# ------------------------------------------------------------------ inside networks

def test_one_client_can_be_released_alone(tmp_path, monkeypatch):
    nft = Nft("fac_block4", "fac_cut4")
    monkeypatch.setattr(ids.runner, "run", nft)
    bm = ids.BlockManager(tmp_path)
    for client in (CLIENT, "192.168.10.77"):
        bm.add("lab", SERVER, set_name="fac_cut4", conn=conn(client, SERVER), source="auto")
    assert bm.remove("lab", SERVER, "fac_cut4", client=CLIENT)["ok"]
    assert [e["client"] for e in bm.list("lab")["active"]] == ["192.168.10.77"]
    assert set(nft.sets["fac_cut4"]) == {f"192.168.10.77 . {SERVER}"}


def test_home_net_includes_the_networks_of_the_inside_interfaces(monkeypatch):
    cfg = cfg_with(interfaces=[{"name": "ens34", "addresses": ["192.168.10.1/24", "2001:db8:10::1/64"]}, {"name": "ens33", "addresses": ["203.0.113.1/24"]}])
    hn = suricata.home_net(cfg)
    assert hn[:3] == suricata.RFC1918 and "2001:db8:10::/64" in hn and "fc00::/7" in hn
    assert not any(n.startswith("203.0.113") for n in hn)
    live = suricata.home_net(cfg_with(), links=[{"name": "ens35", "addresses": ["198.51.100.1/28", "fe80::1/64"]}, {"name": "ens33", "addresses": ["203.0.113.1/24"]}])
    assert "198.51.100.0/28" in live and not any(n.startswith(("fe80", "203.0.113")) for n in live)
    assert suricata.home_net(cfg_with(ips={"home_net": ["10.1.0.0/16"]}), links=[]) == ["10.1.0.0/16"]

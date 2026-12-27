"""Unit tests for the DNS filter: list parsing, blocklist/allowlist semantics,
dnsmasq configuration, nft enforcement fragment, query-log parsing."""
import shutil
import subprocess

import pytest

from fac.compiler import services
from fac.compiler.fragments import dns as dfrag
from fac.defaults import DEFAULT_CONFIG
from fac.engine import dnsfilter
from fac.models import FacConfig


def cfg(**d):
    return FacConfig.model_validate({**DEFAULT_CONFIG, "dns_filter": {"enabled": True, **d}})


def test_parse_list_formats():
    text = """# comment
0.0.0.0 ads.one.example
127.0.0.1 localhost
||track.two.example^
address=/three.example/
four.example  # inline
*.five.example
! adblock comment
bad_domain
"""
    doms, bad = dnsfilter.parse_list(text)
    assert doms == ["ads.one.example", "track.two.example", "three.example", "four.example", "five.example"]
    assert bad == 1


def test_bundled_categories_include_lab_names():
    cats = {c["id"]: c for c in dnsfilter.categories()}
    assert {"ads", "malware", "adult", "gambling", "social", "trackers", "doh"} <= set(cats)
    assert cats["ads"]["title_ko"] and cats["ads"]["count"] > 5
    assert "ads.tracker.example" in dnsfilter.category_domains("ads")
    assert "malware.badcat.example" in dnsfilter.category_domains("malware")
    assert dnsfilter.category_domains("../etc") == []


def test_blocklist_allowlist_and_classify(tmp_path):
    c = cfg(categories=["ads", "malware"], blocked_domains=["Video.StreamCat.example."],
            allowed_domains=["c2.badcat.example", "doubleclick.net"])
    idx, warn = dnsfilter.build_blocklist(c, tmp_path)
    assert not warn
    assert idx["ads.tracker.example"] == "ads" and idx["video.streamcat.example"] == "custom"
    assert "doubleclick.net" not in idx  # exact allow removes the entry
    allow = c.dns_filter.allowed_domains
    assert dnsfilter.classify("x.ads.tracker.example", idx, allow)["category"] == "ads"
    assert dnsfilter.classify("c2.badcat.example", idx, allow) == {"domain": "c2.badcat.example", "blocked": False,
                                                                   "allowed_by": "c2.badcat.example"}
    assert dnsfilter.classify("malware.badcat.example", idx, allow)["blocked"]
    assert not dnsfilter.classify("www.example.com", idx, allow)["blocked"]


def test_dnsmasq_conf_modes():
    c = cfg(blocked_domains=["bad.example"], allowed_domains=["ok.bad.example"], block_mode="null")
    conf = services.dnsmasq_conf(c, upstream=["203.0.113.50"])
    assert "address=/bad.example/#" in conf and "server=/ok.bad.example/#" in conf
    assert "server=203.0.113.50" in conf and "server=1.1.1.1" not in conf
    assert "interface=ens34" in conf and "interface=ens35" in conf and "bind-dynamic" in conf
    assert "log-queries=extra" in conf
    zoned = services.dnsmasq_conf(cfg(zones=["LAN"]))
    assert "interface=ens34" in zoned and "interface=ens35" not in zoned
    off = FacConfig.model_validate(DEFAULT_CONFIG)
    assert "address=" not in services.dnsmasq_conf(off)


@pytest.mark.skipif(not shutil.which("dnsmasq"), reason="dnsmasq not installed")
def test_rendered_files_pass_dnsmasq_test(tmp_path):
    c = cfg(categories=["ads", "malware", "doh"], blocked_domains=["bad.example"], allowed_domains=["x.ads.example"])
    files = dnsfilter.render(c, "lab", tmp_path)
    dnsfilter._write(files)
    assert "conf-file=" in files["conf"] and "server=203.0.113.50" in files["conf"]
    r = subprocess.run(["dnsmasq", "--test", "-C", str(files["dir"] / "dnsmasq.conf")], capture_output=True,
                       text=True)
    assert r.returncode == 0, r.stderr
    v = dnsfilter.validate(c, "lab", tmp_path)
    assert not v["errors"], v


def test_safe_search_pins(tmp_path):
    c = cfg(safe_search=True)
    files = dnsfilter.render(c, "host", tmp_path, resolve_safe=lambda n: "216.239.38.120" if "google" in n else None)
    assert "cname=www.google.com,forcesafesearch.google.com" in files["conf"]
    assert "216.239.38.120 forcesafesearch.google.com" in files["hosts"]
    assert any("strict.bing.com" in w for w in files["warnings"])


def test_enforcement_fragment():
    f = dfrag.fragment(cfg(doh_block_ips=["8.8.8.8", "2001:4860:4860::8888"]))
    assert 'iifname { "ens34", "ens35" } meta l4proto { tcp, udp } th dport 53 counter redirect to :53 comment "fac:dns:redirect"' in f["prerouting"]
    assert all('iifname { "ens34", "ens35" }' in r and "fac:dns:" in r for r in f["forward_pre"]), f["forward_pre"]
    assert [sum(x in r for r in f["forward_pre"]) for x in ("tcp dport 853", "@fac_doh4", "@fac_doh6")] == [1, 2, 2], f["forward_pre"]   # TCP and QUIC
    assert any(s.startswith("set fac_doh4") for s in f["sets"])
    assert dfrag.fragment(cfg(force_redirect=False, block_dot=False)) == {"sets": [], "prerouting": [],
                                                                         "forward_pre": []}
    assert dfrag.fragment(FacConfig.model_validate(DEFAULT_CONFIG)) == {}


LOG = """Dec  5 09:14:11 dnsmasq[2311796]: started, version 2.91 cachesize 150
Dec  5 09:14:11 dnsmasq[2311796]: 1 192.168.10.10/41838 query[A] x.ads.example from 192.168.10.10
Dec  5 09:14:11 dnsmasq[2311796]: 1 192.168.10.10/41838 config x.ads.example is NXDOMAIN
Dec  5 09:14:11 dnsmasq[2311796]: 2 192.168.10.10/41619 query[A] good.example from 192.168.10.10
Dec  5 09:14:11 dnsmasq[2311796]: 2 192.168.10.10/41619 forwarded good.example to 203.0.113.50
Dec  5 09:14:11 dnsmasq[2311796]: 2 192.168.10.10/41619 reply good.example is 9.9.9.9
Dec  5 09:14:12 dnsmasq[2311796]: 3 172.16.10.10/47352 query[AAAA] null.example from 172.16.10.10
Dec  5 09:14:12 dnsmasq[2311796]: 3 172.16.10.10/47352 config null.example is ::
Dec  5 09:14:13 dnsmasq[2311796]: 4 192.168.10.10/50884 query[A] good.example from 192.168.10.10
Dec  5 09:14:13 dnsmasq[2311796]: 4 192.168.10.10/50884 cached good.example is 9.9.9.9
"""


def test_parse_log_and_stats(tmp_path):
    idx = {"ads.example": "ads", "null.example": "custom"}
    recs = dnsfilter.parse_log(LOG.splitlines(), idx)
    assert [r["status"] for r in recs] == ["blocked", "allowed", "blocked", "cached"]
    assert recs[0]["category"] == "ads" and recs[0]["rule"] == "ads.example"
    assert recs[1]["upstream"] == "203.0.113.50" and recs[1]["answer"] == "9.9.9.9"
    assert recs[2]["type"] == "AAAA" and recs[2]["client"] == "172.16.10.10"
    td = dnsfilter.target_dir("lab", tmp_path)
    (td / "dnsmasq.log").write_text(LOG)
    (td / "index.json").write_text('{"ads.example": "ads", "null.example": "custom"}')
    s = dnsfilter.stats("lab", tmp_path)
    assert (s["queries"], s["blocked"], s["cached"]) == (4, 2, 1)
    assert s["by_category"] == {"ads": 1, "custom": 1}
    assert s["top_clients"][0] == {"client": "192.168.10.10", "count": 3}
    assert s["recent"][0]["name"] == "good.example"
    assert dnsfilter.queries("lab", status="blocked", base=tmp_path)[0]["name"] == "null.example"


def test_import_list_sources(tmp_path):
    m = dnsfilter.import_list("school", category="social", content="0.0.0.0 a.example\nb.example\n", base=tmp_path)
    assert m["count"] == 2 and m["category"] == "social"
    assert dnsfilter.list_domains("school", tmp_path) == ["a.example", "b.example"]
    c = cfg(lists=["school"])
    idx, _ = dnsfilter.build_blocklist(c, tmp_path)
    assert idx["a.example"] == "social"
    imp = tmp_path / "dns" / "import"
    imp.mkdir(parents=True)
    (imp / "l.txt").write_text("||c.example^\n")
    assert dnsfilter.import_list("fromfile", path=str(imp / "l.txt"), base=tmp_path)["count"] == 1
    with pytest.raises(ValueError):
        dnsfilter.import_list("evil", path="/etc/passwd", base=tmp_path)
    with pytest.raises(ValueError):
        dnsfilter.import_list("big", content="a.example\n" * 300, max_bytes=1024, base=tmp_path)
    with pytest.raises(ValueError):
        dnsfilter.import_list("x", url="file:///etc/passwd", base=tmp_path)
    assert dnsfilter.delete_list("school", tmp_path) and not dnsfilter.delete_list("school", tmp_path)


def test_model_validation():
    with pytest.raises(ValueError):
        cfg(upstream=["not-an-ip"])
    with pytest.raises(ValueError):
        cfg(categories=["../x"])
    assert cfg(upstream=["203.0.113.50#5353"]).dns_filter.upstream == ["203.0.113.50#5353"]
    assert cfg(blocked_domains=["*.Ads.Example."]).dns_filter.blocked_domains == ["ads.example"]


def test_rotate_log(tmp_path):
    td = dnsfilter.target_dir("lab", tmp_path)
    (td / "dnsmasq.log").write_text("x" * 100)
    assert not dnsfilter.rotate_log("lab", tmp_path, limit=1000)
    assert dnsfilter.rotate_log("lab", tmp_path, limit=10)
    assert (td / "dnsmasq.log.1").read_text() == "x" * 100
    assert (td / "dnsmasq.log").exists() and (td / "dnsmasq.log").read_text() == ""

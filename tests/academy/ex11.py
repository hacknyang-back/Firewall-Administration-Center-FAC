"""Unit 11: what can be seen of a connection, and what follows for blocking by address, by name and by application."""
import re
import shutil
import subprocess
import tempfile
import time

from evidence import ENV, example

PASS = lambda r: "pass" if r.rc == 0 else "blocked"
SITE = "http://203.0.113.60/"


def dns_on(**more):
    def change(c):
        c["dns_filter"].update(enabled=True, upstream=["203.0.113.50"], **more)
    return change


status = lambda r: re.search(r"status: (\w+)", r.out).group(1)
DIG = "status:|IN\t+A\t"


@example("11-01", env="lab", normal="NOERROR", ad="NXDOMAIN", outside="NXDOMAIN", redirected=True)
def dns_filter(e):
    """A normal and a refused name; then the same question sent to a server outside, which FAC answers itself."""
    e.world.apply(dns_on(categories=["ads"]))
    time.sleep(1)
    a = e.run("dig +time=2 +tries=1 www.example.com @192.168.10.1", at="pc", keep=DIG)
    b = e.run("dig +time=2 +tries=1 ads.tracker.example @192.168.10.1", at="pc", keep=DIG)
    c = e.run("dig +time=2 +tries=1 ads.tracker.example @203.0.113.50", at="pc", keep=DIG)
    r = e.run("nft list table inet fac", keep="fac:dns:redirect").out
    e.fact(normal=status(a), ad=status(b), outside=status(c), redirected=bool(re.search(r"packets [1-9]", r)))


@example("11-02", env="lab", kind="fail", blocked_site="blocked", neighbour="blocked")
def shared_address(e):
    """Two sites live on one address. A policy against the address takes both."""
    a = "curl -s -S -m 2 -H 'Host: blog.example' " + SITE
    b = "curl -s -S -m 2 -H 'Host: shop.example' " + SITE
    e.run(a, at="pc")
    e.run(b, at="pc")

    def change(c):
        c["addresses"].append({"name": "BLOG", "type": "host", "value": ["203.0.113.60"]})
        c["policies"].insert(0, {**c["policies"][0], "id": 7, "name": "block-blog", "action": "drop", "dst": ["BLOG"], "service": ["any"], "src_zone": "LAN", "dst_zone": "WAN", "src": ["any"]})
    e.world.apply(change)
    e.fact(blocked_site=PASS(e.run(a, at="pc")), neighbour=PASS(e.run(b, at="pc")))


@example("11-03", env="lab", kind="fail", by_name="NXDOMAIN", by_address="pass")
def name_block_and_address(e):
    """The name gets no address, but whoever knows the address (or still has it in a cache) gets in."""
    e.world.apply(dns_on(blocked_domains=["www.example.com"]))
    time.sleep(1)
    a = e.run("dig +time=2 +tries=1 www.example.com @192.168.10.1", at="pc", keep=DIG)
    b = e.run("curl -s -S -m 2 -H 'Host: www.example.com' " + SITE, at="pc")
    e.fact(by_name=status(a), by_address=PASS(b))


@example("11-04", http_name=True, http_page=True, tls_name=True, tls_page=False)
def readable(e):
    """The same request with and without TLS, read on the firewall."""
    d = tempfile.mkdtemp(prefix="ev-")
    ns = lambda at, *a: ["ip", "netns", "exec", e.world.name(at), *a]
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k", "-out", "c", "-days", "1", "-subj", "/CN=test"], cwd=d, check=True, capture_output=True)
    srv = subprocess.Popen(ns("web", "openssl", "s_server", "-accept", "8443", "-key", "k", "-cert", "c", "-www", "-quiet"), cwd=d, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
    cap = subprocess.Popen(ns("fw", "tcpdump", "-n", "-U", "--immediate-mode", "-i", "ens34", "-w", "all.pcap", "tcp port 80 or tcp port 8443"), cwd=d, stderr=subprocess.DEVNULL, env=ENV)
    try:
        for _ in range(40):                             # both have to be ready
            time.sleep(0.25)
            if ":8443" in e.run("ss -tln", at="web", hide=True).out:
                break
        time.sleep(1)
        e.run("curl -s -S -m 3 -o /dev/null --resolve bank.example:80:203.0.113.50 http://bank.example/my-account", at="pc")
        e.run("curl -s -S -m 3 -k -o /dev/null --resolve bank.example:8443:203.0.113.50 https://bank.example:8443/my-account", at="pc")
        time.sleep(2)
    finally:
        for p in (cap, srv):
            p.kill()                                    # not terminate(): it is ignored inside the unprivileged namespace
            p.wait()
    look = lambda port: e.run(f"tcpdump -n -A -r all.pcap 'tcp port {port}' 2>/dev/null | grep -a -o -E 'bank.example|/my-account' | sort | uniq -c", cwd=d).out
    h, t = look(80), look(8443)
    e.fact(http_name="bank.example" in h, http_page="/my-account" in h, tls_name="bank.example" in t, tls_page="/my-account" in t)
    shutil.rmtree(d)


def app(action):
    def change(c):
        c["app_control"].update(enabled=True, rules=[{"app": "streamcat", "action": action, "enabled": True, "src_zone": "LAN", "src": ["any"]}])
    return change


def watch(e, action):
    e.world.apply(app(action))
    v = e.run("curl -s -S -m 2 -H 'Host: video.streamcat.example' http://203.0.113.62/", at="pc")
    w = e.run("curl -s -S -m 2 -H 'Host: www.example.com' " + SITE, at="pc")
    r = e.run("nft list table inet fac", keep="fac:app:streamcat").out
    return PASS(v), PASS(w), bool(re.search(r"packets [1-9]", r))


@example("11-05", env="lab", video="pass", web="pass", counted=True)
def app_monitor(e):
    v, w, n = watch(e, "monitor")
    e.fact(video=v, web=w, counted=n)


@example("11-06", env="lab", video="blocked", web="pass", counted=True)
def app_block(e):
    v, w, n = watch(e, "block")
    e.fact(video=v, web=w, counted=n)


@example("11-07", kind="answer", http_on_443="HTTP", tls="TLS")
def port_is_not_the_application(e):
    """Deep packet inspection reads the first packets: what is spoken on port 443 here is not HTTPS."""
    d = tempfile.mkdtemp(prefix="ev-")
    ns = lambda at, *a: ["ip", "netns", "exec", e.world.name(at), *a]
    cap = subprocess.Popen(ns("fw", "tcpdump", "-n", "-U", "--immediate-mode", "-i", "ens34", "-w", "443.pcap", "tcp port 443"), cwd=d, stderr=subprocess.DEVNULL, env=ENV)
    time.sleep(1)
    e.run("curl -s -S -m 2 http://203.0.113.50:443/", at="pc")
    e.run("echo | timeout 2 openssl s_client -connect 203.0.113.50:443 -servername www.example.com", at="pc", keep="CONNECTED")
    time.sleep(2)
    cap.kill(); cap.wait()
    out = e.run('ndpiReader -i 443.pcap -v 1', cwd=d, keep=r'^\t(HTTP|TLS) +packets|Non Standard Port').out
    e.fact(http_on_443="HTTP" if re.search(r"HTTP +packets: [1-9]", out) else "?", tls="TLS" if "TLS" in out else "?")
    shutil.rmtree(d)

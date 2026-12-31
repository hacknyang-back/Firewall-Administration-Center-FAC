"""Unit 16: a connection fails. What shows whether it was the firewall?"""
import re
import signal
import subprocess
import time

from evidence import ENV, example, private

PASS = lambda ok: "pass" if ok else "blocked"
DIG = "status:|IN\t+A\t|timed out|no servers"


def lan(service, **more):
    """the policy LAN -> Internet with these services"""
    def change(c):
        c["policies"][0].update(service=service, **more)
    return change


@example("16-01", env="lab", kind="fail", name="no answer", address="pass")
def only_names_fail(e):
    """DNS is missing in the policy."""
    e.world.apply(lan(["HTTP", "HTTPS"]))
    a = e.run("dig +time=2 +tries=1 www.example.com @203.0.113.50", at="pc", keep=DIG).out
    e.fact(name="answer" if "NOERROR" in a else "no answer", address=PASS(e.tcp("203.0.113.60", 80)))
    e.run("nft list table inet fac", keep="fac:sys:fwd-default")


@example("16-02", env="lab", kind="fail", connection="blocked", arrived=0, counted=False, fixed="pass")
def never_arrives(e):
    """The PC has a wrong gateway: the firewall does not get the packet, so none of its counters moves."""
    e.setup("ip route replace default via 192.168.10.254", at="pc", fold=True)
    n = lambda: re.findall(r"packets (\d+)", e.run("nft list table inet fac", keep="fac:pol:|fwd-default", hide=True).out)
    before = n()
    cmd = "tcpdump -n -i ens34 'tcp port 80'"
    cap = subprocess.Popen(["ip", "netns", "exec", e.world.name("fw"), "sh", "-c", "exec " + cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
    time.sleep(1)
    c = e.tcp("203.0.113.60", 80)
    cap.send_signal(signal.SIGINT)
    out = private(cap.communicate(timeout=5)[0])
    got = int(re.search(r"(\d+) packets? captured", out).group(1))
    e.steps.append({"at": "fw", "cmd": cmd, "out": "\n".join(x for x in out.split("\n") if "captured" in x or "IP " in x), "rc": 0, "cut": True})
    e.run("ip route", at="pc")
    e.run("ip neigh", at="pc", keep="10.254")
    after = n()
    e.setup("ip route replace default via 192.168.10.1", at="pc", fold=False)
    e.fact(connection=PASS(c), arrived=got, counted=before != after, fixed=PASS(e.tcp("203.0.113.60", 80)))


@example("16-03", env="lab", kind="fail", answer="refused", allowed=True)
def nobody_listens(e):
    """The firewall lets it through; the server says no. That comes back at once."""
    e.world.apply(lan(["any"]))
    r = e.run("curl -s -S -m 2 http://203.0.113.50:81/", at="pc")
    out = e.run("nft list table inet fac", keep="fac:pol:10").out
    e.fact(answer="refused" if r.rc == 7 and "refused" in r.out else "?", allowed=bool(re.search(r"packets [1-9]", out)))


@example("16-04", env="lab", kind="fail", answer="timeout", counted=True)
def no_policy(e):
    """No policy for this port: silence, and the default rule counts."""
    r = e.run("curl -s -S -m 2 http://203.0.113.50:22/", at="pc")
    out = e.run("nft list table inet fac", keep="fac:sys:fwd-default").out
    e.fact(answer="timeout" if r.rc == 28 else "?", counted=bool(re.search(r"packets [1-9]", out)))


@example("16-05", env="lab", kind="answer", blocked="blocked", writes_log=False, counted=True)
def no_log(e):
    """A policy without logging: nothing in the log, and still the counter shows it."""
    def change(c):
        c["policies"].insert(0, {"id": 5, "name": "no-web", "src_zone": "LAN", "dst_zone": "WAN", "src": ["any"], "dst": ["any"], "service": ["HTTP"], "action": "drop", "log": False})
    e.world.apply(change)
    c = e.tcp("203.0.113.60", 80)
    out = e.run("nft list table inet fac", keep="fac:pol:5|fac:log:5").out
    e.fact(blocked=PASS(c), writes_log="fac:log:5" in out, counted=bool(re.search(r"packets [1-9]", out)))

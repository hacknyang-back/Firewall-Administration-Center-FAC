"""Unit 08: which address stands in the packet before and after NAT, which one the policy sees, and why a port forward fails."""
import re
import subprocess
import time

from evidence import ENV, example, private
from labcase import case, counters, judge


def tuples(line):
    return {k: re.findall(rf"\b{k}=(\S+)", line) for k in ("src", "dst", "sport", "dport")}


def snap(e, dev, flt, n=1):
    cmd = f"tcpdump -n -t -c {n} -i {dev} '{flt}'"
    return cmd, subprocess.Popen(["ip", "netns", "exec", e.world.name("fw"), "sh", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV)


def watch(e, caps, send):
    """The same connection on two interfaces of the firewall."""
    caps = [snap(e, *c) for c in caps]
    time.sleep(1)
    send()
    got = []
    for cmd, p in caps:
        try:
            out = p.communicate(timeout=6)[0]
        except subprocess.TimeoutExpired:
            p.kill()
            out = p.communicate()[0]
        lines = [re.sub(r", options \[.*?\]", "", x) for x in private(out).strip().split("\n") if x]
        got.append(lines)
        e.steps.append({"at": "fw", "cmd": cmd, "out": "\n".join(lines), "rc": 0, "cut": True})
    return got


SYN = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"


@example("08-01", env="lab", inside="192.168.10.10", outside="203.0.113.1", server_saw="203.0.113.1", back_to="203.0.113.1")
def masquerade(e):
    """Source NAT: private address inside, the firewall's address outside; the server sees only the latter."""
    said = {}
    a, b = watch(e, [("ens34", f"{SYN} and dst host 203.0.113.50"), ("ens33", f"{SYN} and dst host 203.0.113.50")], lambda: said.update(r=e.run("curl -s -S -m 2 http://203.0.113.50:80/", at="pc")))
    addr = lambda x: re.match(r"IP (\d+\.\d+\.\d+\.\d+)\.", x[0]).group(1)
    t = tuples(e.run("conntrack -L -p tcp --orig-dst 203.0.113.50 --dport 80", keep="^tcp").out)
    e.fact(inside=addr(a), outside=addr(b), server_saw=re.search(r'"seen_src": "([^"]+)"', said["r"].out).group(1), back_to=t["dst"][1])


@example("08-02", env="lab", before="203.0.113.1.80", after="172.16.10.10.8080", client_kept=True, answer_from="203.0.113.1.80", policy="fac:pol:30")
def port_forward(e):
    """Destination NAT: the client asks 203.0.113.1:80 and reaches 172.16.10.10:8080. The answer is written back to 203.0.113.1:80."""
    old = counters(e)
    a, b = watch(e, [("ens33", "tcp port 80", 2), ("ens35", f"{SYN} and tcp port 8080", 1)], lambda: e.run("curl -s -S -m 2 --local-port 51500 http://203.0.113.1:80/", at="web"))
    now = counters(e)
    ends = lambda x: re.match(r"IP (\S+) > (\S+):", x).groups()
    e.run("conntrack -L -p tcp --orig-dst 203.0.113.1 --dport 80", keep="^tcp")
    e.fact(before=ends(a[0])[1], after=ends(b[0])[1], client_kept=ends(a[0])[0] == ends(b[0])[0] == "203.0.113.50.51500", answer_from=ends(a[1])[0],
           policy=next((k for k, v in now.items() if k.startswith("fac:pol") and v > old.get(k, 0)), None))


@example("08-03", env="lab", kind="fail", a_sim="drop", a_real="blocked", a_rules=["fac:nat:100", "fac:sys:fwd-default"])
def nat_without_policy(e):
    """The DNAT rule is there and counts, but no policy allows the inside address: blocked."""
    e.world.apply(lambda c: c["policies"].__setitem__(slice(None), [p for p in c["policies"] if p["id"] != 30]))
    judge(e, "a", case(e, "203.0.113.1", 80, at="web"))
    e.run("nft list table inet fac", keep=r"fac:nat:100|fwd-default|chain (prerouting|forward)")


@example("08-04", env="lab", kind="fail", a_sim="drop", a_real="blocked", a_rules=["fac:nat:100", "fac:sys:fwd-default"])
def policy_with_old_port(e):
    """A common mistake: the policy names port 80, the port the client asked for. The policy sees 8080."""
    e.world.apply(lambda c: [p.update(service=["HTTP"]) for p in c["policies"] if p["id"] == 30])
    judge(e, "a", case(e, "203.0.113.1", 80, at="web"))
    e.run("nft list table inet fac", keep=r"fac:nat:100|fac:pol:30|fwd-default|chain (prerouting|forward)")


@example("08-05", env="lab", kind="answer", open_before="answer", open_after="answer", kept="203.0.113.1", new="no answer")
def open_connections_keep_their_nat(e):
    """The NAT rule is changed while a connection is open: the open one keeps its translation."""
    from ex07 import Talk
    def forward(masquerade):
        def change(c):
            c["services"].append({"name": "ECHO9000", "protocol": "tcp", "ports": ["9000"], "description": ""})
            c["policies"].insert(0, {**c["policies"][0], "id": 5, "name": "allow-echo", "service": ["ECHO9000"], "action": "accept"})
            for n in c["nat"]:
                if n["type"] == "masquerade":
                    n["enabled"] = masquerade
        return change
    e.world.apply(forward(True))
    t = Talk(e)
    try:
        one = t.say("one")
        e.world.apply(forward(False), fresh=False)
        two = t.say("two")
        line = tuples(e.run("conntrack -L -p tcp --dport 9000", keep="^tcp").out)
        e.fact(open_before=one, open_after=two)
        e.run("nft list table inet fac", keep=r"fac:nat:|chain postrouting")
        r = e.run("curl -s -S -m 2 http://203.0.113.50:80/", at="pc")
        e.fact(kept=line["dst"][1], new="no answer" if r.rc == 28 else "answer")      # the Internet server has no way back to 192.168.10.10
    finally:
        t.close()


@example("08-06", env="lab", kind="answer", opened="blocked", why="fac:sys:fwd-default")
def masquerade_is_no_policy(e):
    """Source NAT alone lets nothing through and stops nothing: the policy does."""
    r = case(e, "203.0.113.50", 22)
    e.fact(opened="pass" if r["real"]["pass"] else "blocked", why=next(k for k in r["hits"] if k.endswith("fwd-default")))
    e.run("nft list table inet fac", keep=r"fac:nat:200|fwd-default")

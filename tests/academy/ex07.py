"""Unit 07: what conntrack remembers, how long, and what a policy change does to a connection that is already open."""
import re
import select
import subprocess
import sys
import time
from pathlib import Path

from evidence import ENV, example

SERVE = str(Path(__file__).with_name("serve6.py"))
STATEFUL = ("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy drop; }'")


class Talk:
    """One open connection PC -> server port 9000: nc, and what it got back for each line that was typed."""

    def __init__(self, e):
        self.e, self.got = e, []
        ns = lambda at: ["ip", "netns", "exec", e.world.name(at)]
        self.srv = subprocess.Popen([*ns("web"), sys.executable, SERVE, "echo", "9000"], env=ENV)
        time.sleep(0.5)
        self.nc = subprocess.Popen([*ns("pc"), "nc", "203.0.113.50", "9000"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1, env=ENV)
        time.sleep(0.3)

    def say(self, word):
        """True: the server sent the line back"""
        self.nc.stdin.write(word + "\n")
        self.nc.stdin.flush()
        if not select.select([self.nc.stdout], [], [], 2)[0]:
            return "no answer"
        self.got.append(self.nc.stdout.readline().strip())
        return "answer" if self.got[-1] == word else "?"

    def close(self):
        self.e.steps.append({"at": "pc", "cmd": "nc 203.0.113.50 9000", "out": "\n".join(self.got), "rc": 0})
        for p in (self.nc, self.srv):
            p.kill()
            p.wait()


@example("07-01", orig="192.168.10.10 203.0.113.50 80", reply="203.0.113.50 192.168.10.10", web="pass", est_counted=True)
def two_directions(e):
    """One line for a connection: the way out and the way back."""
    e.setup(*STATEFUL, "nft add rule ip a through ct state established,related counter accept", "nft add rule ip a through ip saddr 192.168.10.0/24 tcp dport 80 counter accept")
    e.fact(web="pass" if e.tcp("203.0.113.50", 80) else "blocked")
    line = e.run("conntrack -L -p tcp --dport 80", keep="^tcp").out
    s, d, dp = (re.findall(rf"\b{k}=(\S+)", line) for k in ("src", "dst", "dport"))
    e.fact(orig=f"{s[0]} {d[0]} {dp[0]}", reply=f"{s[1]} {d[1]}")
    out = e.run("nft list chain ip a through", keep="hook|counter").out
    e.fact(est_counted=int(re.search(r"established,related counter packets (\d+)", out).group(1)) > 0)


@example("07-02", kind="fail", web="blocked", new_counted=True)
def no_answer_rule(e):
    """Without a rule for answers: the SYN goes out, the SYN-ACK does not come back."""
    e.setup(*STATEFUL, "nft add rule ip a through ip saddr 192.168.10.0/24 tcp dport 80 counter accept")
    e.fact(web="pass" if e.tcp("203.0.113.50", 80) else "blocked")
    out = e.run("nft list chain ip a through", keep="hook|counter").out
    e.fact(new_counted=int(re.search(r"dport 80 counter packets (\d+)", out).group(1)) > 0)


@example("07-03", states=["NEW", "ESTABLISHED", "ESTABLISHED"], tcp=["SYN_SENT", "SYN_RECV", "ESTABLISHED"])
def events(e):
    """conntrack -E writes down each step of the TCP connection; the nft trace says which class the packet belongs to."""
    e.setup("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy accept; }'",
            "nft add rule ip a through ct state new counter", "nft add rule ip a through ct state established counter", "nft add rule ip a through ct state invalid counter", fold=True)
    p = subprocess.Popen(["ip", "netns", "exec", e.world.name("fw"), "conntrack", "-E", "-p", "tcp", "--dport", "80"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV)
    time.sleep(0.5)
    e.tcp("203.0.113.50", 80)
    time.sleep(0.5)
    p.kill()
    lines = [x.strip() for x in p.communicate()[0].split("\n") if x.strip()]
    e.steps.append({"at": "fw", "cmd": "conntrack -E -p tcp --dport 80", "out": "\n".join(lines), "rc": 0})
    seen = [m.group(1) for x in lines if (m := re.search(r"\b(SYN_SENT|SYN_RECV|ESTABLISHED|FIN_WAIT|LAST_ACK|TIME_WAIT)\b", x))]
    e.fact(tcp=seen[:3])
    out = e.run("nft list chain ip a through", keep="counter").out
    n = {k: int(v) for k, v in re.findall(r"ct state (\w+) counter packets (\d+)", out)}
    e.fact(states=["NEW" if n["new"] == 1 else "?", *["ESTABLISHED" if n["established"] > 1 else "?"] * 2])


@example("07-04", udp_unreplied=True, udp_replied=True)
def udp(e):
    """UDP has no handshake. conntrack still keeps a line: [UNREPLIED] until an answer comes."""
    e.setup("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy accept; }'", "nft add rule ip a through ct state new counter")
    serve = {5353: "while 1:\n d,a=s.recvfrom(99); s.sendto(b'answer\\n',a)", 5354: "import time; time.sleep(60)"}
    procs = [subprocess.Popen(["ip", "netns", "exec", e.world.name("web"), sys.executable, "-c",
                               f"import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('0.0.0.0',{p}))\n{do}"], env=ENV) for p, do in serve.items()]
    try:
        time.sleep(0.5)
        e.run("echo hi | nc -u -w 1 203.0.113.50 5354", at="pc")
        a = e.run("conntrack -L -p udp --dport 5354", keep="^udp").out
        b = e.run("echo hi | nc -u -w 1 203.0.113.50 5353", at="pc").out
        c = e.run("conntrack -L -p udp --dport 5353", keep="^udp").out
    finally:
        for p in procs:
            p.kill()
            p.wait()
    e.fact(udp_unreplied="[UNREPLIED]" in a, udp_replied="answer" in b and "[UNREPLIED]" not in c and "dport=5353" in c)


@example("07-05", syn_sent=120, established=432000, time_wait=120, udp=30, udp_stream=120, icmp=30)
def timeouts(e):
    """The timeouts of this kernel, read, not remembered."""
    k = "nf_conntrack_"
    out = e.run("sysctl " + " ".join(f"net.netfilter.{k}{n}" for n in ("tcp_timeout_syn_sent", "tcp_timeout_established", "tcp_timeout_time_wait", "udp_timeout", "udp_timeout_stream", "icmp_timeout", "max"))).out
    v = {x.split(" = ")[0].split(k)[1].replace("tcp_timeout_", "").replace("_timeout", ""): int(x.split(" = ")[1]) for x in out.strip().split("\n") if " = " in x}
    e.fact(**{n: v.get(n) for n in ("syn_sent", "established", "time_wait", "udp", "udp_stream", "icmp")})        # "max" depends on the memory of the machine


@example("07-06", kind="answer", before="answer", after="answer", new="blocked", killed="no answer")
def policy_change(e):
    """The policy is taken away: the open connection goes on, a new one is refused. Deleting the session ends it."""
    e.setup(*STATEFUL, "nft add rule ip a through ct state established,related counter accept", "nft add rule ip a through tcp flags '& (syn|ack) != syn' ct state new drop",
            "nft add rule ip a through ip saddr 192.168.10.0/24 tcp dport 9000 counter accept")
    t = Talk(e)
    try:
        one = t.say("one")
        h = re.search(r"dport 9000 .*# handle (\d+)", e.run("nft -a list chain ip a through", keep="handle").out).group(1)
        e.run(f"nft delete rule ip a through handle {h}")
        two = t.say("two")
        e.run("conntrack -L -p tcp --dport 9000", keep="^tcp")
        new = e.tcp("203.0.113.50", 9000)
        e.run("conntrack -D -p tcp --dport 9000 --state ESTABLISHED", keep="^tcp|deleted")
        three = t.say("three")
        e.fact(before=one, after=two, new="pass" if new else "blocked", killed=three)
    finally:
        t.close()


@example("07-07", related_counted=True, answer="unreachable")
def related(e):
    """An ICMP error that belongs to a connection is RELATED."""
    e.setup(*STATEFUL, "nft add rule ip a through ct state related counter accept", "nft add rule ip a through ct state established counter accept",
            "nft add rule ip a through ip saddr 192.168.10.0/24 udp dport 9999 counter accept")
    e.run("python3 -c \"import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1); s.connect(('203.0.113.50', 9999)); s.send(b'hi'); s.recv(9)\"", at="pc", keep="Error|refused")
    out = e.run("nft list chain ip a through", keep="hook|counter").out
    e.fact(related_counted=int(re.search(r"ct state related counter packets (\d+)", out).group(1)) > 0, answer="unreachable" if "refused" in e.steps[-2]["out"].lower() else "?")


@example("07-08", env="lab", kind="answer", before="answer", after="no answer", block_first=True)
def block_list_cuts(e):
    """In FAC the block list stands before the rule for established connections: an address that is put on it loses its open connection too."""
    def allow(c):
        c["services"].append({"name": "ECHO9000", "protocol": "tcp", "ports": ["9000"], "description": ""})
        c["policies"].insert(0, {**c["policies"][0], "id": 5, "name": "allow-echo", "service": ["ECHO9000"], "action": "accept"})
    e.world.apply(allow)
    t = Talk(e)
    try:
        one = t.say("one")
        e.world.post("/api/security/blocks", {"ip": "203.0.113.50", "target": "lab", "timeout": 300, "reason": "academy"})
        two = t.say("two")
        e.fact(before=one, after=two)
        e.run("conntrack -L -p tcp --dport 9000", keep="^tcp")
        names = re.findall(r'comment "(fac:[^"]+)"', e.run("nft list chain inet fac forward", keep=r"fac:ips:block-(src|dst)|fac:sys:est").out)
        e.fact(block_first=names.index("fac:ips:block-src") < names.index("fac:sys:est"))
    finally:
        t.close()
        e.world.api.delete("/api/security/blocks/203.0.113.50?target=lab")

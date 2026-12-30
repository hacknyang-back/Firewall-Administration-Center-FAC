"""Unit 02: the same traffic, judged packet by packet and judged by connection."""
from evidence import example

STATELESS = ("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy drop; }'",
             "nft add rule ip a through ip saddr 192.168.10.0/24 'tcp dport { 80, 8080 }' counter accept",
             "nft add rule ip a through ip daddr 192.168.10.0/24 'tcp sport { 80, 8080 }' counter accept")
STATEFUL = (*STATELESS[:3], "nft add rule ip a through ct state established,related counter accept")
ATTACK = "curl -s -S -m 2 --local-port 8080 http://192.168.10.10:22/"


def play(e, rules):
    e.world.serve("pc", "tcp:22")
    e.run("true", hide=True)
    import time
    time.sleep(0.4)
    e.setup(*rules, fold=False)
    web = e.tcp("203.0.113.50", 80)
    r = e.run(ATTACK, at="web")
    e.run("nft list chain ip a through", keep="hook|counter")
    e.fact(web="pass" if web else "blocked", from_outside={0: "pass", 28: "blocked"}.get(r.rc, r.out))


@example("02-01", kind="fail", web="pass", from_outside="pass")
def packet_filter(e):
    """The answer of a web server has source port 80 or 8080. A rule for that lets in anyone who uses that source port."""
    play(e, STATELESS)


@example("02-02", web="pass", from_outside="blocked")
def stateful(e):
    play(e, STATEFUL)

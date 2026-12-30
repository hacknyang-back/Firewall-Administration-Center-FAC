"""Unit 01: default allow, default deny, a host firewall and a network firewall, and what a firewall does not see."""
from evidence import example

ASK = lambda e, *ports: {str(p): "pass" if e.tcp("203.0.113.50", p) else "blocked" for p in ports}


@example("01-01", web="pass", ssh="pass")
def default_allow(e):
    """Block one port, allow the rest: everything nobody thought of is open."""
    e.setup("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy accept; }'", "nft add rule ip a through tcp dport 23 counter drop", fold=False)
    r = ASK(e, 80, 22)
    e.fact(web=r["80"], ssh=r["22"])


@example("01-02", kind="fail", web="pass", ssh="blocked")
def default_deny(e):
    """Allow one service, drop the rest."""
    e.setup("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy drop; }'",
            "nft add rule ip a through ct state established,related accept", "nft add rule ip a through tcp dport 80 counter accept", fold=False)
    r = ASK(e, 80, 22)
    e.fact(web=r["80"], ssh=r["22"])


@example("01-03", kind="answer", through="pass", itself="blocked")
def host_firewall(e):
    """A host firewall on the server protects only that server; here the server closes port 22 itself, with no rule on the network firewall."""
    e.setup("nft add table ip a", "nft 'add chain ip a inp { type filter hook input priority 0; policy accept; }'", "nft add rule ip a inp tcp dport 22 counter drop", at="web", fold=False)
    e.run("nft list ruleset")
    r = ASK(e, 80, 22)
    e.fact(through=r["80"], itself=r["22"])


@example("01-04", kind="answer", asked="pass")
def content_is_not_checked(e):
    """Port 80 is allowed. What the request says is not looked at."""
    e.setup("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy drop; }'",
            "nft add rule ip a through ct state established,related accept", "nft add rule ip a through tcp dport 80 counter accept")
    r = e.run("curl -s -S -m 2 'http://203.0.113.50/login?id=guess-every-password'", at="pc")
    e.fact(asked="pass" if r.rc == 0 else "blocked")
    e.run("nft list chain ip a through", keep="hook|counter")

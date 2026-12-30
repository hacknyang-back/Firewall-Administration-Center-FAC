"""Unit 03: many commands, one kernel."""
import re

from evidence import example


@example("03-01", env="box", iptables_backend="nf_tables", legacy_backend="legacy", default="iptables-nft")
def which_iptables(e):
    a = e.run("iptables -V").out
    b = e.run("iptables-legacy -V").out
    c = e.run("update-alternatives --display iptables", keep="currently points|priority").out
    e.fact(iptables_backend=re.search(r"\((\w+)\)", a).group(1), legacy_backend=re.search(r"\((\w+)\)", b).group(1),
           default=re.search(r"currently points to /usr/sbin/([\w-]+)", c).group(1))


@example("03-02", env="box", same_rule_in_nft=True)
def written_with_iptables_seen_by_nft(e):
    e.run("iptables-nft -A FORWARD -p tcp --dport 22 -j DROP")
    e.run("iptables -S FORWARD")
    out = e.run("nft list ruleset").out
    e.fact(same_rule_in_nft=bool(re.search(r"chain FORWARD.*tcp dport 22 .*drop", out, re.S)))


@example("03-03", kind="fail", before="pass", after="blocked", nft_shows_nothing=True, legacy_shows_it=True)
def a_legacy_rule_that_nft_does_not_show(e):
    e.fact(before="pass" if e.tcp("203.0.113.50", 80) else "blocked")
    e.run("iptables-legacy -A FORWARD -p tcp --dport 80 -j DROP")
    e.fact(after="pass" if e.tcp("203.0.113.50", 80) else "blocked")
    e.fact(nft_shows_nothing=e.run("nft list ruleset").out.strip() == "")
    e.fact(legacy_shows_it="--dport 80 -j DROP" in e.run("iptables-legacy -S FORWARD").out)


@example("03-04", env="box", rule="tcp dport 22 counter drop", nat="counter masquerade")
def translate(e):
    a = e.run("iptables-translate -A FORWARD -p tcp --dport 22 -j DROP").out
    b = e.run("iptables-translate -t nat -A POSTROUTING -o ens33 -j MASQUERADE").out
    c = e.run("iptables-translate -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT").out
    e.fact(rule="tcp dport 22 counter drop" if "tcp dport 22 counter drop" in a else a,
           nat="counter masquerade" if "counter masquerade" in b else b, state="ct state" in c)


@example("03-05", env="box", nft_ruleset=[22, 25], iptables_nft=[22], iptables_legacy=[23])
def three_rules_four_readers(e):
    """The same machine, one rule by each tool: what each reading command shows."""
    e.setup("iptables-nft -A FORWARD -p tcp --dport 22 -j DROP", "iptables-legacy -A FORWARD -p tcp --dport 23 -j DROP",
            "nft add table inet mine", "nft 'add chain inet mine through { type filter hook forward priority 0; }'",
            "nft add rule inet mine through tcp dport 25 drop", fold=False)

    def ports(cmd):
        return sorted({int(x) for x in re.findall(r"dport (\d+)", e.run(cmd).out)})
    e.fact(nft_ruleset=ports("nft list ruleset"), iptables_nft=ports("iptables-nft -S"), iptables_legacy=ports("iptables-legacy -S"))


@example("03-06", env="lab", tables=["inet fac"], iptables_shows_fac=False, policy10=True)
def where_fac_lives(e):
    out = e.run("nft list tables").out
    a = e.run("nft list table inet fac", keep=r"^table|chain |hook |fac:pol:10|fac:nat").out
    b = e.run("iptables-nft -S").out
    e.fact(tables=re.findall(r"table (inet \w+)", out), policy10="fac:pol:10" in a, iptables_shows_fac="fac:" in b or "ens34" in b)


@example("03-07", env="box", kind="fail", rc=1)
def no_fac_here(e):
    e.fact(rc=e.run("nft list table inet fac").rc)

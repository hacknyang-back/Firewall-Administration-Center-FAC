"""Unit 05: where a packet meets a rule."""
import re

from evidence import example

T = "nft 'add chain ip {t} through {{ type filter hook forward priority {p}; }}'"


def two(e, *tables):
    for name, prio, verdict in tables:
        e.setup(f"nft add table ip {name}", T.format(t=name, p=prio), f"nft add rule ip {name} through tcp dport 80 counter {verdict}", fold=False)
    e.fact(result="pass" if e.tcp("203.0.113.50", 80) else "blocked")
    out = e.run("nft list ruleset", keep="table|hook|counter").out
    e.fact(**{f"{n}_counted": bool(re.search(rf"table ip {n} .*?counter packets [1-9]", out.replace("\n}", "\x00"), re.S)
                                   and re.search(r"counter packets [1-9]", re.search(rf"table ip {n} {{(.*?)\n}}", out, re.S).group(1)))
              for n, _, _ in tables})


@example("05-01", result="pass")
def no_rules(e):
    e.run("nft list ruleset")
    e.fact(result="pass" if e.tcp("203.0.113.50", 80) else "blocked")


@example("05-02", result="pass", a_counted=True)
def one_table_accepts(e):
    two(e, ("a", 0, "accept"))


@example("05-03", kind="fail", result="blocked", a_counted=True, b_counted=True)
def accepted_then_dropped(e):
    two(e, ("a", 0, "accept"), ("b", 10, "drop"))


@example("05-04", kind="fail", result="blocked", a_counted=False, b_counted=True)
def dropped_before(e):
    two(e, ("b", -10, "drop"), ("a", 0, "accept"))


HOOKS = (("pre", "prerouting"), ("inp", "input"), ("through", "forward"), ("out", "output"), ("post", "postrouting"))


def watch(e):
    """One empty chain at every hook, and the trace switch on: `nft monitor trace` then names each chain a packet meets."""
    e.setup("nft add table ip see",
            *[f"nft 'add chain ip see {c} {{ type filter hook {h} priority 0; }}'" for c, h in HOOKS],
            "nft add rule ip see pre tcp dport { 22, 80 } meta nftrace set 1", "nft add rule ip see out tcp dport 80 meta nftrace set 1",
            "nft add rule ip see inp tcp dport 22 accept", "nft add rule ip see through tcp dport 80 accept")


def chains(lines):
    return list(dict.fromkeys(m.group(1) for x in lines if (m := re.search(r"ip see (\w+) ", x))))


@example("05-05", chains=["pre", "through", "post"])
def path_forward(e):
    watch(e)
    e.fact(chains=chains(e.trace(lambda: e.tcp("203.0.113.50", 80), keep="packet|rule|policy")))


@example("05-06", chains=["pre", "inp"])
def path_input(e):
    watch(e)
    e.fact(chains=chains(e.trace(lambda: e.run("curl -s -S -m 2 http://192.168.10.1:22/", at="pc"), keep="packet|rule|policy")))


@example("05-07", chains=["out", "post"])
def path_output(e):
    watch(e)
    e.fact(chains=chains(e.trace(lambda: e.run("curl -s -S -m 2 http://203.0.113.50/", at="fw"), keep="packet|rule|policy")))


@example("05-08", through="pass", to_firewall="blocked")
def input_is_not_forward(e):
    """A drop at the input hook says nothing about what passes through."""
    e.setup("nft add table ip a", "nft 'add chain ip a inp { type filter hook input priority 0; }'", "nft add rule ip a inp tcp dport 80 counter drop", fold=False)
    e.fact(through="pass" if e.tcp("203.0.113.50", 80) else "blocked", to_firewall="blocked" if e.run("curl -s -S -m 2 http://192.168.10.1/", at="pc").rc == 28 else "?")


@example("05-09", in_set=True, handle_deleted=True, http="blocked", https="pass")
def objects(e):
    e.setup("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy accept; }'", "nft 'add chain ip a web'",
            "nft 'add set ip a closed { type inet_service; }'", "nft 'add element ip a closed { 22, 80 }'",
            "nft add rule ip a through ip protocol tcp jump web", "nft add rule ip a web tcp dport @closed counter drop",
            "nft add rule ip a web tcp dport 8080 drop", fold=False)
    e.fact(http="pass" if e.tcp("203.0.113.50", 80) else "blocked", https="pass" if e.tcp("203.0.113.50", 443) else "blocked")
    out = e.run("nft -a list table ip a").out
    h = re.search(r"tcp dport 8080 drop # handle (\d+)", out).group(1)
    e.run(f"nft delete rule ip a web handle {h}")
    e.fact(in_set="@closed" in out, handle_deleted="8080" not in e.run("nft list chain ip a web").out)


@example("05-10", kind="fail", rc=1, left_over=False)
def all_or_nothing(e):
    """Two good lines and a wrong one in one file: the kernel takes none of them."""
    e.fact(rc=e.run("printf 'add table ip a\\nadd chain ip a through\\nadd rule ip a through tcp dport 99999 drop\\n' | nft -f -").rc)
    e.fact(left_over="table ip a" in e.run("nft list tables").out)


@example("05-11", env="lab", vary=True,
         order=["fac:ips:block-src", "fac:ips:block-dst", "fac:ips:cut", "fac:sys:est", "fac:sys:invalid", "fac:sys:no-syn", "fac:pol:10", "fac:pol:20", "fac:pol:30", "fac:pol:90", "fac:sys:fwd-default"],
         before_est=8, hooks=["input", "forward", "output", "prerouting", "postrouting"])
def order_in_fac(e):
    hooks = e.run("nft list table inet fac", keep="hook").out
    out = e.run("nft list chain inet fac forward").out
    rules = [m.group(1) for x in out.split("\n") if (m := re.search(r'comment "(fac:(?!log)[^"]+)"', x))]
    e.fact(hooks=re.findall(r"hook (\w+) ", hooks), before_est=rules.index("fac:sys:est"), order=list(dict.fromkeys(rules)))


@example("05-12", env="lab", head=["fac:app:jump", "fac:dns:dot-block", "fac:dns:doq-block", "fac:ips:block-src"])
def order_with_engines(e):
    """App control and the DNS filter on: their rules stand before the block list."""
    def on(c):
        c["app_control"].update(enabled=True, rules=[{"app": "streamcat", "action": "block", "src_zone": "any", "src": ["any"], "enabled": True, "comment": ""}])
        c["dns_filter"].update(enabled=True, categories=["ads"], block_dot=True)
    e.world.apply(on)
    out = e.run("nft list chain inet fac forward", keep="chain|hook|comment").out
    rules = list(dict.fromkeys(re.findall(r'comment "(fac:(?!log)[^"]+)"', out)))
    e.fact(head=rules[:rules.index("fac:ips:block-src") + 1])

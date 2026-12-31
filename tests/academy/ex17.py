"""Unit 17: other programs beside the firewall. Docker, UFW, Kubernetes and AWS are NOT run here: these are hand-written rules of the same shape,
in isolated namespaces, for the two questions that matter (which hook sees the packet; does the filter remember connections)."""
import re

from evidence import example

PASS = lambda ok: "pass" if ok else "blocked"
HOST = ("nft add table inet host_fw", "nft 'add chain inet host_fw input { type filter hook input priority 0; policy accept; }'", "nft add rule inet host_fw input tcp dport 8080 counter drop")
PUBLISH = ("nft add table ip published", "nft 'add chain ip published pre { type nat hook prerouting priority -100; }'", "nft add rule ip published pre iifname ens33 tcp dport 8080 counter dnat to 192.168.10.10:80")


def container(e):
    e.world.serve("pc", "tcp:80")
    import time
    time.sleep(0.5)


@example("17-01", kind="fail", outside="pass", input_rule_saw=0)
def published_port(e):
    """Port 8080 is dropped in INPUT, as a host firewall does. The published port is redirected before that and goes through FORWARD."""
    container(e)
    e.setup(*HOST, fold=False)
    e.setup(*PUBLISH, fold=False)
    r = e.tcp("203.0.113.1", 8080, at="web")
    out = e.run("nft list ruleset", keep="table|dport").out
    e.fact(outside=PASS(r), input_rule_saw=int(re.search(r"dport 8080 counter packets (\d+) bytes \d+ drop", out).group(1)))


@example("17-02", outside="blocked", forward_rule_saw=True)
def filter_where_it_passes(e):
    """The same, with one rule where the packet really passes; ct original asks for the port before the redirection."""
    container(e)
    e.setup(*HOST)
    e.setup(*PUBLISH)
    e.setup("nft add table inet before_docker", "nft 'add chain inet before_docker f { type filter hook forward priority -1; policy accept; }'",
            "nft add rule inet before_docker f iifname ens33 meta l4proto tcp ct original proto-dst 8080 counter drop", fold=False)
    r = e.tcp("203.0.113.1", 8080, at="web")
    out = e.run("nft list ruleset", keep="table|dport|proto-dst").out
    e.fact(outside=PASS(r), forward_rule_saw=bool(re.search(r"proto-dst 8080 counter packets [1-9]", out)))


@example("17-03", kind="fail", one_rule="blocked", reply_dropped=True, with_reply_rule="pass")
def stateless(e):
    """A filter that remembers nothing, like a network ACL: the reply needs a rule of its own."""
    e.setup("nft add table ip acl", "nft 'add chain ip acl f { type filter hook forward priority 0; policy accept; }'", "nft add rule ip acl f tcp dport 80 counter accept",
            "nft add rule ip acl f counter drop", fold=False)
    a = e.tcp("203.0.113.50", 80)
    out = e.run("nft list table ip acl", keep="counter").out
    e.setup("nft insert rule ip acl f tcp sport 80 tcp dport 1024-65535 counter accept", fold=False)
    b = e.tcp("203.0.113.50", 80)
    e.fact(one_rule=PASS(a), reply_dropped=bool(re.search(r"packets [1-9]\d* bytes \d+ drop", out)), with_reply_rule=PASS(b))


@example("17-04", one_rule="pass")
def stateful(e):
    """A filter that remembers connections, like a security group: one rule for the request is enough."""
    e.setup("nft add table ip sg", "nft 'add chain ip sg f { type filter hook forward priority 0; policy accept; }'", "nft add rule ip sg f ct state established counter accept",
            "nft add rule ip sg f tcp dport 80 counter accept", "nft add rule ip sg f counter drop", fold=False)
    a = e.tcp("203.0.113.50", 80)
    e.run("nft list table ip sg", keep="counter")
    e.fact(one_rule=PASS(a))

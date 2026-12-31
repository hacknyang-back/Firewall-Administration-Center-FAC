"""Unit 09: IPv6 beside IPv4. Measured in isolated namespaces; the Practice Lab has IPv4 only."""
import re
import time

from evidence import example

V4, V6 = "203.0.113.50", "2001:db8:50::50"
PASS = lambda ok: "pass" if ok else "blocked"


def both(e, port=80):
    return PASS(e.tcp(V4, port)), PASS(e.tcp(V6, port))


@example("09-01", kind="fail", v4="blocked", v6="pass")
def only_ipv4_blocked(e):
    """A table of the family ip sees IPv4 only."""
    e.setup("nft add table ip a", "nft 'add chain ip a through { type filter hook forward priority 0; policy accept; }'", "nft add rule ip a through tcp dport 80 counter drop", fold=False)
    v4, v6 = both(e)
    e.fact(v4=v4, v6=v6)
    e.run("nft list ruleset", keep="table|counter")


@example("09-02", v4="blocked", v6="blocked")
def inet_blocks_both(e):
    """The family inet sees both."""
    e.setup("nft add table inet a", "nft 'add chain inet a through { type filter hook forward priority 0; policy accept; }'", "nft add rule inet a through tcp dport 80 counter drop", fold=False)
    v4, v6 = both(e)
    e.fact(v4=v4, v6=v6)
    e.run("nft list ruleset", keep="table|counter")


@example("09-03", link_local=True, global_addr=True)
def addresses(e):
    out = e.run("ip -6 addr show dev eth0", at="pc").out
    e.fact(link_local="inet6 fe80::" in out and "scope link" in out, global_addr="2001:db8:10::10/64 scope global" in out)
    e.run("ip -6 route", at="pc")


@example("09-04", found=True, mac=True)
def neighbour_discovery(e):
    """What ARP does for IPv4: ask who has this address, with ICMPv6."""
    import subprocess
    from evidence import ENV, private
    cmd = "tcpdump -n -t -c 2 -i ens34 'icmp6 and (ip6[40] == 135 or ip6[40] == 136)'"
    p = subprocess.Popen(["ip", "netns", "exec", e.world.name("fw"), "sh", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV)
    time.sleep(1)
    e.run("ip -6 neigh flush dev eth0", at="pc", fold=True)
    e.run("ping -c 1 -W 1 2001:db8:10::1", at="pc", keep="transmitted|from")
    try:
        out = private(p.communicate(timeout=8)[0]).strip()
    except subprocess.TimeoutExpired:
        p.kill()
        out = private(p.communicate()[0]).strip()
    e.steps.append({"at": "fw", "cmd": cmd, "out": out, "rc": 0})
    e.fact(found="neighbor solicitation" in out and "neighbor advertisement" in out)
    e.fact(mac="2001:db8:10::1 " in (n := e.run("ip -6 neigh", at="pc", keep="2001").out) and "lladdr" in n)


@example("09-05", kind="fail", before="pass", after="blocked", ipv4="pass", neighbour="not found")
def no_icmpv6(e):
    """All ICMPv6 dropped on the firewall: after the neighbour entries are gone IPv6 stops, although TCP 80 is allowed."""
    before = e.tcp(V6, 80)
    e.setup("nft add table inet a", "nft 'add chain inet a inp { type filter hook input priority 0; policy accept; }'", "nft 'add chain inet a out { type filter hook output priority 0; policy accept; }'",
            "nft add rule inet a inp meta l4proto icmpv6 counter drop", "nft add rule inet a out meta l4proto icmpv6 counter drop", fold=False)
    for at, dev in (("fw", "ens34"), ("fw", "ens33")):
        e.setup(f"ip -6 neigh flush dev {dev}", at=at)
    e.setup("ip -6 neigh flush dev eth0", at="pc")
    after = e.tcp(V6, 80)
    out = e.run("ip -6 neigh", at="pc", keep="2001").out
    e.fact(before=PASS(before), after=PASS(after), ipv4=PASS(e.tcp(V4, 80)), neighbour="not found" if re.search(r"2001:db8:10::1 .*(FAILED|INCOMPLETE)", out) else "?")
    e.run("nft list table inet a", keep="counter")


@example("09-06", kind="fail", closed_to="IPv6", small="pass", big="blocked")
def path_mtu(e):
    """IPv6 routers do not cut packets. Without the ICMPv6 message Packet Too Big a large answer never arrives."""
    e.setup("ip link set dev ens33 mtu 1300", "nft add table inet a", "nft 'add chain inet a out { type filter hook output priority 0; policy accept; }'", "nft add rule inet a out icmpv6 type packet-too-big counter drop", fold=False)
    small = e.run("ping -c 1 -W 1 -s 1000 2001:db8:50::50", at="pc", keep="transmitted|from|too big|Too big").rc == 0
    big = e.run("ping -c 1 -W 1 -M do -s 1400 2001:db8:50::50", at="pc", keep="transmitted|from|too big|Too big")
    e.fact(closed_to="IPv6", small=PASS(small), big=PASS(big.rc == 0))
    e.run("nft list table inet a", keep="counter")
    e.setup("nft delete table inet a", fold=False)
    e.run("ping -c 1 -W 1 -M do -s 1400 2001:db8:50::50", at="pc", keep="transmitted|from|too big|Too big")


@example("09-07", env="lab", table="inet", nat_v4_only=True, icmpv6_rule=True, default="both")
def fac_table(e):
    """FAC's own table is of the family inet: the last rule has no family, NAT names IPv4."""
    out = e.run("nft list table inet fac", keep=r"^table|icmpv6|fac:nat|fac:sys:fwd-default|fac:pol:10.$").out
    last = next(x for x in out.split("\n") if "fac:sys:fwd-default" in x and "drop" in x)
    e.fact(table=re.search(r"table (\w+) fac", out).group(1), nat_v4_only=all("ipv4" in x or "ip saddr" in x for x in out.split("\n") if "fac:nat" in x),
           icmpv6_rule="fac:sys:icmpv6" in out, default="both" if "ip saddr" not in last and "nfproto" not in last else "one")

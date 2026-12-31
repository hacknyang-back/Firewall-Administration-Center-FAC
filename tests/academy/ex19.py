"""Unit 19: one possible answer of the project, checked with packets in the Practice Lab. A wrong port is put in, found and repaired."""
import re

from evidence import example

PASS = lambda ok: "pass" if ok else "blocked"
ALLOW = {"enabled": True, "action": "accept", "log": False}


def design(c):
    """the six requirements of the project as objects and policies; NAT 100 and 200 of the practice configuration stay"""
    c["addresses"] += [{"name": "ADMIN_PC", "type": "host", "value": ["192.168.10.10"]}, {"name": "DNS_OK", "type": "host", "value": ["203.0.113.50"]}]
    c["policies"] = [
        {**ALLOW, "id": 10, "name": "staff-web", "src_zone": "LAN", "dst_zone": "WAN", "src": ["LAN_NET"], "dst": ["any"], "service": ["HTTP", "HTTPS"]},
        {**ALLOW, "id": 11, "name": "staff-dns", "src_zone": "LAN", "dst_zone": "WAN", "src": ["LAN_NET"], "dst": ["DNS_OK"], "service": ["DNS", "DNS_TCP"]},
        {**ALLOW, "id": 20, "name": "admin-ssh", "src_zone": "LAN", "dst_zone": "DMZ", "src": ["ADMIN_PC"], "dst": ["WEB_SRV"], "service": ["SSH"], "log": True},
        {**ALLOW, "id": 30, "name": "public-web", "src_zone": "WAN", "dst_zone": "DMZ", "src": ["any"], "dst": ["WEB_SRV"], "service": ["WEB_ALT"], "log": True},
        {**ALLOW, "id": 90, "name": "dmz-to-lan", "src_zone": "DMZ", "dst_zone": "LAN", "src": ["any"], "dst": ["any"], "service": ["any"], "action": "drop", "log": True}]


def port(e, at, dst, p, src=""):
    return PASS(e.run(f"nc -v -z -w 2 {src and '-s ' + src + ' '}{dst} {p}", at=at).rc == 0)


def second_pc(e):
    """another PC of the LAN: a second address on the same machine"""
    e.run("ip addr replace 192.168.10.20/24 dev eth0", at="pc", fold=True)



@example("19-01", env="lab", web="pass", dns="pass", other_dns="blocked", public_web="pass", to_firewall="blocked", admin_ssh="pass", staff_ssh="blocked",
         dmz_to_lan="blocked", every_policy_counted=True)
def the_eight_checks(e):
    e.world.apply(design)
    second_pc(e)
    e.fact(web=PASS(e.tcp("203.0.113.60", 80)),
           dns=PASS("status: NOERROR" in e.run("dig +time=2 +tries=1 www.example.com @203.0.113.50", at="pc", keep="status|^www").out),
           other_dns=PASS("status:" in e.run("dig +time=2 +tries=1 www.example.com @203.0.113.60", at="pc", keep="status|timed out").out),
           public_web=PASS(e.tcp("203.0.113.1", 80, at="web")), to_firewall=port(e, "web", "203.0.113.1", 22),
           admin_ssh=port(e, "pc", "172.16.10.10", 22), staff_ssh=port(e, "pc", "172.16.10.10", 22, "192.168.10.20"), dmz_to_lan=port(e, "dmz", "192.168.10.10", 22))
    out = e.run("nft list chain inet fac forward", keep="fac:pol:|fwd-default").out
    e.fact(every_policy_counted=all(re.search(rf'packets [1-9]\d* .*"fac:{k}"', out) for k in ("pol:10", "pol:11", "pol:20", "pol:30", "pol:90")))


@example("19-02", env="lab", snat="203.0.113.1", dnat="172.16.10.10:8080")
def nat_both_ways(e):
    """The addresses before and after NAT, read from the connection table."""
    e.world.apply(design)
    e.tcp("203.0.113.60", 80)
    e.tcp("203.0.113.1", 80, at="web")
    lines = e.run("conntrack -L -p tcp", keep="^tcp.*dport=80 ").out.split("\n")
    out = next(x for x in lines if " src=192.168.10.10 " in x)
    into = next(x for x in lines if " dst=203.0.113.1 " in x and "src=172.16.10.10" in x)
    e.fact(snat=re.findall(r"dst=(\S+)", out)[1], dnat=re.findall(r"src=(\S+)", into)[1] + ":" + re.findall(r"sport=(\d+)", into)[1])


@example("19-03", env="lab", kind="fail", broken="blocked", dnat_counted=True, default_counted=True, repaired="pass")
def wrong_port(e):
    """The policy for the public web allows port 80, the port before DNAT."""
    def fault(c):
        design(c)
        next(p for p in c["policies"] if p["id"] == 30)["service"] = ["HTTP"]
    e.world.apply(fault)
    b = e.tcp("203.0.113.1", 80, at="web")
    out = e.run("nft list table inet fac", keep="fac:nat:100|fac:pol:30|fwd-default").out
    e.world.apply(design)
    r = e.tcp("203.0.113.1", 80, at="web")
    e.fact(broken=PASS(b), dnat_counted=bool(re.search(r'packets [1-9].*fac:nat:100', out)), default_counted=bool(re.search(r'packets [1-9].*fwd-default', out)), repaired=PASS(r))


@example("19-04", env="lab", kind="fail", staff_before="pass", staff_after="blocked", admin_after="pass")
def narrower(e):
    """The practice configuration lets every PC of the LAN open SSH to the DMZ. The design allows the admin PC only."""
    e.world.apply()
    second_pc(e)
    a = port(e, "pc", "172.16.10.10", 22, "192.168.10.20")
    e.world.apply(design)
    e.fact(staff_before=a, staff_after=port(e, "pc", "172.16.10.10", 22, "192.168.10.20"), admin_after=port(e, "pc", "172.16.10.10", 22))

"""Unit 14: the part of the design that exists in the Practice Lab (WAN, LAN, DMZ). SERVER, MGMT and GUEST are on paper only."""
import re

from evidence import example

PASS = lambda ok: "pass" if ok else "blocked"


def port(e, at, dst, p):
    return PASS(e.run(f"nc -v -z -w 2 {dst} {p}", at=at).rc == 0)


@example("14-01", env="lab", public_web="pass", dmz_to_lan="blocked", staff_web="pass", staff_ssh_out="blocked")
def as_designed(e):
    e.fact(public_web=PASS(e.tcp("203.0.113.1", 80, at="web")), dmz_to_lan=port(e, "dmz", "192.168.10.10", 22),
           staff_web=PASS(e.tcp("203.0.113.60", 80)), staff_ssh_out=port(e, "pc", "203.0.113.50", 22))


@example("14-02", env="lab", kind="fail", dmz_to_lan="pass", counted=True)
def one_wide_rule(e):
    """A policy "DMZ to LAN, everything" that was meant for one afternoon."""
    def change(c):
        c["policies"].insert(0, {"id": 5, "name": "temporary", "src_zone": "DMZ", "dst_zone": "LAN", "src": ["any"], "dst": ["any"], "service": ["any"], "action": "accept"})
    e.world.apply(change)
    r = port(e, "dmz", "192.168.10.10", 22)
    e.fact(dmz_to_lan=r, counted=bool(re.search(r"packets [1-9]", e.run("nft list table inet fac", keep="fac:pol:5").out)))


@example("14-03", kind="answer", same_network="direct", other_network="through the firewall")
def same_network(e):
    """Two PCs of one network talk without the firewall."""
    way = lambda ip: "through the firewall" if " via 192.168.10.1 " in e.run(f"ip route get {ip}", at="pc").out else "direct"
    e.fact(same_network=way("192.168.10.20"), other_network=way("203.0.113.50"))

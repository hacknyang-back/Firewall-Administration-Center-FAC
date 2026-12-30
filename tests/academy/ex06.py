"""Unit 06: policies. Order, default, drop and reject, objects: FAC's simulator and the real packet of the Practice Lab, side by side."""
import re

from evidence import example
from labcase import case, judge

WEB, SSH, TLS = ("203.0.113.50", 80), ("203.0.113.50", 22), ("203.0.113.50", 443)       # the Lab server speaks plain HTTP on 443: a policy looks at the port only


def pol(c, id, name, service, action="accept", **more):
    """a policy LAN -> WAN, the rest as in policy 10 of the baseline"""
    return {**c["policies"][0], "id": id, "name": name, "service": service, "action": action, "log": False, "comment": "", **more}


def only(*rules):
    def change(c):
        c["policies"] = [pol(c, *r[:3], **(r[3] if len(r) > 3 else {})) for r in rules]
    return change


def verdict(rec):
    return ["pass" if rec["real"]["pass"] else "blocked", rec["sim"].get("policy")]


ALL, NO_TLS = (1, "allow-all", ["any"]), (2, "block-https", ["HTTPS"], {"action": "drop"})


@example("06-01", env="lab", kind="answer", https=["pass", "1 allow-all"], http=["pass", "1 allow-all"], ssh=["pass", "1 allow-all"], agree=True)
def wide_first(e):
    swap(e, ALL, NO_TLS)


@example("06-02", env="lab", kind="answer", https=["blocked", "2 block-https"], http=["pass", "1 allow-all"], ssh=["pass", "1 allow-all"], agree=True)
def narrow_first(e):
    swap(e, NO_TLS, ALL)


def swap(e, *rules):
    e.world.apply(only(*rules))
    got = {"https": case(e, *TLS), "http": case(e, *WEB), "ssh": case(e, *SSH)}
    e.fact(**{k: verdict(r) for k, r in got.items()}, agree=all((r["sim"]["verdict"] == "accept") == r["real"]["pass"] for r in got.values()))
    e.run("nft list chain inet fac forward", keep=r"fac:pol:")


@example("06-03", env="lab", web=["pass", "10 LAN-to-Internet-Web"])
def first_policy(e):
    e.fact(web=verdict(case(e, *WEB)))
    e.run("nft list chain inet fac forward", keep=r"fac:pol:10.$|fwd-default")


@example("06-04", env="lab", kind="fail", ssh=["blocked", None], by=["fac:sys:fwd-default"])
def default_drop(e):
    r = case(e, *SSH)
    e.fact(ssh=verdict(r), by=[k for k in r["hits"] if k.endswith("fwd-default")])
    e.run("nft list chain inet fac forward", keep=r"fac:pol:10.$|fwd-default")


@example("06-05", env="lab", kind="fail", drop_rc=28, reject_rc=7)
def drop_and_reject(e):
    for action in ("drop", "reject"):
        e.world.apply(only((1, f"{action}-ssh", ["SSH"], {"action": action})))
        r = case(e, *SSH)
        e.fact(**{f"{action}_rc": r["real"]["rc"]})
        e.run("nft list chain inet fac forward", keep=r"fac:pol:1.$")


@example("06-06", env="lab", kind="answer", ssh=["pass", "3 allow-ssh"], in_kernel=False)
def disabled(e):
    """A policy that is switched off is not loaded: the next one that matches decides."""
    e.world.apply(only((2, "block-ssh", ["SSH"], {"action": "drop", "enabled": False}), (3, "allow-ssh", ["SSH"])))
    e.fact(ssh=verdict(case(e, *SSH)))
    e.fact(in_kernel="fac:pol:2\"" in e.run("nft list chain inet fac forward", keep=r"fac:pol:|fwd-default").out)


@example("06-07", env="lab", kind="answer", tcp="pass", ping="blocked", lines=["tcp", "udp"])
def any_with_port(e):
    """Protocol any with a port means TCP and UDP of that port. Ping has no port and does not match."""
    def change(c):
        c["services"].append({"name": "PORT_80", "protocol": "any", "ports": ["80"], "description": ""})
        only((1, "allow-port-80", ["PORT_80"]))(c)
    e.world.apply(change)
    tcp = case(e, *WEB)
    ping = e.run("ping -c 1 -W 1 203.0.113.50", at="pc", keep="transmitted|from")
    out = e.run("nft list chain inet fac forward", keep=r"fac:pol:1.$").out
    out = "\n".join(x for x in out.split("\n") if "fac:pol:1\"" in x)
    e.fact(tcp=verdict(tcp)[0], ping="pass" if ping.rc == 0 else "blocked", lines=sorted(p for p in ("tcp", "udp") if re.search(rf"\b{p}\b", out)))


@example("06-08", env="lab", v4=True, v6=True, separate=True)
def families(e):
    """An address group with an IPv4 and an IPv6 network becomes one rule for each family."""
    def change(c):
        c["addresses"] += [{"name": "OFFICE4", "type": "network", "value": ["198.51.100.0/24"], "description": ""}, {"name": "OFFICE6", "type": "network", "value": ["2001:db8:20::/64"], "description": ""},
                           {"name": "OFFICE", "type": "group", "value": ["OFFICE4", "OFFICE6"], "description": ""}]
        only((1, "allow-office", ["HTTPS"], {"dst": ["OFFICE"], "src": ["any"]}))(c)
    e.world.apply(change)
    lines = [x for x in e.run("nft list chain inet fac forward", keep=r"fac:pol:1.$").out.split("\n") if 'fac:pol:1"' in x]
    v4, v6 = [x for x in lines if "198.51.100" in x], [x for x in lines if "2001:db8" in x]
    e.fact(v4=bool(v4), v6=bool(v6), separate=not set(v4) & set(v6))


@example("06-09", env="lab", kind="fail", ssh=["pass", None])
def default_accept(e):
    """The default action is a setting. Set to accept, what nobody wrote down passes."""
    e.world.apply(lambda c: c["settings"].update(default_forward_policy="accept"))
    e.fact(ssh=verdict(case(e, *SSH)))
    e.run("nft list chain inet fac forward", keep=r"fac:pol:10.$|fwd-default|hook")


@example("06-10", env="lab", kind="answer", to_dmz="pass", back="blocked", back_by="90 DMZ-to-LAN-Deny", out="blocked")
def zones(e):
    """The office may open the DMZ server. The DMZ server may neither open the office nor go out."""
    there = case(e, "172.16.10.10", 8080)
    back = case(e, "192.168.10.10", 22, at="dmz")
    out = case(e, *WEB, at="dmz")
    e.fact(to_dmz=verdict(there)[0], back=verdict(back)[0], back_by=verdict(back)[1], out=verdict(out)[0])
    e.run("nft list chain inet fac forward", keep=r"fac:pol:(20|90).$|fwd-default")

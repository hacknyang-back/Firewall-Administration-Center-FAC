"""Unit 13: a limit on the bandwidth, measured. In the Practice Lab, on virtual interfaces: the numbers without a limit say how fast this computer
copies memory, not what a network card can do. Stored facts are ranges, because every run gives slightly other numbers."""
import re
import subprocess
import time

from evidence import ENV, example, private

GET = "curl -s -o /dev/null -w '%{{speed_download}}' {m}http://203.0.113.{ip}:{port}/bulk | awk '{{printf \"%.2f Mbit/s\\n\", $1*8/1000000}}'"


def cmd(port=80, m="", ip=60):
    return GET.format(m=m, port=port, ip=ip)


def speed(e, **kw):
    return float(re.search(r"([\d.]+) Mbit", e.run(cmd(), at="pc", **kw).out).group(1))


def limit(mbit=10, leaf="auto", classes=None, **more):
    def change(c):
        c["qos"].update(enabled=True, interface="ens34", bandwidth_mbit=mbit, leaf_qdisc=leaf,
                        classes=classes or [{"name": "Web", "rate_mbit": 6, "ceil_mbit": mbit, "match_service": ["HTTP"]}], **more)
    return change


@example("13-01", env="lab", before=True, during=True, after=True)
def before_during_after(e):
    """The download direction leaves the firewall at ens34, so the limit sits there."""
    b = speed(e)
    e.world.apply(limit())
    e.run("tc class show dev ens34")
    d = [speed(e, hide=i > 0) for i in range(3)]
    e.run("tc -s qdisc show dev ens34", keep="qdisc|dropped")
    e.world.apply()
    a = speed(e)
    e.data["mbps"] = {"before": b, "during": d, "after": a}
    e.fact(before=b > 100, during=all(8.5 < x < 10.2 for x in d), after=a > 100)


def under_load(e, leaf):
    """ping while a download fills the 10 Mbit line"""
    e.world.apply(limit(leaf=leaf, classes=[{"name": "All", "rate_mbit": 10, "ceil_mbit": 10, "match_address": ["203.0.113.60/32"]}]))
    e.run("tc qdisc show dev ens34", keep="1:|parent")
    down = subprocess.Popen(["ip", "netns", "exec", e.world.name("pc"), "sh", "-c", "curl -s -o /dev/null -m 6 http://203.0.113.60/bulk; curl -s -o /dev/null -m 6 http://203.0.113.60/bulk"], env=ENV)
    time.sleep(1.5)
    out = e.run("ping -q -c 10 -i 0.2 203.0.113.60", at="pc", keep="transmitted|rtt").out
    down.kill()
    down.wait()
    return float(re.search(r"= [\d.]+/([\d.]+)/", out).group(1))


@example("13-02", env="lab", kind="fail", waits=True)
def long_queue(e):
    ms = under_load(e, "pfifo")
    e.data["avg_ms"] = ms
    e.fact(waits=ms > 40)


@example("13-03", env="lab", waits=False)
def short_queue(e):
    ms = under_load(e, "fq_codel")
    e.data["avg_ms"] = ms
    e.fact(waits=ms > 40)


@example("13-04", env="lab", kind="answer", important="more", sum_is_limit=True)
def two_classes(e):
    """Two downloads at once: port 80 has a rate of 8, port 443 a rate of 1; both may use 10 when the line is free.
    The server of the Lab speaks plain HTTP on 443 as well; only the port matters here."""
    e.world.apply(limit(classes=[{"name": "Work", "rate_mbit": 8, "ceil_mbit": 10, "priority": 1, "match_service": ["HTTP"]},
                                 {"name": "Backup", "rate_mbit": 1, "ceil_mbit": 10, "priority": 5, "match_service": ["HTTPS"]}]))
    e.run("tc class show dev ens34")
    alone = float(re.search(r"([\d.]+) Mbit", e.run(cmd(443, "-m 3 "), at="pc").out).group(1))
    c = [cmd(80, "-m 3 "), cmd(443, "-m 3 ")]
    ps = [subprocess.Popen(["ip", "netns", "exec", e.world.name("pc"), "sh", "-c", x], stdout=subprocess.PIPE, text=True, env=ENV) for x in c]
    got = []
    for x, p in zip(c, ps):
        out = private(p.communicate(timeout=20)[0]).strip()
        got.append(float(out.split()[0]))
        e.steps.append({"at": "pc", "cmd": x, "out": out, "rc": 0})
    e.data["mbps"] = {"backup alone": alone, "work": got[0], "backup": got[1]}
    e.fact(important="more" if got[0] > 2 * got[1] else "?", sum_is_limit=7.5 < sum(got) < 10.5 and alone > 7.5)


@example("13-05", env="lab", kind="answer", limited=True, dropped=True)
def policing(e):
    """The same number without a queue: what is over the limit is dropped at once. Plain tc, not a function of FAC."""
    e.setup("tc qdisc add dev ens33 handle ffff: ingress", "tc filter add dev ens33 parent ffff: matchall action police rate 10mbit burst 100k conform-exceed drop", fold=False)
    s = speed(e)
    out = e.run("tc -s filter show dev ens33 parent ffff:", keep="police|dropped").out
    e.run("tc qdisc del dev ens33 ingress", hide=True)
    e.data["mbps"] = s
    e.fact(limited=s < 10.5, dropped=bool(re.search(r"dropped [1-9]", out)))


@example("13-06", env="lab", limited=True, ifb=True)
def ingress(e):
    """Shaping what comes in, with an IFB device."""
    def change(c):
        c["qos"].update(enabled=True, interface="ens33", bandwidth_mbit=100, ingress_enabled=True, ingress_mbit=10, classes=[])
    e.world.apply(change)
    out = e.run("tc qdisc show", keep="ens33|ifb").out
    s = speed(e)
    e.data["mbps"] = s
    e.fact(limited=8 < s < 10.5, ifb="ifb" in out)


@example("13-07", env="lab", marked=True)
def dscp(e):
    """FAC writes the mark, others may read it."""
    e.world.apply(limit(classes=[{"name": "Web", "rate_mbit": 6, "ceil_mbit": 10, "match_service": ["HTTP"], "set_dscp": "ef"}]))
    c = "tcpdump -n -v -t -c 1 -i ens34 'src port 80'"
    p = subprocess.Popen(["ip", "netns", "exec", e.world.name("fw"), "sh", "-c", c.replace("-t", "-t --immediate-mode", 1)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV)
    time.sleep(1)
    e.run("curl -s -o /dev/null http://203.0.113.60/", at="pc")
    out = re.sub(r"\s+", " ", private(p.communicate(timeout=8)[0])).strip()
    e.steps.append({"at": "fw", "cmd": c, "out": re.sub(r", cksum \S+ \(.*?\)|, options \[.*?\]", "", out), "rc": 0, "cut": True})
    e.fact(marked="tos 0xb8" in out)

"""Unit 15: my prediction, the simulator, the real packet, the evidence. Eight cases on the Practice Lab."""
import subprocess
import sys
import time
from pathlib import Path

from evidence import ENV, example

ZONE_IF = {"pc": "ens34", "web": "ens33", "dmz": "ens35"}
IP = {"pc": "192.168.10.10", "web": "203.0.113.50", "dmz": "172.16.10.10"}
HERE = Path(__file__).parent


def counters(e):
    return {k: v["packets"] for k, v in e.world.get("/api/counters?target=lab")["counters"].items() if not k.startswith("fac:log")}


def case(e, dst, port, at="pc", scheme="http"):
    """Simulator, then a real connection, then what moved. The same three the page shows beside the student's own prediction."""
    sim = e.world.post("/api/simulate", {"src": IP[at], "dst": dst, "proto": "tcp", "dport": port, "in_if": ZONE_IF[at], "target": "lab"})
    before = counters(e)
    r = e.run(f"curl -s -S -m 2 {'-k ' if scheme == 'https' else ''}{scheme}://{dst}:{port}/", at=at)
    now = counters(e)
    hits = {k: v - before.get(k, 0) for k, v in now.items() if v > before.get(k, 0) and k != "fac:sys:icmpv6"}
    ct = e.run(f"conntrack -L -p tcp --orig-dst {dst} --dport {port}", keep="^tcp").out
    ct = [x for x in ct.split("\n") if x.startswith("tcp")]
    rec = {"to": f"{IP[at]} -> {dst}:{port}", "sim": {k: sim.get(k) for k in ("verdict", "rule", "matched", "reason", "nat", "not_evaluated") if sim.get(k)},
           "real": {"pass": r.rc == 0, "rc": r.rc, "said": r.out.strip()[:200]}, "hits": hits, "sessions": len(ct)}
    e.data.setdefault("cases", []).append(rec)
    return rec


def judge(e, name, rec, *rules):
    """facts that have to stay the same: both answers, and which of ``rules`` counted"""
    e.fact(**{f"{name}_sim": rec["sim"]["verdict"], f"{name}_real": "pass" if rec["real"]["pass"] else "blocked",
              f"{name}_rules": sorted(r for r in rec["hits"] if r.startswith(("fac:pol", "fac:nat", "fac:app")) or r.endswith("fwd-default"))})


@example("15-01", env="lab", a_sim="accept", a_real="pass", a_rules=["fac:nat:200", "fac:pol:10"])
def allowed(e):
    judge(e, "a", case(e, "203.0.113.50", 80))
    e.run("nft list chain inet fac forward", keep="fac:pol:10.$|chain")


@example("15-02", env="lab", kind="fail", a_sim="drop", a_real="blocked", a_rules=["fac:sys:fwd-default"])
def denied(e):
    judge(e, "a", case(e, "203.0.113.50", 22))
    e.run("nft list chain inet fac forward", keep="fac:sys:fwd-default|chain")


WEB_DENY = {"id": 5, "name": "deny-web", "enabled": True, "service": ["HTTP"],
            "action": "drop", "log": False}


@example("15-03", env="lab", kind="answer", top_sim="drop", top_real="blocked", top_rules=["fac:pol:5"],
         below_sim="accept", below_real="pass", below_rules=["fac:nat:200", "fac:pol:10"])
def order(e):
    def put(at):
        def change(c):
            c["policies"].insert(at, {**c["policies"][0], **WEB_DENY})
        return change
    e.world.apply(put(0))
    judge(e, "top", case(e, "203.0.113.50", 80))
    e.world.apply(put(1))
    judge(e, "below", case(e, "203.0.113.50", 80))


@example("15-04", env="lab", kind="answer", inside_sim="drop", inside_real="blocked", inside_rules=["fac:pol:5"],
         outside_sim="accept", outside_real="pass", outside_rules=["fac:nat:200", "fac:pol:10"])
def ranges(e):
    """203.0.113.60/30 is .60 to .63: .63 is inside the narrow deny, .64 only inside the wide accept."""
    def change(c):
        c["addresses"].append({"name": "SITES_60_30", "type": "network", "value": ["203.0.113.60/30"], "description": ""})
        c["policies"].insert(0, {**c["policies"][0], **WEB_DENY, "dst": ["SITES_60_30"]})
    e.world.apply(change)
    judge(e, "inside", case(e, "203.0.113.63", 80))
    judge(e, "outside", case(e, "203.0.113.64", 80))
    e.run("nft list chain inet fac forward", keep="fac:pol:(5|10)|chain")


@example("15-05", env="lab", a_sim="accept", a_real="pass", a_rules=["fac:nat:100", "fac:pol:30"])
def nat_and_policy(e):
    judge(e, "a", case(e, "203.0.113.1", 80, at="web"))
    e.run("nft list table inet fac", keep="fac:nat:100|fac:pol:30|chain (prerouting|forward)")


@example("15-06", env="lab", kind="answer", first="answer", after="answer", new_sim="drop", new_real="blocked", new_rules=["fac:sys:fwd-default"])
def open_and_new(e):
    """A connection is open. Then its policy is taken away: the open one goes on, a new one is refused."""
    def allow(c):
        c["services"].append({"name": "ECHO9000", "protocol": "tcp", "ports": ["9000"], "description": ""})
        c["policies"].insert(0, {**c["policies"][0], **WEB_DENY, "id": 5, "name": "allow-echo", "service": ["ECHO9000"], "action": "accept"})
    e.world.apply(allow)
    ns = lambda at: ["ip", "netns", "exec", e.world.name(at), sys.executable, str(HERE / "serve6.py")]
    server = subprocess.Popen([*ns("web"), "echo", "9000"], env=ENV)
    fifo = Path(e.world.dir) / "say"
    subprocess.run(["mkfifo", str(fifo)], check=True)
    time.sleep(0.5)
    talk = subprocess.Popen([*ns("pc"), "hold", "203.0.113.50", "9000", str(fifo)], stdout=subprocess.PIPE, text=True, env=ENV)
    try:
        assert talk.stdout.readline().strip() == "open"
        with open(fifo, "w") as f:
            def say(w):
                f.write(w + "\n")
                f.flush()
                return talk.stdout.readline().strip()
            one = say("before")
            e.run("conntrack -L -p tcp --dport 9000", keep="^tcp")
            e.world.apply(fresh=False)                              # the policy is gone, the open connection is not touched
            before = counters(e)
            two = say("after")
            est = counters(e)["fac:sys:est"] - before["fac:sys:est"]
            e.data["open"] = {"before": one, "after": two, "est_packets": est}
            e.fact(first=one.split(":")[0], after=two.split(":")[0])
            judge(e, "new", case(e, "203.0.113.50", 9000))
    finally:
        for p in (talk, server):
            p.kill()
            p.wait()
        fifo.unlink()


@example("15-07", env="lab", kind="answer", a_sim="accept", a_real="blocked", a_not_evaluated=["app_control"])
def outside_the_simulator(e):
    def change(c):
        c["app_control"].update(enabled=True, rules=[{"app": "streamcat", "action": "block", "src_zone": "any", "src": ["any"], "enabled": True, "comment": ""}])
    e.world.apply(change)
    r = case(e, "203.0.113.62", 443)
    judge(e, "a", r)
    e.fact(a_not_evaluated=r["sim"].get("not_evaluated"))
    e.run("nft list chain inet fac app_control", keep="chain|comment")


@example("15-08", env="lab", kind="fail", a_sim="accept", a_real="blocked", a_rules=[], nothing_counted=True, repaired="pass")
def never_arrived(e):
    """The PC has a wrong gateway: the packet never reaches the firewall, and no counter of the firewall moves."""
    e.run("ip route replace default via 192.168.10.254", at="pc")
    try:
        r = case(e, "203.0.113.50", 80)
        judge(e, "a", r)
        e.fact(nothing_counted=r["hits"] == {})
        e.run("ip route get 203.0.113.50", at="pc")
        e.run("ip neigh", at="pc", keep="254")
    finally:
        e.run("ip route replace default via 192.168.10.1", at="pc")
    e.fact(repaired="pass" if e.tcp("203.0.113.50", 80) else "blocked")

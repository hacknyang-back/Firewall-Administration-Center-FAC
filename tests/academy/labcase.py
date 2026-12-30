"""One connection in the Practice Lab: what the simulator says, what the packet does, which counters moved."""
ZONE_IF = {"pc": "ens34", "web": "ens33", "dmz": "ens35"}
IP = {"pc": "192.168.10.10", "web": "203.0.113.50", "dmz": "172.16.10.10"}


def counters(e):
    return {k: v["packets"] for k, v in e.world.get("/api/counters?target=lab")["counters"].items() if not k.startswith("fac:log")}


def decided(sim):
    """the policy that decided, from the simulator's own list"""
    return next(({"policy": f"{x['policy']} {x['name']}"} for s in sim["steps"] for x in s.get("evaluated", []) if x["match"]), {})


def case(e, dst, port, at="pc", scheme="http"):
    """Simulator, then a real connection, then what moved. The same three the page shows beside the student's own prediction."""
    sim = e.world.post("/api/simulate", {"src": IP[at], "dst": dst, "proto": "tcp", "dport": port, "in_if": ZONE_IF[at], "target": "lab"})
    before = counters(e)
    r = e.run(f"curl -s -S -m 2 {'-k ' if scheme == 'https' else ''}{scheme}://{dst}:{port}/", at=at)
    now = counters(e)
    hits = {k: v - before.get(k, 0) for k, v in now.items() if v > before.get(k, 0) and k != "fac:sys:icmpv6"}
    ct = e.run(f"conntrack -L -p tcp --orig-dst {dst} --dport {port}", keep="^tcp").out
    ct = [x for x in ct.split("\n") if x.startswith("tcp")]
    rec = {"to": f"{IP[at]} -> {dst}:{port}", "sim": {**{k: sim.get(k) for k in ("verdict", "reason", "not_evaluated") if sim.get(k)}, **decided(sim)},
           "real": {"pass": r.rc == 0, "rc": r.rc, "said": r.out.strip()[:200]}, "hits": hits, "sessions": len(ct)}
    e.data.setdefault("cases", []).append(rec)
    return rec


def judge(e, name, rec, *rules):
    """facts that have to stay the same: both answers, and which of ``rules`` counted"""
    e.fact(**{f"{name}_sim": rec["sim"]["verdict"], f"{name}_real": "pass" if rec["real"]["pass"] else "blocked",
              f"{name}_rules": sorted(r for r in rec["hits"] if r.startswith(("fac:pol", "fac:nat", "fac:app")) or r.endswith("fwd-default"))})

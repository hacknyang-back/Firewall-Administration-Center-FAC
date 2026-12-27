"""Grade the simulator and the real kernel against the answer sheet (oracle.py).

    FAC_RUN=tests/truth/grade.py tests/agent/run_rootless.sh --cases 200 --packets 40 --seed 1 --out truth.json

What is counted, each on its own: ``leaked`` (had to be stopped, went through), ``wrongly_stopped`` (had to go through),
``wrong_address`` (went through with other addresses, ports or on another interface), ``wrong_rule`` (right result, but
another rule than the one that is said to decide)."""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import time
from dataclasses import replace
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":      # --code <folder>: grade the FAC of another folder (an older version) with this answer sheet
    code = sys.argv[sys.argv.index("--code") + 1] if "--code" in sys.argv else ROOT
    sys.path[:0] = [str(Path(code) / "backend"), str(ROOT / "tests")]

from truth import make  # noqa: E402
from truth.oracle import Answer, Pkt, answer  # noqa: E402

KINDS = ("leaked", "wrongly_stopped", "wrong_address", "wrong_rule")


def compare(want: Answer, went: bool, where: tuple | None, rule: str | None) -> str | None:
    """The kind of mistake, or None."""
    through = want.verdict == "accept"
    if went and not through:
        return "leaked"
    if through and not went:
        return "wrongly_stopped"
    if through and where and where != (want.out_if, want.src, want.dst, want.dport):
        return "wrong_address"
    if rule is not None and rule != want.rule:
        return "wrong_rule"
    return None


# ---------------------------------------------------------------- the simulator
def simulator(cfg, p: Pkt, blocked=()) -> tuple[bool, tuple | None, str | None, str]:
    """(went through, where, rule, verdict) as the simulator says. ``cfg`` is a FacConfig."""
    from fac.engine.simulator import Packet, simulate
    from ipaddress import ip_address

    def route(dst):
        ip = ip_address(dst)
        return next((i for i, own in make.WORLD.own.items() if ip in own), None) or make.WORLD.out(ip)
    args = (cfg, Packet(p.src, p.dst, p.proto, p.sport, None if p.proto == "icmp" else p.dport, p.in_if), route, lambda i: make.LINKS[i][0] if i in make.LINKS else None)
    try:
        r = simulate(*args, own={str(a) for v in make.WORLD.own.values() for a in v},
                     blocked=lambda src, dst: "fac:ips:block-src" if src in blocked else "fac:ips:block-dst" if dst in blocked else None)
    except TypeError:       # up to 0.5.1 it only knew one address of each interface
        r = simulate(*args)
    rule = next((s["rule"] for s in r["steps"] if s["stage"] == "filter"), None)
    f = r["final"]
    out = next((s["out_if"] for s in r["steps"] if s.get("out_if")), None)
    return r["verdict"] == "accept", (out, f["src"], f["dst"], f["dport"] or 0), rule, r["verdict"]


def grade_simulator(cfg, raw: dict, pkts: list[Pkt], blocked=()) -> list[dict]:
    bad = []
    for p in pkts:
        if not p.opens or p.known:
            continue            # the simulator only speaks about new connections
        want = answer(raw, p, make.WORLD, blocked)
        try:
            went, where, rule, verdict = simulator(cfg, p, blocked)
        except Exception as e:  # noqa: BLE001 - a crash is a wrong answer
            bad.append({"kind": "wrongly_stopped" if want.verdict == "accept" else "wrong_rule", "packet": vars_of(p), "want": vars_of(want), "got": f"{type(e).__name__}: {e}"})
            continue
        if want.verdict.startswith("local"):
            kind = None if verdict == "local" else "leaked" if went else "wrong_rule"
        elif verdict == "local":
            kind = "wrongly_stopped" if want.verdict == "accept" else "wrong_rule"
        else:
            kind = compare(want, went, where, rule)
            if kind is None and verdict != want.verdict:
                kind = "wrong_rule"
        if kind:
            bad.append({"kind": kind, "packet": vars_of(p), "want": vars_of(want), "got": [verdict, rule, where]})
    return bad


def vars_of(x) -> dict:
    return {k: v for k, v in vars(x).items() if v not in (None, "", ())}


# ---------------------------------------------------------------- the kernel
def _expected(want: Answer) -> dict[str, int]:
    out = {r: 1 for r in want.seen}
    if want.rule:
        out[want.rule] = 1
    for n in (want.dnat, want.snat):
        if n:
            out[f"fac:nat:{n}"] = 1
    return out


IGNORE = ("fac:log:", "fac:sys:est", "fac:sys:in-est", "?")


def _count(counters: dict[str, int]) -> dict[str, int]:
    # an app rule may name its app in two ways (address and port); a packet that fits both is counted for both
    return {k: 1 if k.startswith("fac:app:") else v for k, v in counters.items() if not k.startswith(IGNORE)}


def grade_kernel(wire, script: str, raw: dict, pkts: list[Pkt], blocked: tuple = (), minute: int = 0) -> list[dict]:
    """Send all packets, look at the cables and at the counters; when the counters do not add up, ask again one by one."""
    def fresh():
        err = wire.load(script)
        if err:
            raise ValueError(f"the kernel refused the ruleset: {err[:800]}")
        wire.block(*blocked)

    def once(some: list[Pkt]):
        frames, wants, sent = [], {}, {}
        for p in some:
            t, sport = wire.number()
            q = replace(p, sport=sport)
            wants[t], sent[t] = answer(raw, q, make.WORLD, blocked, minute), q
            frames.append((p.in_if, t, wire.frame(q, t)))
        return wants, sent, wire.send(frames)

    fresh()
    wants, sent, seen = once(pkts)
    bad = []
    for t, want in wants.items():
        got = seen[t]
        q = sent[t]
        where = None
        if got.out:
            dev, src, dst, sport, dport = got.out[0]
            where = (dev, src, dst, dport)
        kind = compare(want, bool(got.out), where, None)
        if kind:
            bad.append({"kind": kind, "packet": vars_of(replace(q, sport=0)), "want": vars_of(want), "got": [list(o) for o in got.out], "_p": replace(q, sport=0)})
    total: dict[str, int] = {}
    for want in wants.values():
        for k, n in _expected(want).items():
            total[k] = total.get(k, 0) + n
    if _count(wire.counters()) != _count(total):
        known = {b["_p"] for b in bad}
        for p in pkts:
            if replace(p, sport=0) in known:
                continue
            fresh()
            w, s, _ = once([p])
            want = next(iter(w.values()))
            have = _count(wire.counters())
            if have != _count(_expected(want)):
                bad.append({"kind": "wrong_rule", "packet": vars_of(p), "want": vars_of(want), "got": have})
    # the answers find their way back, with the addresses the client knows
    back = []
    for t, want in wants.items():
        got = seen[t]
        if want.verdict == "accept" and got.out:
            dev, src, dst, sport, dport = got.out[0]
            back.append((t, dev, wire.frame(Pkt(dev, dst, src, sent[t].proto, dport if sent[t].proto != "icmp" else sport, sport), t, flags=0x12, echo_reply=True)))
    if back and not bad:
        wire.replying = True
        replies = wire.send([(dev, t, f) for t, dev, f in back])
        wire.replying = False
        for t, _, _ in back:
            q, out = sent[t], replies[t].out
            if q.proto == "tcp" and not q.opens:
                continue
            good = [q.in_if, q.dst, q.src]
            if not out or list(out[0][:3]) != good or q.proto != "icmp" and out[0][3:] != (q.dport, q.sport):
                bad.append({"kind": "wrongly_stopped" if not out else "wrong_address", "packet": vars_of(q), "want": f"the answer reaches {good}", "got": [list(o) for o in out]})
    for b in bad:
        b.pop("_p", None)
    return bad


def grade_open(wire, first: str, raw: dict, second: str, raw2: dict, pkts: list[Pkt], blocked: tuple = ()) -> tuple[int, list[dict]]:
    """Connections that were opened under the first rules go on under the second ones: same NAT, other policies."""
    err = wire.load(first)
    if err:
        raise ValueError(f"the kernel refused the ruleset: {err[:800]}")
    flows, frames = {}, []
    for p in pkts:
        want = answer(raw, p, make.WORLD)
        if p.opens and want.verdict == "accept":
            t, sport = wire.number()
            flows[t] = replace(p, sport=sport)
            frames.append((p.in_if, t, wire.frame(flows[t], t)))
    seen = wire.send(frames)
    back = []
    for t, q in flows.items():
        if seen[t].out:
            dev, src, dst, sport, dport = seen[t].out[0]
            back.append((dev, t, wire.frame(Pkt(dev, dst, src, q.proto, dport if q.proto != "icmp" else sport, sport), t, flags=0x12, echo_reply=True)))
    wire.replying = True
    answered = {t for t, s in wire.send(back).items() if s.out} if back else set()
    wire.replying = False
    err = wire.load(second)
    if err:
        raise ValueError(f"the kernel refused the ruleset: {err[:800]}")
    wire.block(*blocked)
    frames, wants = [], {}
    for t in answered:
        q = replace(flows[t], known=True)
        n, _ = wire.number()
        wants[n] = (q, answer(raw2, q, make.WORLD, blocked))
        frames.append((q.in_if, n, wire.frame(q, n)))
    bad = []
    got = wire.send(frames) if frames else {}
    for n, (q, want) in wants.items():
        where = (*got[n].out[0][:3], got[n].out[0][4]) if got[n].out else None
        kind = compare(want, bool(where), where, None)
        if kind:
            bad.append({"kind": kind, "packet": vars_of(q), "want": vars_of(want), "got": [list(o) for o in got[n].out]})
    return len(wants), bad


def set_clock(r: random.Random) -> int:
    """Move this process (and nft) to a time zone in which it is now, for example, 23:59. Returns the local minute of the week."""
    if (left := 60 - time.time() % 60) < 12:
        time.sleep(left + .1)       # a case must not run over the end of a minute
    utc = int(time.time() // 60) % 1440
    ahead = (r.choice((0, 1, 60, 719, 720, 1438, 1439, r.randrange(1440))) - utc + 720) % 1440 - 720
    os.environ["TZ"] = f"XXX{'-' if ahead >= 0 else '+'}{abs(ahead) // 60:02d}:{abs(ahead) % 60:02d}"      # POSIX counts to the west
    time.tzset()
    now = datetime.now()
    return now.weekday() * 1440 + now.hour * 60 + now.minute


def run(cases: int, count: int, seed: int, wire=None, apps: bool = False, blocks: bool = False, until: float = float("inf"),
        clock: bool = False, opened: bool = False) -> dict:
    zone = os.environ.get("TZ")
    try:
        return _run(cases, count, seed, wire, apps or clock, blocks, until, clock, opened)
    finally:
        os.environ.pop("TZ", None) if zone is None else os.environ.__setitem__("TZ", zone)
        time.tzset()


def _run(cases, count, seed, wire, apps, blocks, until, clock, opened) -> dict:
    from fac.compiler.nft import CompileError, compile_config
    from fac.models import FacConfig
    res = {"cases": 0, "packets": 0, "refused_configs": 0, "expected": {}, "simulator": dict.fromkeys(KINDS, 0), "kernel": dict.fromkeys(KINDS, 0), "examples": []}
    for n in range(cases):
        if time.monotonic() > until:
            break
        r = random.Random(f"{seed}:{n}")
        raw = make.config(r, apps)
        minute = 0
        if clock:
            minute = set_clock(r)
            make.schedules(r, raw, minute)
        cfg = FacConfig.model_validate(raw)
        pkts = make.packets(r, raw, count)
        blocked = tuple(dict.fromkeys(r.choice(pkts).src if r.random() < .5 else r.choice(pkts).dst for _ in range(2))) if blocks else ()
        blocked = tuple(b for b in blocked if not make.WORLD.is_own(__import__("ipaddress").ip_address(b)))
        res["cases"] += 1
        res["packets"] += len(pkts)
        if opened:
            raw2 = {**make.config(r, apps), "nat": raw["nat"], "addresses": raw["addresses"], "zones": raw["zones"]}
            known = {a["name"] for a in raw["addresses"]}
            for x in raw2["policies"] + (raw2.get("app_control") or {}).get("rules", []):
                assert known >= {n for k in ("src", "dst") for n in x.get(k) or [] if n != "any"}
            try:
                many, bads = grade_open(wire, compile_config(cfg).script, raw, compile_config(FacConfig.model_validate(raw2)).script, raw2, pkts, blocked)
            except (ValueError, CompileError) as e:
                many, bads = 0, []
                res["refused_configs"] += 1
                res["examples"].append({"who": "kernel", "case": f"{seed}:{n}", "kind": "refused", "got": str(e)})
            res["expected"]["open"] = res["expected"].get("open", 0) + many
            for b in bads:
                res["kernel"][b["kind"]] += 1
                res["examples"].append({"who": "kernel", "case": f"{seed}:{n}", **b})
            continue
        for p in pkts:
            v = answer(raw, p, make.WORLD, blocked, minute).verdict
            res["expected"][v] = res["expected"].get(v, 0) + 1
        bads = [("simulator", b) for b in (grade_simulator(cfg, raw, pkts, blocked) if not apps else [])]
        if wire is not None:
            try:
                bads += [("kernel", b) for b in grade_kernel(wire, compile_config(cfg).script, raw, pkts, blocked, minute)]
            except (ValueError, CompileError) as e:
                res["refused_configs"] += 1
                res["examples"].append({"who": "kernel", "case": f"{seed}:{n}", "kind": "refused", "got": str(e)})
        for who, b in bads:
            res[who][b["kind"]] += 1
            res["examples"].append({"who": who, "case": f"{seed}:{n}", **b})
    return res


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases", type=int, default=100)
    ap.add_argument("--packets", type=int, default=40)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--apps", action="store_true")
    ap.add_argument("--blocks", action="store_true")
    ap.add_argument("--clock", action="store_true", help="app rules with time windows whose edges are now, at any hour of the day")
    ap.add_argument("--open", action="store_true", help="connections that are open while the policies change")
    ap.add_argument("--no-kernel", action="store_true")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--code", help="folder of the FAC to grade (default: this one)")
    a = ap.parse_args()
    wire = None
    if not a.no_kernel:
        from truth.wire import Wire
        wire = Wire()
    t0 = time.monotonic()
    try:
        res = run(a.cases, a.packets, a.seed, wire, a.apps, a.blocks, clock=a.clock, opened=a.open)
    finally:
        if wire:
            wire.close()
    res["seconds"] = round(time.monotonic() - t0, 1)
    if a.out:
        a.out.write_text(json.dumps(res, indent=1, ensure_ascii=False))
    print(json.dumps({k: v for k, v in res.items() if k != "examples"}, ensure_ascii=False))
    for e in res["examples"][:12]:
        print(json.dumps(e, ensure_ascii=False)[:900])


if __name__ == "__main__":
    main()

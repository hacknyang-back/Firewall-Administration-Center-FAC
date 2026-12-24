"""QoS / traffic shaping engine (QOS-01/02): real ``tc`` application with
capability detection, snapshot/restore and live per-class statistics.

Classification strategy (robust on every kernel):
1. nftables ``meta priority set 1:<minor>`` in the FAC table (fragment
   ``compiler/fragments/qos.py``); HTB puts a packet whose skb->priority equals
   one of its class ids straight into that class (tc-htb(8), "CLASSIFICATION").
   This needs no tc classifier module and handles port ranges, address objects,
   DSCP and both directions of a connection (``ct original proto-dst``).
2. tc filters (flower, else u32) as a second line for egress and as the only
   classifier on the IFB device (ingress runs before netfilter).

Leaf qdisc: fq_codel -> sfq -> pfifo, whichever the kernel has.
"""
from __future__ import annotations

import json
import shlex
import re
import threading
import time
from pathlib import Path

from ..compiler import services as svc
from ..models import FacConfig
from . import network, runner

_RATE: dict = {}
_LOCK = threading.Lock()


def caps() -> dict:
    return network.kernel_caps()


def _state_path(data_dir, target: str) -> Path:
    p = Path(data_dir) / "qos"
    p.mkdir(parents=True, exist_ok=True)
    return p / f"{target}.json"


def read_state(data_dir, target: str) -> dict | None:
    p = _state_path(data_dir, target)
    try:
        return json.loads(p.read_text()) if p.exists() else None
    except ValueError:
        return None


def write_state(data_dir, target: str, st: dict | None) -> None:
    p = _state_path(data_dir, target)
    if st is None:
        p.unlink(missing_ok=True)
    else:
        p.write_text(json.dumps(st, indent=1))


def _links(ns) -> set[str]:
    r = runner.run(["ip", "-j", "link", "show"], ns=ns, record=False)
    try:
        return {l["ifname"] for l in json.loads(r.stdout or "[]")}
    except ValueError:
        return set()


def validate(cfg: FacConfig, ns: str | None, c: dict | None = None) -> dict:
    q = cfg.qos
    errors: list[str] = []
    warnings: list[str] = []
    if not q.enabled:
        return {"errors": errors, "warnings": warnings}
    c = caps() if c is None else c
    if not runner.which("tc"):
        return {"errors": ["tc binary not found (install iproute2)"], "warnings": []}
    if q.interface not in _links(ns):
        errors.append(f"interface {q.interface} does not exist")
    if not c.get("qdisc:htb"):
        errors.append("the kernel has no HTB qdisc (sch_htb)")
    svcs = {s.name: s for s in cfg.services}
    total = 0.0
    for cl in q.classes:
        total += cl.rate_mbit
        for s in cl.match_service:
            if s not in svcs:
                errors.append(f"class {cl.name}: unknown service {s}")
            elif svcs[s].protocol not in ("tcp", "udp"):
                warnings.append(f"class {cl.name}: service {s} has no ports; ignored for classification")
        if cl.rate_mbit > q.bandwidth_mbit:
            warnings.append(f"class {cl.name}: rate {cl.rate_mbit} > total {q.bandwidth_mbit} mbit (capped)")
        if cl.ceil_mbit and cl.ceil_mbit > q.bandwidth_mbit:
            warnings.append(f"class {cl.name}: ceil {cl.ceil_mbit} > total {q.bandwidth_mbit} mbit (capped)")
        if not (cl.match_service or cl.match_address or cl.match_dscp):
            warnings.append(f"class {cl.name} has no match criteria; no traffic will reach it")
    if total + q.default_rate_mbit > q.bandwidth_mbit:
        warnings.append(f"guaranteed rates ({total + q.default_rate_mbit:g} mbit incl. default class) exceed the "
                        f"interface bandwidth {q.bandwidth_mbit:g} mbit; HTB cannot honour all guarantees")
    if q.ingress_enabled:
        for k, label in (("ifb", "IFB device (ifb module)"), ("qdisc:ingress", "ingress qdisc"),
                         ("action:mirred", "mirred action")):
            if not c.get(k):
                errors.append(f"download shaping needs the {label}")
    plan = svc.tc_plan(cfg, c)
    warnings += plan["notes"]
    return {"errors": errors, "warnings": warnings}


def snapshot(cfg_prev: FacConfig | None, cfg_new_dev: str | None, data_dir, target: str, ns) -> dict:
    devs = {d for d in (cfg_new_dev, cfg_prev.qos.interface if cfg_prev else None) if d}
    st = read_state(data_dir, target)
    if st:
        devs.add(st.get("dev"))
    snap = {"state": st, "devs": {}}
    links = _links(ns)
    for d in devs:
        if not d or d not in links:
            continue
        r = runner.run(["tc", "-j", "qdisc", "show", "dev", d], ns=ns, record=False)
        if not r.ok:
            raise RuntimeError(f"cannot read the qdiscs of {d}: {r.stderr.strip()}")
        snap["devs"][d] = json.loads(r.stdout or "[]")
    snap["ifbs"] = sorted(l for l in links if l.startswith("ifb"))
    return snap


def _run_list(cmds, ns, benign_all=False) -> tuple[bool, list[dict]]:
    out = []
    for c in cmds:
        r = runner.run(c, ns=ns)
        ok = r.ok or benign_all or ("File exists" in r.stderr and c[:3] == ["ip", "link", "add"])
        out.append({"cmd": r.cmdline, "ok": ok, "err": r.stderr.strip()[:300]})
        if not ok:
            return False, out
    return True, out


def clear(dev: str, ns, remove_ifb: bool = True) -> list[dict]:
    cmds = [["tc", "qdisc", "del", "dev", dev, "root"], ["tc", "qdisc", "del", "dev", dev, "ingress"]]
    if remove_ifb and svc.ifb_name(dev) in _links(ns):
        cmds.append(["ip", "link", "del", "dev", svc.ifb_name(dev)])
    return _run_list(cmds, ns, benign_all=True)[1]


def apply(cfg: FacConfig, data_dir, target: str, ns, prev: FacConfig | None = None) -> dict:
    c = caps()
    st = read_state(data_dir, target)
    results: list[dict] = []
    old_devs = {d for d in ((st or {}).get("dev"), prev.qos.interface if prev and prev.qos.enabled else None) if d}
    links = _links(ns)
    for d in old_devs:
        if d in links:
            results += clear(d, ns)
    if not cfg.qos.enabled:
        write_state(data_dir, target, None)
        return {"ok": True, "error": None, "commands": [r["cmd"] for r in results]}
    plan = svc.tc_plan(cfg, c)
    if st and st.get("dev") == cfg.qos.interface and st.get("commands") == plan["commands"] \
            and _root_kind(cfg.qos.interface, ns) == "htb" and not results:
        # idempotent apply: identical tree already installed -> keep queues and counters
        return {"ok": True, "error": None, "commands": [], "unchanged": True,
                "detail": f"leaf={plan['leaf']} classifier=nft-priority+{plan['classifier']} (unchanged)",
                "warnings": plan["notes"]}
    results += clear(cfg.qos.interface, ns)
    ok, res = _run_list(plan["commands"], ns)
    results += res
    if not ok:
        return {"ok": False, "error": res[-1]["err"] or "tc failed", "commands": [r["cmd"] for r in results]}
    write_state(data_dir, target, {"dev": cfg.qos.interface, "ifb": plan["ifb"], "commands": plan["commands"],
                                   "leaf": plan["leaf"], "classifier": plan["classifier"], "time": time.time(),
                                   "classes": [{"name": cl.name, "classid": svc.qos_classid(i)}
                                               for i, cl in enumerate(cfg.qos.classes)]})
    return {"ok": True, "error": None, "commands": [r["cmd"] for r in results],
            "detail": f"leaf={plan['leaf']} classifier=nft-priority+{plan['classifier']}",
            "warnings": plan["notes"]}


def _root_kind(dev: str, ns) -> str | None:
    r = runner.run(["tc", "-j", "qdisc", "show", "dev", dev], ns=ns, record=False)
    try:
        for q in json.loads(r.stdout or "[]"):
            if q.get("root"):
                return q.get("kind")
    except ValueError:
        pass
    return None


def drifted(cfg: FacConfig, data_dir, target: str, ns) -> bool:
    """True when the live qdiscs no longer match what FAC applied (reboot, lab
    re-created, an operator ran ``tc qdisc del``)."""
    st = read_state(data_dir, target)
    if not cfg.qos.enabled:
        return bool(st) and st.get("dev") in _links(ns) and _root_kind(st["dev"], ns) == "htb"
    if cfg.qos.interface not in _links(ns):
        return False  # validation reports the missing interface
    return not st or st.get("dev") != cfg.qos.interface or _root_kind(cfg.qos.interface, ns) != "htb"


def restore(snap: dict, data_dir, target: str, ns) -> dict:
    if snap is None:
        return {"ok": True, "error": None}
    errs: list[str] = []
    links = _links(ns)
    cur = read_state(data_dir, target)
    devs = set(snap.get("devs", {})) | ({cur["dev"]} if cur else set())
    for d in devs:
        if d in links:
            clear(d, ns)
    for l in _links(ns):
        if l.startswith("ifb") and l not in snap.get("ifbs", []):
            runner.run(["ip", "link", "del", "dev", l], ns=ns)
    prev = snap.get("state")
    if prev and prev.get("commands"):
        ok, res = _run_list(prev["commands"], ns)
        if not ok:
            errs.append(res[-1]["cmd"] + ": " + res[-1]["err"])
        write_state(data_dir, target, prev)
    else:
        write_state(data_dir, target, None)
        # a non-FAC root qdisc (e.g. an operator's own pfifo) is recreated by kind only
        for d, qs in snap.get("devs", {}).items():
            for q in qs:
                if q.get("root") and q.get("kind") not in ("noqueue", "pfifo_fast", "mq", "htb", "fq_codel") \
                        and d in links:
                    r = runner.run(["tc", "qdisc", "replace", "dev", d, "root", q["kind"]], ns=ns)
                    if not r.ok:
                        errs.append(r.stderr.strip())
    return {"ok": not errs, "error": "; ".join(errs) or None}


# ---------------------------------------------------------------- statistics

_CLASS_RE = re.compile(r"^class (\S+) (\S+) (?:root|parent (\S+))(?: leaf (\S+))?(?: prio (\d+))?"
                       r"(?:.*? rate (\S+))?(?:.*? ceil (\S+))?")
_SENT_RE = re.compile(r"Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+) requeues (\d+)\)")
_BACKLOG_RE = re.compile(r"backlog (\S+) (\d+)p")
_LEND_RE = re.compile(r"lended: (\d+) borrowed: (\d+) giants: (\d+)")


def _size(v: str) -> int:
    m = re.match(r"^(\d+(?:\.\d+)?)([KMG]?)b?$", v or "0")
    if not m:
        return 0
    return int(float(m.group(1)) * {"": 1, "K": 1000, "M": 1000_000, "G": 1000_000_000}[m.group(2)])


def _rate_bits(v: str | None) -> int | None:
    if not v:
        return None
    m = re.match(r"^(\d+(?:\.\d+)?)([KMG]?)bit$", v)
    if not m:
        return None
    return int(float(m.group(1)) * {"": 1, "K": 1000, "M": 1000_000, "G": 1000_000_000}[m.group(2)])


def parse_tc_class_text(text: str) -> list[dict]:
    """Parse ``tc -s class show dev X`` (HTB classes are not JSON in iproute2 6.1, F-22)."""
    out: list[dict] = []
    cur: dict | None = None
    for line in text.splitlines():
        s = line.strip()
        if line.startswith("class "):
            m = _CLASS_RE.match(line.strip())
            if not m:
                cur = None
                continue
            cur = {"kind": m.group(1), "classid": m.group(2), "parent": m.group(3), "leaf": m.group(4),
                   "prio": int(m.group(5)) if m.group(5) else None, "rate_bits": _rate_bits(m.group(6)),
                   "ceil_bits": _rate_bits(m.group(7)), "bytes": 0, "packets": 0, "drops": 0, "overlimits": 0,
                   "requeues": 0, "backlog_bytes": 0, "backlog_packets": 0, "lended": 0, "borrowed": 0}
            out.append(cur)
        elif cur is not None:
            m = _SENT_RE.search(s)
            if m:
                cur.update(bytes=int(m.group(1)), packets=int(m.group(2)), drops=int(m.group(3)),
                           overlimits=int(m.group(4)), requeues=int(m.group(5)))
                continue
            m = _BACKLOG_RE.search(s)
            if m and s.startswith("backlog"):
                cur.update(backlog_bytes=_size(m.group(1)), backlog_packets=int(m.group(2)))
                continue
            m = _LEND_RE.search(s)
            if m:
                cur.update(lended=int(m.group(1)), borrowed=int(m.group(2)))
    return out


def parse_tc_qdisc_json(data: list) -> list[dict]:
    out = []
    for q in data or []:
        out.append({"kind": q.get("kind"), "handle": q.get("handle"), "parent": q.get("parent"),
                    "root": bool(q.get("root")), "bytes": q.get("bytes", 0), "packets": q.get("packets", 0),
                    "drops": q.get("drops", 0), "overlimits": q.get("overlimits", 0),
                    "backlog": q.get("backlog", 0), "qlen": q.get("qlen", 0), "options": q.get("options", {})})
    return out


def _dev_stats(dev: str, ns, key: str) -> dict:
    rc = runner.run(["tc", "-s", "class", "show", "dev", dev], ns=ns, record=False)
    rq = runner.run(["tc", "-s", "-j", "qdisc", "show", "dev", dev], ns=ns, record=False)
    classes = parse_tc_class_text(rc.stdout) if rc.ok else []
    try:
        qdiscs = parse_tc_qdisc_json(json.loads(rq.stdout or "[]"))
    except ValueError:
        qdiscs = []
    now = time.time()
    with _LOCK:
        for c in classes:
            k = (key, dev, c["classid"])
            last = _RATE.get(k)
            if last and now > last[0] and c["bytes"] >= last[1]:
                dt = now - last[0]
                c["rate_bps"] = int((c["bytes"] - last[1]) * 8 / dt)
                c["pps"] = round((c["packets"] - last[2]) / dt, 1)
            else:
                c["rate_bps"] = None
                c["pps"] = None
            _RATE[k] = (now, c["bytes"], c["packets"])
    return {"dev": dev, "classes": classes, "qdiscs": qdiscs}


def stats(cfg: FacConfig, data_dir, target: str, ns) -> dict:
    st = read_state(data_dir, target)
    if not st:
        return {"active": False, "time": time.time(), "egress": None, "ingress": None}
    names = {c["classid"]: c["name"] for c in st.get("classes", [])}
    names["1:1"] = "(total)"
    names[f"1:{svc.DEFAULT_MINOR}"] = "default"
    res = {"active": True, "time": time.time(), "leaf": st.get("leaf"),
           "classifier": f"nft-priority+{st.get('classifier')}"}
    for label, dev in (("egress", st["dev"]), ("ingress", st.get("ifb"))):
        if not dev:
            res[label] = None
            continue
        d = _dev_stats(dev, ns, target)
        for c in d["classes"]:
            c["name"] = names.get(c["classid"], c["classid"])
        res[label] = d
    return res


def status(cfg: FacConfig, data_dir, target: str, ns) -> dict:
    st = read_state(data_dir, target)
    live = None
    if st:
        r = runner.run(["tc", "-j", "qdisc", "show", "dev", st["dev"]], ns=ns, record=False)
        try:
            live = parse_tc_qdisc_json(json.loads(r.stdout or "[]"))
        except ValueError:
            live = None
    c = caps()
    plan = svc.tc_plan(cfg, c)
    if st:
        st = {**st, "commands": [shlex.join(c) for c in st.get("commands", [])]}
    return {"applied": st, "live_qdiscs": live, "tc": bool(runner.which("tc")),
            "installed": bool(live and any(q["kind"] == "htb" and q["root"] for q in live)),
            "configured": cfg.qos.model_dump(), "plan": [shlex.join(x) for x in plan["commands"]],
            "leaf": plan["leaf"], "classifier": plan["classifier"], "notes": plan["notes"]}

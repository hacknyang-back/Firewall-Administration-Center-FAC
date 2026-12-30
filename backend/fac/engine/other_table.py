"""A second nftables table for one academy lab: "one accepts, another drops, and the packet is dropped".

FAC owns ``table inet fac`` and never touches the rules of other programs (docs/RULES.md, chapter 5). To let a student *see*
what another program's table does, this module plays the other program, inside the Practice Lab only:

* the three rule sets below are constants. A request names one of them; no text of a request reaches nft.
* every command goes into the Lab's firewall namespace. Without a running Lab nothing is started, and there is no other target.
* the table has its own name and is the only one these commands name. ``table inet fac`` is not read or changed here.
* it does not stay: removed by the lab's last step, by the next lab, by a timer, when FAC starts or stops, and with the Lab.
"""
from __future__ import annotations

import json
import threading

from . import lab, runner

TABLE = "fac_practice"
KEEP_SEC = 600
WEB = 'iifname "ens34" oifname "ens33" ip daddr 203.0.113.50 tcp dport 80'
SSH = 'iifname "ens34" oifname "ens33" ip daddr 203.0.113.50 tcp dport 22'
# name -> (priority of the chain at the forward hook, the one rule). FAC's own forward chain has priority 0.
PRESETS = {
    "drop-after": (5, f'{WEB} counter drop comment "other:drop"'),
    "drop-before": (-10, f'{WEB} counter drop comment "other:drop"'),
    "accept-before": (-10, f'{SSH} counter accept comment "other:accept"'),
}
_lock = threading.Lock()
_timer: threading.Timer | None = None


def script(preset: str) -> str:
    prio, rule = PRESETS[preset]
    return (f"table inet {TABLE}\ndelete table inet {TABLE}\n"          # one transaction: an earlier one is replaced
            f"table inet {TABLE} {{\n\tchain forward {{\n"
            f"\t\ttype filter hook forward priority {prio}; policy accept;\n\t\t{rule}\n\t}}\n}}\n")


def _up() -> bool:
    return lab._exists(lab.FW)


def forget_timer() -> None:
    global _timer
    if _timer:
        _timer.cancel()
    _timer = None


def put(preset: str) -> dict:
    global _timer
    text = script(preset)
    with _lock:
        if not _up():
            return {"ok": False, "error": "lab is not running"}
        forget_timer()
        r = runner.run(["nft", "-f", "-"], ns=lab.FW, input=text)
        if not r.ok:
            return {"ok": False, "error": r.stderr.strip()[:300]}
        _timer = threading.Timer(KEEP_SEC, remove)
        _timer.daemon = True
        _timer.start()
    return {"ok": True, **read(), "script": text}


def remove() -> dict:
    with _lock:
        forget_timer()
        if not _up():
            return {"ok": True, "removed": False}
        r = runner.run(["nft", "delete", "table", "inet", TABLE], ns=lab.FW, record=False)
        gone = r.ok or "No such file" in r.stderr
        return {"ok": gone, "removed": r.ok, **({} if gone else {"error": r.stderr.strip()[:300]})}


def parse(doc: dict) -> dict:
    """``nft -j list table`` -> priority and the counters of the rules."""
    prio, rules = None, []
    for x in doc.get("nftables", []):
        if "chain" in x:
            prio = x["chain"].get("prio")
        if "rule" in x:
            n = next((e["counter"] for e in x["rule"]["expr"] if "counter" in e), {})
            rules.append({"comment": x["rule"].get("comment"), "packets": n.get("packets", 0), "bytes": n.get("bytes", 0)})
    name = next((k for k, (p, r) in PRESETS.items() if rules and p == prio and f'"{rules[0]["comment"]}"' in r), None)
    return {"preset": name, "priority": prio, "rules": rules}


def read() -> dict:
    none = {"preset": None, "priority": None, "rules": [], "text": ""}
    if not _up():
        return none
    j = runner.run(["nft", "-j", "list", "table", "inet", TABLE], ns=lab.FW, record=False)
    if not j.ok:
        return none
    return parse(json.loads(j.stdout)) | {"text": runner.run(["nft", "list", "table", "inet", TABLE], ns=lab.FW).stdout}

"""Does the kernel hold the rules of the configuration FAC shows?

The configuration that should be live is compiled, loaded into an empty network namespace that exists only for this moment
(``unshare -n``) and read back. What nft prints there and what it prints for the target have to be the same text. That is
asked of the kernel, not of a note FAC made: it also notices rules that were changed from outside, an older ruleset that came
back, and a time window that an apply before a daylight-saving change wrote down.

Counters, and the elements of sets that fill up while the firewall runs (blocks, learned addresses), are not compared."""
from __future__ import annotations

import hashlib
import os
import re
import threading
import time

from . import runner, system

_LOCK = threading.Lock()
_REFERENCE: dict[str, str] = {}          # sha256 of a script -> shape of its ruleset; the last few
_LAST: dict[tuple, tuple[float, dict]] = {}
_CHANGES = 0                             # how often FAC changed the ruleset: an answer from before a change is not kept
FRESH_SEC = 3.0                          # several browser tabs ask for the same answer

_LOAD = 'nft -f - && exec nft -s list table inet fac'


def shape(listing: str) -> str:
    """``nft list table`` without what changes by itself."""
    out, dynamic, skip = [], False, False
    for line in listing.splitlines():
        s = line.strip()
        if s.startswith(("set ", "map ")):
            dynamic = False
        elif s.startswith("flags "):
            dynamic = "timeout" in s or "dynamic" in s
        if dynamic and s.startswith("elements ="):
            skip = True
        if skip:
            skip = not s.endswith("}")
            continue
        s = re.sub(r"counter packets \d+ bytes \d+", "counter", s)
        # nft prints values that merged into one as "{ 80-90 }" the first time and as "80-90" once that text was loaded again
        out.append(re.sub(r"\{ ([^,{}]+) \}", r"\1", s))
    return "\n".join(out)


def _zone() -> str:
    """nft prints hours in the time zone of the machine: after a change of the zone the same rules read differently."""
    try:
        return f"{os.environ.get('TZ')} {os.path.realpath('/etc/localtime')} {os.stat('/etc/localtime').st_mtime_ns}"
    except OSError:
        return str(os.environ.get("TZ"))


def _reference(script: str) -> tuple[str | None, str]:
    key = hashlib.sha256(f"{_zone()}\n{script}".encode()).hexdigest()
    with _LOCK:
        if key in _REFERENCE:
            return _REFERENCE[key], ""
    r = runner.run(["unshare", "-n", "sh", "-c", _LOAD], input=script, record=False, timeout=30)
    if not r.ok:
        return None, r.stderr.strip()[:300] or f"unshare exited {r.rc}"
    with _LOCK:
        while len(_REFERENCE) > 7:
            del _REFERENCE[next(iter(_REFERENCE))]
        _REFERENCE[key] = shape(r.stdout)
        return _REFERENCE[key], ""


def forget() -> None:
    """The ruleset was just changed by FAC: the next question is asked anew."""
    global _CHANGES
    with _LOCK:
        _CHANGES += 1
        _LAST.clear()


def state(ns: str | None, script, key: object = None) -> dict:
    """``system.table_state`` plus the comparison: "loaded" only when it was compared and is the same. ``script``: a function
    that gives the ruleset that should be live (or None: there is nothing to compare with); ``key`` names it."""
    now = time.monotonic()
    with _LOCK:
        at, known = _LAST.get((ns, key), (0.0, {}))
        changes = _CHANGES
    if known and now - at < FRESH_SEC:
        return known
    out = system.table_state(ns)
    if out["state"] == "loaded" and (want := script()) is not None:
        ref, err = _reference(want)
        r = runner.run(["nft", "-s", "list", "table", "inet", "fac"], ns=ns, record=False)
        if ref is None or not r.ok:
            out = {"state": "unknown", "error": err or r.stderr.strip() or f"nft exited {r.rc}"}
        elif shape(r.stdout) != ref:
            out = {"state": "changed", "error": None}
    with _LOCK:
        if len(_LAST) > 20:
            _LAST.clear()
        if changes == _CHANGES and out["state"] != "unknown":  # "could not be read" is asked again at once
            _LAST[(ns, key)] = (now, out)
    return out

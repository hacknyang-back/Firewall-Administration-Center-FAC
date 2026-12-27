"""The rules of docs/RULES.md about applying, going back and blocking, and a player that tries to break them with several
troubles at once.

A story is a list of steps, plain data: ["apply", 1, true, [[7, "late"], [12, "die"]]] (see Play.step). tests/backend/test_rules.py
lets Hypothesis make up stories; ``replay`` plays a written one again, ``shorten`` leaves out what is not needed to break the rule.

    FAC_RUN=tests/rule_model.py tests/agent/run_rootless.sh --minutes 50 --seed 1 --out broken      # the long run before a release
    FAC_RUN=tests/rule_model.py tests/agent/run_rootless.sh --replay tests/stories/x.json

The kernel is the real one, the code is that of the target "host", and the "host" is a throw-away namespace: without that the
player refuses to start. The method (stories as data, dying at the n-th command, shortening, taking a safeguard out to see
whether the player notices) is the one of DBOC 1.4.0, tests/role_model.py."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CODE = sys.argv[sys.argv.index("--code") + 1] if __name__ == "__main__" and "--code" in sys.argv else ROOT    # another version of FAC
sys.path[:0] = [str(Path(CODE) / "backend"), str(ROOT / "tests")]
from fac.appliers.forwarding import ForwardingApplier  # noqa: E402
from fac.appliers.ips import IpsApplier  # noqa: E402
from fac.compiler.nft import compile_config  # noqa: E402
from fac.defaults import default_config  # noqa: E402
from fac.engine import apply as applymod  # noqa: E402
from apart import isolated  # noqa: E402
from fac.engine import ids, network, runner  # noqa: E402
from fac.engine.apply import Applier, ApplyManager, NftApplier  # noqa: E402
from fac.models import FacConfig  # noqa: E402
from fac.store import Store  # noqa: E402

try:
    from fac.engine import live
except ImportError:             # up to 0.5.1
    live = types.SimpleNamespace(_LAST={}, _REFERENCE={}, forget=lambda: None)
HOSTS = ("192.168.10.50", "192.168.10.51", "198.51.100.9", "2001:db8:a::9")     # who gets blocked
NEVER, ME, ADMIN = "198.51.100.77", "192.168.10.1", "192.168.10.10"             # on never_block, the firewall itself, a logged-in administrator
SID = 9000001
CONFIGS = 4
TROUBLES = ("fail", "hang", "late", "die", "die-after", "cut", "rule", "unrule", "clock+", "clock-", "full")
FOREIGN = """table inet other {
  chain input {
    type filter hook input priority 10; policy accept
    tcp dport 4444 counter drop comment "theirs"
  }
}
"""


class Broken(AssertionError):
    """A rule does not hold. The text says which, the story how to get there."""


class Died(BaseException):
    """FAC was killed here (kill -9, power)."""


def sh(*argv, input=None, ok=True, ns=None):
    r = subprocess.run([*(["ip", "netns", "exec", ns] if ns else []), *argv], input=input, capture_output=True, text=True)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {r.stderr[:300]}")
    return r


def config(k: int) -> FacConfig:
    c = default_config().model_dump()
    c["policies"] = [{"id": 20 + k, "name": f"v{k}", "src_zone": "LAN", "dst_zone": "WAN", "src": ["any"], "dst": ["any"], "service": ["any"],
                      "action": "accept" if k % 2 == 0 else "drop"}]
    c["dns_filter"]["blocked_domains"] = [f"v{k}.example"]          # the auxiliary engine has something to do, too
    c["ips"]["active_response"].update(sids=[SID], never_block=[NEVER] + ([HOSTS[2]] if k == 3 else []))
    return FacConfig.model_validate(c)


def held(ns_argv: tuple = ()) -> object:
    """What the kernel holds, read without FAC's own reader: None (no table), or the rules and the fixed sets, as data."""
    r = subprocess.run([*ns_argv, "nft", "-j", "list", "table", "inet", "fac"], capture_output=True, text=True)
    return None if r.returncode else facts(r.stdout)


def facts(text: str) -> str:
    out = []
    for x in json.loads(text)["nftables"]:
        if "chain" in x:
            out.append({k: v for k, v in x["chain"].items() if k != "handle"})
        elif "rule" in x:
            out.append([x["rule"]["chain"], x["rule"].get("comment"), [{"counter": 0} if "counter" in e else e for e in x["rule"]["expr"]]])
        elif "set" in x and "timeout" not in x["set"].get("flags", []):
            out.append({k: v for k, v in x["set"].items() if k != "handle"})
        elif "set" in x:
            out.append(x["set"]["name"])
    return json.dumps(out, sort_keys=True)


class Aux(Applier):
    """An engine next to the firewall (IDS, DNS, ...): it can fail, answer late and die."""
    name, order, sections = "aux", 65, ("dns_filter",)

    def __init__(self, play):
        self.play, self.runs = play, None

    def snapshot(self, target, ns, ctx):
        return self.play.tick("aux snapshot", lambda: self.runs)

    def _set(self, v):
        self.runs = v
        return {"ok": True, "error": None, "commands": []}

    def apply(self, cfg, target, ns, ctx):
        return self.play.tick("aux apply", lambda: self._set(cfg.dns_filter.blocked_domains))

    def restore(self, snap, target, ns, ctx):
        return self.play.tick("aux restore", lambda: self._set(snap))

    def drifted(self, cfg, target, ns, ctx):
        return self.runs != cfg.dns_filter.blocked_domains


class Timer:
    """The minute of a confirm window passes when the story says so."""

    def __init__(self, seconds, fn, args=()):
        self.fn, self.args, self.on, self.daemon = fn, args, False, True

    def start(self):
        self.on = True

    def cancel(self):
        self.on = False

    def is_alive(self):
        return self.on


class Machine:
    """The namespace is the firewall: WAN ens33, LAN ens34 with an administrator behind it. Built once per process."""
    one = None

    def __init__(self):
        if not isolated():
            raise SystemExit("only in a throw-away namespace (tests/agent/run_rootless.sh): the target of these stories is the host")
        self.tmpfs = Path(tempfile.mkdtemp(prefix="fac-model-"))
        sh("mount", "-t", "tmpfs", "-o", "size=3m", "fac-model", str(self.tmpfs))
        self.wan, self.lan = f"m{os.getpid()}-wan", f"m{os.getpid()}-lan"
        sh("ip", "link", "add", "ens35", "type", "veth", "peer", "name", "ens35-peer")
        for dev, ns, fw, peer in (("ens33", self.wan, "203.0.113.1", "203.0.113.60"), ("ens34", self.lan, ME, ADMIN)):
            sh("ip", "netns", "add", ns)
            sh("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", ns)
            sh("ip", "addr", "add", f"{fw}/24", "dev", dev)
            sh("ip", "link", "set", dev, "up")
            sh("ip", "addr", "add", f"{peer}/24", "dev", "eth0", ns=ns)
            sh("ip", "link", "set", "eth0", "up", ns=ns)
            sh("ip", "route", "add", "default", "via", fw, ns=ns)
        self.gui = socket.create_server(("0.0.0.0", 8443))
        self.gui.setblocking(False)
        self.want = {}
        for k in range(CONFIGS):
            r = sh("unshare", "-n", "sh", "-c", "nft -f - && nft -j list table inet fac", input=compile_config(config(k)).script)
            self.want[facts(r.stdout)] = k
        sh("nft", "-f", "-", input=FOREIGN)
        self.foreign = self.theirs()
        sh("nft", "delete", "table", "inet", "other")

    @staticmethod
    def theirs():
        r = sh("nft", "-s", "list", "table", "inet", "other", ok=False)
        return r.stdout if not r.returncode else None

    def manage(self) -> bool:
        """Can the administrator open a new connection to the GUI?"""
        libc = ctypes.CDLL(None, use_errno=True)
        with open("/proc/thread-self/ns/net") as here, open(f"/run/netns/{self.lan}") as there:
            libc.setns(there.fileno(), 0x40000000)
            try:
                s = socket.socket()
            finally:
                libc.setns(here.fileno(), 0x40000000)
        s.settimeout(.5)
        try:
            s.connect((ME, 8443))
            return True
        except OSError:
            return False
        finally:
            s.close()
            try:
                self.gui.accept()[0].close()
            except OSError:
                pass

    def away(self):
        self.gui.close()
        for ns in (self.wan, self.lan):
            sh("ip", "netns", "del", ns, ok=False)
        for dev in ("ens33", "ens34", "ens35"):
            sh("ip", "link", "del", dev, ok=False)
        sh("nft", "flush", "ruleset", ok=False)
        sh("umount", str(self.tmpfs), ok=False)
        Machine.one = None

    @classmethod
    def get(cls) -> "Machine":
        cls.one = cls.one or cls()
        return cls.one


class Play:
    def __init__(self):
        self.m = m = Machine.get()
        self.mp = mp = pytest.MonkeyPatch()
        for p in m.tmpfs.iterdir():
            shutil.rmtree(p) if p.is_dir() else p.unlink()
        sh("nft", "flush", "ruleset")
        sh("nft", "-f", "-", input=FOREIGN)
        sh("sysctl", "-qw", "net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0")
        self.dir, self.story, self.count = m.tmpfs / "data", [], {}
        self.events: dict[int, list[str]] = {}
        self.calls, self.skew, self.quiet, self.races = 0, 0.0, 0, False
        self.touched = False            # somebody else changed FAC's table since FAC last loaded it
        self.conns: set[str] = set()    # clients with a connection that the firewall itself has seen
        self.blocked: dict[str, bool] = {}   # address -> FAC said "blocked" (True) or "released" (False)
        self.refused = 0
        self.main = threading.get_ident()
        real_run, real_text, real_time = runner.run, Store.write_text, time.time
        play = self

        def run(argv, ns=None, input=None, timeout=15, record=True):
            def failed(rc, err):
                play.refused += argv[:3] == ["nft", "-f", "-"] and "add element" in (input or "")
                return runner.CmdResult(list(argv), rc, "", err, 1, real_time())
            def real():
                r = real_run(argv, ns=ns, input=input, timeout=timeout, record=record)
                if not r.ok and argv[:3] == ["nft", "-f", "-"] and "add element" in (input or ""):
                    play.refused += 1
                    play._count(f"the kernel refused rules with blocks: {r.stderr.strip()[:90]}")
                if r.ok and argv[:3] == ["nft", "-f", "-"] and "delete table inet fac" in (input or "") or argv[:3] == ["nft", "delete", "table"]:
                    play.under = play.under or play.touched
                    play.touched = False        # from here on it is FAC's own table again
                    if argv[1] == "-f" and "fac:sys:lockdown" not in input and play.refused < 2:
                        play._no_gap()
                    play.refused = 0    # refused twice together with the blocks: then the rules come first
                return r
            return play.tick(" ".join(argv[:4]), real,
                             lambda: failed(1, "netlink: Error: cache initialization failed: Resource temporarily unavailable"), lambda: failed(124, "timeout"))

        def write_text(store, path, text):
            return play.tick(f"write {Path(path).name}", lambda: real_text(store, path, text))
        mp.setattr(runner, "run", run)
        mp.setattr(Store, "write_text", write_text)
        real_save = ids.BlockManager._save
        mp.setattr(ids.BlockManager, "_save", lambda bm, target, st: play.tick("write blocks", lambda: real_save(bm, target, st)))
        clock = types.SimpleNamespace(**{k: getattr(time, k) for k in dir(time) if not k.startswith("_")})
        clock.time = lambda: real_time() + play.skew
        for mod in (applymod, ids, network):
            mp.setattr(mod, "time", clock)
        th = types.SimpleNamespace(**{k: getattr(threading, k) for k in dir(threading) if not k.startswith("_")})
        th.Timer = Timer
        mp.setattr(applymod, "threading", th)
        mp.setattr(ids, "Evidence", lambda data_dir, target: types.SimpleNamespace(connection=play._connection, resolved=lambda *a: False))
        mp.setattr(ids, "_db_events", lambda *a: None)      # the statistics are not part of these rules
        network._CLIENTS.clear()
        self.boot()

    def close(self):
        self.mp.undo()
        network._CLIENTS.clear()
        ids._MONITORS.clear()

    # ---- FAC, alive and dead
    def boot(self):
        """A new FAC process on the same disk and kernel, and what app.py does at its start."""
        ids._MONITORS.clear()
        applymod._MANAGERS.clear()
        live._LAST.clear()
        live._REFERENCE.clear()
        aux = getattr(self, "aux", None)
        self.aux = Aux(self)
        self.aux.runs = aux.runs if aux else None
        self.am = ApplyManager(Store(self.dir), [NftApplier(), ForwardingApplier(), IpsApplier(), self.aux])
        network.note_mgmt_client(ADMIN)
        self.am.recover()
        cfg = self.am.store.running_or_none("host")
        if cfg is not None:
            self.am.save_fallback(cfg)
        self.am.ensure_running("host")

    def tick(self, what: str, do, failed=None, late=None):
        """One thing FAC does to the outside: a command, a file, the auxiliary engine. Troubles of the story happen here."""
        if self.quiet or threading.get_ident() != self.main:
            return do()
        n, self.calls = self.calls, self.calls + 1
        todo = self.events.pop(n, [])
        for w in todo:
            self._count(f"{w}: {what.split()[0]}")
            if w in ("cut", "rule", "unrule", "clock+", "clock-", "full"):
                self._world(w)
        if "die" in todo:
            raise Died(what)
        if "fail" in todo or "hang" in todo:
            if failed is None:
                raise OSError(28, "No space left on device") if what.startswith("write") else RuntimeError(f"injected: {what}")
            return failed() if "fail" in todo else late()
        out = do()
        if "die-after" in todo:
            raise Died(what)
        if "late" in todo:              # it was done, but FAC does not hear about it
            if late is None:
                raise (OSError if what.startswith("write") else RuntimeError)(f"injected: no answer after {what}")
            return late()
        return out

    def _count(self, what):
        self.count[what] = self.count.get(what, 0) + 1

    # ---- the world around it
    def _world(self, what):
        self.quiet += 1
        try:
            if what in ("clock+", "clock-"):
                self.skew += 7200 if what == "clock+" else -7200
            elif what in ("full", "free"):
                f = self.m.tmpfs / "filler"
                f.unlink(missing_ok=True)
                if what == "full":
                    with open(f, "wb", buffering=0) as o:
                        try:
                            while o.write(b"x" * 4096):
                                pass
                        except OSError:
                            pass
            elif what == "aux-dies":
                self.aux.runs = None
            else:
                before = held()
                if what == "cut":
                    sh("nft", "delete", "table", "inet", "fac", ok=False)
                elif what == "rule":
                    sh("nft", "insert", "rule", "inet", "fac", "forward", "accept", ok=False)
                elif what == "unrule":          # one of FAC's own rules is gone, others stay
                    for x in json.loads(sh("nft", "-j", "list", "table", "inet", "fac", ok=False).stdout or '{"nftables":[]}')["nftables"]:
                        if x.get("rule", {}).get("comment", "").startswith(("fac:pol", "fac:sys:fwd-default")):
                            sh("nft", "delete", "rule", "inet", "fac", "forward", "handle", str(x["rule"]["handle"]))
                            break
                elif what == "empty-sets":
                    for s in ("fac_block4", "fac_block6"):
                        sh("nft", "flush", "set", "inet", "fac", s, ok=False)
                self.touched = self.touched or held() != before
        finally:
            self.quiet -= 1

    def _connection(self, alert):
        """What conntrack would say: only connections that both sides took part in."""
        return {"client": alert["src"], "server": "203.0.113.1", "proto": "tcp", "port": 443} if alert["src"] in self.conns else None

    # ---- the story
    def step(self, what: str, *args):
        self.story.append([what, *args])
        self._count(what)
        events = args[-1] if args and isinstance(args[-1], list) else []
        self.events, self.calls = {}, 0
        for at, w in events:
            self.events.setdefault(at, []).append(w)
        was = {"truth": self.truth(), "running": self._running(), "alerts": bool(self.am.alerts), "pending": self._pend(), "touched": self.touched, "blocks": self._kernel_blocks()}
        try:
            self._do(what, *(a for a in args if not isinstance(a, list)), was=was)
        except Died as e:
            self._count("died")
            self.events = {}
            self._died(f"{what}: {e}", was)
        self.events = {}
        self.look()

    def _died(self, where, was):
        self.boot()
        if self.am.pending:
            self._fail("a new process has an apply that nobody can confirm")
        now, may = self._running(), {was["running"], was["pending"], self.asked}
        if now not in may:
            self._fail(f"after a crash in {where} the confirmed configuration is {now}, not one of {may}")

    under = False           # somebody else had changed the table that FAC replaced last
    base = (None, False)    # what the kernel held before the apply that is waiting, and whether somebody else had a hand in it
    asked = None        # the variant of the running apply step

    def _do(self, what, *a, was):
        am = self.am
        self.asked = None
        if what == "edit":
            self.quiet += 1
            try:
                am.store.save_candidate(config(a[0]))
            except OSError:             # full disk, and it says so
                pass
            finally:
                self.quiet -= 1
        elif what == "apply":
            k = self._variant(am.store.candidate())
            self.asked, self.under = k, False
            r = am.apply("t", "", "host", 60 if a[0] else 0)
            self._count(f"apply {'ok' if r['ok'] else 'refused' if was['pending'] is not None else 'failed'}")
            if was["pending"] is not None:
                if r["ok"] or self._pend() != was["pending"]:
                    self._fail("a second apply started while one was waiting")
            elif r["ok"]:
                self.base = (was["truth"], self.under)
                if (self._pend() if a[0] else self._running()) != k:
                    self._fail(f"apply of {k} said ok, but it is neither waiting nor confirmed")
                if self.truth() != k and not self.touched:
                    self._fail(f"apply of {k} said ok, but the kernel holds {self.truth()}")
            else:
                self.base = (was["truth"], self.under or was["touched"])
                self._undone(was, "a failed apply")
                if self._running() != was["running"]:
                    self._fail("a failed apply changed the confirmed configuration")
        elif what == "confirm":
            r = am.confirm("t")
            if was["pending"] is None:
                if r["ok"]:
                    self._fail("something was confirmed although nothing was waiting")
            elif r["ok"]:
                self._count("confirmed")
                if self._running() != was["pending"]:
                    self._fail(f"confirmed {was['pending']}, but {self._running()} is saved")
                if was["truth"] != was["pending"]:
                    self._fail(f"confirmed {was['pending']} while the kernel held {was['truth']}")
            else:
                self._count("confirm refused")
                if self._pend() is None or not am.pending.timer.is_alive():
                    self._fail("a confirm that failed took the automatic rollback away")
        elif what in ("rollback", "timeout"):
            if was["pending"] is None:
                return
            if what == "timeout":
                p = am.pending
                p.expires = 0.0
                p.timer.fn(*p.timer.args)
            else:
                am.rollback("t")
            if am.pending:
                self._fail(f"{what}: the apply is still waiting")
            self._undone(was, what)
            if self._running() != was["running"]:
                self._fail(f"{what} changed the confirmed configuration")
        elif what == "race":            # two things in the same moment
            if was["pending"] is None:
                return
            p, gate, out = am.pending, threading.Barrier(2), {}
            p.expires = 0.0

            def go(name, fn):
                gate.wait()
                out[name] = fn()
            two = [threading.Thread(target=go, args=("timer", lambda: p.timer.fn(*p.timer.args))),
                   threading.Thread(target=go, args=("other", {"confirm": lambda: am.confirm("t", apply_id=p.id), "rollback": lambda: am.rollback("t", apply_id=p.id),
                                                               "apply": lambda: am.apply("t", "", "host", 0)}[a[0]]))]
            [t.start() for t in two]
            [t.join() for t in two]
            if a[0] == "apply" and out["other"]["ok"]:
                return
            if p.outcome not in ("confirmed", "rolled_back", "rollback_failed") or am.pending:
                self._fail(f"{a[0]} and the timer at once: {p.outcome}, pending {am.pending}")
            if (p.outcome == "confirmed") != (self._running() == was["pending"]) and was["running"] != was["pending"]:
                self._fail(f"{p.outcome}, but the confirmed configuration is {self._running()}")
            if a[0] == "confirm" and out["other"]["ok"] != (p.outcome == "confirmed"):
                self._fail(f"confirm answered {out['other']}, the outcome is {p.outcome}")
            self._count(f"race {p.outcome}")
            if p.outcome != "confirmed":
                self._undone(was, "race")
        elif what == "retry":
            if not am.pending:
                am.restore_confirmed("t", "host", "retry")
        elif what == "restart":
            self.boot()
        elif what == "block":
            r, said = None, self.blocked.pop(HOSTS[a[0]], None)     # while it is being done (or FAC dies in it) either way is possible
            try:
                r = ids.BlockManager(am.store.dir).add("host", HOSTS[a[0]], timeout=3000)
            except OSError:
                pass
            if r and r["ok"]:
                self.blocked[HOSTS[a[0]]] = True
                if not self.touched and not self._in_kernel(HOSTS[a[0]]):
                    self._fail(f"{HOSTS[a[0]]} is said to be blocked, the kernel does not have it")
            elif r and said:
                self.blocked[HOSTS[a[0]]] = said        # still blocked from before; one that was free is on the list now, "not applied"
        elif what == "unblock":
            r, said = None, self.blocked.pop(HOSTS[a[0]], None)
            try:
                r = ids.BlockManager(am.store.dir).remove("host", HOSTS[a[0]])
            except OSError:
                pass
            if r and r["ok"]:
                self.blocked[HOSTS[a[0]]] = False
                if self._in_kernel(HOSTS[a[0]]):
                    self._fail(f"{HOSTS[a[0]]} is said to be released, the kernel still blocks it")
            elif r and said is not None:
                self.blocked[HOSTS[a[0]]] = said
        elif what == "alert":
            self._alert(*a)
        elif what == "world":
            self._world(a[0])
        else:
            raise ValueError(what)

    def _alert(self, who, seen):
        """An alert with this sender address. ``seen``: the firewall itself has seen a connection of it; else the address is only claimed."""
        src = (*HOSTS, NEVER, ME, ADMIN)[who]
        self.conns = {src} if seen else set()
        before = self._kernel_blocks()
        mon = ids.get_monitor(self.am.store.dir, "host")
        base = applymod.live_config(self.am.store, "host")
        cfg = base.model_copy(update={"ips": base.ips.model_copy(update={"enabled": True})})
        mon.cfg_provider = lambda: cfg
        try:
            mon.path.parent.mkdir(parents=True, exist_ok=True)
            with open(mon.path, "a") as f:
                f.write(json.dumps({"timestamp": "2026-12-27T00:00:00.000000+0000", "event_type": "alert", "src_ip": src, "src_port": 40000, "dest_ip": "203.0.113.1", "dest_port": 443,
                                    "proto": "TCP", "app_proto": "http", "alert": {"signature_id": SID, "signature": "t", "severity": 1, "category": "x", "action": "allowed"}}) + "\n")
            blocks = mon.poll()["blocks"]
        except OSError:
            blocks = []
            if seen:
                self.blocked.pop(src, None)     # full disk, new evidence: it may be blocked (again), the list could not be written
        new = self._kernel_blocks() - before
        if new and not seen:
            self._fail(f"{new} was blocked although the firewall never saw a connection")
        if new - {src}:
            self._fail(f"{new - {src}} was blocked by an alert about {src}")
        for b in blocks:
            if b["applied"]:
                self.blocked[b["ip"]] = True
                self._count("blocked by an alert")

    # ---- what is true, and what FAC says
    def _variant(self, cfg) -> int | None:
        return None if cfg is None else cfg.policies[0].id - 20 if cfg.policies and 20 <= cfg.policies[0].id < 20 + CONFIGS else "default"

    def _running(self):
        return self._variant(self.am.store.running_or_none("host"))

    def _pend(self):
        return self._variant(FacConfig.model_validate(self.am.pending.config)) if self.am.pending else None

    def truth(self):
        h = held()
        return "absent" if h is None else "lockdown" if "fac:sys:lockdown" in h else self.m.want.get(h, "other")

    def _kernel_blocks(self) -> set[str]:
        r = sh("nft", "-j", "list", "table", "inet", "fac", ok=False)
        out = set()
        for x in json.loads(r.stdout)["nftables"] if not r.returncode else []:
            if x.get("set", {}).get("name", "").startswith("fac_block"):
                out |= {e["elem"]["val"] if isinstance(e, dict) else e for e in x["set"].get("elem", [])}
        return out

    def _in_kernel(self, ip):
        return ip in self._kernel_blocks()

    def _no_gap(self):
        """The moment after FAC loaded a ruleset: a blocked address is still blocked, a released one still free."""
        if held() is None:              # back to "no FAC": nothing is there that could block
            return
        kernel, never = self._kernel_blocks(), set(config(3).ips.active_response.never_block)
        for ip, yes in self.blocked.items():
            if yes != (ip in kernel) and ip not in never:
                self.found = self.found or f"right after a ruleset was loaded {ip} is {'not blocked' if yes else 'blocked again'}"

    found = None

    def _undone(self, was, how):
        """The state from before is back, or FAC says that it is not (and stops traffic)."""
        t, (before, foreign) = self.truth(), self.base
        if foreign and not self.am.alerts:
            self.touched = True         # the state from before was already changed by somebody else, and that is what came back
        if self.touched:
            return
        if self.am.alerts:
            self._count("alert " + "/".join(a["kind"] for a in self.am.alerts.values()))
            if any(a["kind"] == "lockdown" for a in self.am.alerts.values()) and t not in ("lockdown", before):
                self._fail(f"{how}: FAC says it stopped the traffic, the kernel holds {t}")
        elif t != before:
            self._fail(f"{how}: the kernel held {before} before and holds {t} now, and nothing is said")

    def _fail(self, text):
        raise Broken(text)

    def look(self):
        """What holds after every step."""
        if self.found:
            self._fail(self.found)
        self.quiet += 1
        try:
            if self.touched:
                live.forget()       # what somebody else does may be noticed 3 s later; what FAC does itself: at once
            st, t = self.am.status("host"), self.truth()
            state, should = st["live"]["state"], self._pend() if self.am.pending else self._running()
            if should is not None:
                if state == "loaded" and t != should:
                    self._fail(f"the screen says that {should} is live, the kernel holds {t}")
                if t == should and state != "loaded":
                    self._fail(f"the kernel holds {should}, the screen says {state} {st['live']['error']}")
            if t in ("absent", "lockdown") and state != t:
                self._fail(f"the kernel is {t}, the screen says {state}")
            if any(a["kind"] == "lockdown" for a in st["alerts"]) and t != "lockdown":
                self._fail(f"FAC says it stopped the traffic, the kernel holds {t}")
            if not self.am.pending and not self.touched and not st["alerts"] and t != (should if should is not None else "absent"):
                self._fail(f"confirmed is {should}, the kernel holds {t}, and nothing is said")
            if st["pending"] and not self.am.pending.timer.is_alive():
                self._fail("an apply waits for its confirmation, and no rollback is armed")
            if st["pending"] and not 0 <= st["pending"]["remaining"] <= 60 or st["pending"] and not -1 < st["pending"]["deadline"] - st["now"] <= 60:
                self._fail(f"the confirm window shows {st['pending']['remaining']} s, {st['pending']['deadline'] - st['now']:.0f} s")
            if self.m.theirs() != self.m.foreign:
                self._fail("a table of somebody else was changed")
            if not self.m.manage():
                self._fail(f"the administrator cannot reach the GUI any more ({t})")
            self._look_at_blocks(t)
            self._count(f"kernel {t if isinstance(t, str) else 'as configured'}")
        finally:
            self.quiet -= 1

    def _look_at_blocks(self, t):
        kernel = self._kernel_blocks()
        got = ids.BlockManager(self.am.store.dir).list("host")
        listed = {e["ip"]: e for e in got["active"]}
        for ip, e in listed.items():
            if e["in_kernel"] != (ip in kernel):
                self._fail(f"the list says in_kernel={e['in_kernel']} for {ip}, the kernel says {ip in kernel}")
            if not 0 < e["remaining"] <= 3600:
                self._fail(f"{ip} is on the list with {e['remaining']} s left")
        if hidden := kernel - set(listed) - {x["ip"] for x in got["kernel_only"]}:
            self._fail(f"{hidden} is blocked and shown nowhere")
        live_cfg = applymod.live_config(self.am.store, "host")
        auto = {ip for ip, e in listed.items() if e["source"] == "auto"} | kernel - set(listed)
        for ip in {ME, ADMIN, NEVER} & kernel:
            self._fail(f"{ip} must never be blocked")
        if not self.touched and isinstance(t, int):
            if wrong := set(live_cfg.ips.active_response.never_block) & auto & kernel:
                if not self.am.alerts and self._settled:
                    self._fail(f"{wrong} is on the list of addresses that are never blocked, and is blocked")
        for ip in set(live_cfg.ips.active_response.never_block) & set(self.blocked) - set(listed):
            del self.blocked[ip]        # an automatic block of an address that must not be blocked any more: over for good
        for ip, yes in self.blocked.items():
            if yes and ip not in listed:
                self._fail(f"the block of {ip} got lost")
            if not yes and ip in kernel | set(listed):
                self._fail(f"{ip} was released and is blocked again")
            if yes and ip in listed and ip not in kernel and not self.touched and isinstance(t, int) and not self.am.alerts and self._settled:
                self._fail(f"{ip} is on the list, but the rules that FAC loaded let it through")

    _settled = False

    def end(self):
        """All troubles are over: FAC gets back to the confirmed state with its own means, and says so."""
        self.story.append(["end"])
        self.events = {}
        self._world("free")
        if self.am.pending:
            self._do("timeout", was={"truth": self.truth(), "running": self._running(), "pending": self._pend(), "touched": True})
        if self._running() is None and not self.am.alerts:
            return self.look()
        r = self.am.restore_confirmed("t", "host", "retry")
        if not r["ok"] or self.am.alerts:
            self._fail(f"without any trouble the confirmed configuration does not come back: {r} {self.am.alerts}")
        self.touched, self._settled = False, True
        self.look()
        fwd = sh("sysctl", "-n", "net.ipv4.ip_forward").stdout.strip()
        if fwd != ("0" if self._running() is None else "1"):
            self._fail(f"forwarding is {fwd} with {self._running()}")


def replay(story) -> str:
    """'' when every rule holds to the end, else what broke."""
    play = Play()
    try:
        for s in story:
            if s != ["end"]:
                play.step(*s)
        play.end()
        return ""
    except Broken as e:
        return str(e)
    finally:
        for k, v in play.count.items():
            COUNTS[k] = COUNTS.get(k, 0) + v
        play.close()


# ---- stories made up by Hypothesis
COUNTS: dict[str, int] = {}


def machine():
    from hypothesis import strategies as st
    from hypothesis.stateful import RuleBasedStateMachine, initialize, precondition, rule
    events = st.lists(st.tuples(st.integers(0, 40), st.sampled_from(TROUBLES)).map(list), max_size=3, unique_by=lambda e: e[0])
    few = st.lists(st.tuples(st.integers(0, 6), st.sampled_from(TROUBLES)).map(list), max_size=2, unique_by=lambda e: e[0])
    who, variant = st.integers(0, len(HOSTS) - 1), st.integers(0, CONFIGS - 1)

    class Rules(RuleBasedStateMachine):
        def __init__(self):
            super().__init__()
            self.play = Play()

        def go(self, *step):
            try:
                self.play.step(*step)
            except Broken as e:
                self.tell(e)

        def tell(self, e):
            raise Broken(f"{e}\nstory = {json.dumps(self.play.story)}") from None

        @initialize(k=st.sampled_from((None, 0, 1, 2, 3, 0, 1, 2)))
        def starts_with(self, k):
            if k is not None:
                self.change_quietly(k)

        waiting = precondition(lambda self: self.play.am.pending is not None)
        nothing_waits = precondition(lambda self: self.play.am.pending is None)

        @nothing_waits
        @rule(k=variant, events=events)
        def change_with_a_window(self, k, events):
            self.go("edit", k)
            self.go("apply", True, events)

        @rule(k=variant, window=st.booleans(), events=events)
        def change(self, k, window, events):
            self.go("edit", k)
            self.go("apply", window, events)

        @rule(k=variant)
        def change_quietly(self, k):
            self.go("edit", k)
            self.go("apply", False, [])

        @waiting
        @rule(what=st.sampled_from(("confirm", "confirm", "rollback", "timeout", "timeout")), events=events)
        def decide(self, what, events):
            self.go(what, events)

        @waiting
        @rule(other=st.sampled_from(("confirm", "confirm", "rollback", "apply")))
        def at_once(self, other):
            self.go("race", other)

        @rule(events=events)
        def restart(self, events):
            self.go("restart", events)

        @nothing_waits
        @rule(events=events)
        def retry(self, events):
            self.go("retry", events)

        @rule(i=who, events=few)
        def block(self, i, events):
            self.go("block", i, events)

        @rule(i=who, events=few)
        def unblock(self, i, events):
            self.go("unblock", i, events)

        @rule(i=st.integers(0, len(HOSTS) + 2), seen=st.booleans(), events=few)
        def alert(self, i, seen, events):
            self.go("alert", i, seen, events)

        @rule(what=st.sampled_from(("cut", "rule", "unrule", "empty-sets", "clock+", "clock-", "full", "free", "aux-dies")))
        def world(self, what):
            self.go("world", what)

        def teardown(self):
            for k, v in self.play.count.items():
                COUNTS[k] = COUNTS.get(k, 0) + v
            try:
                self.play.end()
            except Broken as e:
                self.tell(e)
            finally:
                self.play.close()
    return Rules


def settings_for(examples: int, steps: int = 12, **more):
    from hypothesis import HealthCheck, settings
    return settings(max_examples=examples, stateful_step_count=steps, deadline=None, database=None, suppress_health_check=list(HealthCheck), **more)


def kind_of(broke: str) -> str:
    """The same rule broken in the same way, whatever the addresses and numbers."""
    return re.sub(r"\b[0-9a-f.:]*\d[0-9a-f.:]*\b", "N", broke.split("\n")[0])[:70]


def shorten(story: list, until: float = float("inf")) -> tuple[list, str]:
    """Leave out steps, and troubles within a step, for as long as the same kind of thing breaks."""
    story = [s for s in story if s != ["end"]]
    broke = replay(story)
    kind = kind_of(broke)

    def fewer(s):
        for i in range(len(s) - 1, -1, -1):
            yield s[:i] + s[i + 1:]
        for i, x in enumerate(s):
            if isinstance(x[-1], list):
                for k in range(len(x[-1])):
                    yield s[:i] + [[*x[:-1], x[-1][:k] + x[-1][k + 1:]]] + s[i + 1:]
    again = bool(broke)
    while again and time.time() < until:
        again = False
        for shorter in fewer(story):
            if kind_of(out := replay(shorter)) == kind:
                story, broke, again = shorter, out, True
                break
    return story, broke


def hunt(seconds: float, seed_: int, out: Path) -> dict:
    """Stories until the time is over. What breaks is shortened and written to ``out``, the shortest one of each kind, and the search goes on."""
    from hypothesis import Phase, seed
    from hypothesis.stateful import run_state_machine_as_test
    logging.disable(logging.CRITICAL)
    Machine.get()
    end, runs, kinds, stories = time.time() + seconds, 0, {}, [0]
    out.mkdir(exist_ok=True, parents=True)

    class Enough(Exception):
        pass

    class Counted(machine()):
        def __init__(self):
            if time.time() > end:
                raise Enough
            stories[0] += 1
            super().__init__()
    while time.time() < end:
        try:
            run_state_machine_as_test(seed(seed_ + runs)(Counted), settings=settings_for(300, phases=[Phase.generate], print_blob=False))
        except Enough:
            break
        except Exception as e:  # noqa: BLE001 - several different ones come as a group
            if time.time() > end:
                break
            for one in getattr(e, "exceptions", None) or [e]:
                if not isinstance(one, Broken):
                    raise
                story, broke = shorten(json.loads(str(one).rsplit("story = ", 1)[1]), end + 120)
                key = kind_of(broke or "only once: " + str(one))
                kinds[key] = kinds.get(key, 0) + 1
                f = out / (hashlib.sha256(key.encode()).hexdigest()[:10] + ".json")
                if not f.exists() or len(json.dumps(story)) < len(json.dumps(json.loads(f.read_text())["story"])):
                    f.write_text(json.dumps({"broke": broke or str(one), "story": story}, indent=1))
        runs += 1
    return {"stories": stories[0], "broke": kinds, "went through": dict(sorted(COUNTS.items()))}


def main():
    logging.disable(logging.CRITICAL)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--minutes", type=float, default=50)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", type=Path, default=Path("broken"))
    ap.add_argument("--replay", type=Path)
    ap.add_argument("--code", help="folder of the FAC to play with (default: this one)")
    a = ap.parse_args()
    if a.replay:
        broke = replay(json.loads(a.replay.read_text())["story"])
        print(broke or "every rule holds")
        raise SystemExit(bool(broke))
    r = hunt(a.minutes * 60, a.seed, a.out)
    print(json.dumps(r, indent=1))
    raise SystemExit(bool(r["broke"]))


if __name__ == "__main__":
    main()

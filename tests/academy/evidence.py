"""The commands and results of the Firewall Academy, measured (docs/education/EDUCATION_VERIFICATION.md).

    FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh build [03 05 ...]     # run the examples, write the result files
    FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh check [03 05 ...]     # run them again and compare

Nothing on a unit page that looks like a terminal is typed by hand: every example runs here, in network namespaces that are thrown
away, and is stored in frontend/js/edu/content/academy/evidence/<unit>.json with its command, output, exit code, tool and kernel
versions and date. ``check`` compares the exit codes and the *facts* (passed, blocked, which rule counted, the order of rules).
Counters, ports, times and process numbers change on every run; they are not compared and the page says so.

An example that has to fail is measured the same way: ``kind="fail"``. ``kind="answer"``: the result decides an exercise of the page.
Never runs outside a namespace of its own (tests/apart.py). It does not read or change the firewall of the machine.
"""
from __future__ import annotations

import datetime
import getpass
import importlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "tests"), str(Path(__file__).parent)]
OUT = ROOT / "frontend/js/edu/content/academy/evidence"
AGENT = str(ROOT / "backend/fac/engine/lab_agent.py")
ENV = {**os.environ, "LC_ALL": "C", "LANG": "C", "PATH": "/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM": "dumb"}
EXAMPLES: dict[str, "Example"] = {}


@dataclass
class Example:
    id: str
    fn: object
    env: str        # "box": one empty namespace; "tri": PC - firewall - server; "lab": FAC and its Practice Lab
    kind: str       # ok | fail | answer
    expect: dict = field(default_factory=dict)
    vary: bool = True


def example(id: str, env: str = "tri", kind: str = "ok", vary: bool = True, **expect):
    """``expect``: the facts this example has to show. A build whose facts are different writes nothing."""
    def put(fn):
        assert id not in EXAMPLES, id
        EXAMPLES[id] = Example(id, fn, env, kind, expect, vary)
        return fn
    return put


def private(text: str) -> str:
    """The repository is public: no name of this machine, user or folder in a result."""
    for word, by in ((str(ROOT), "/opt/fac"), (str(Path.home()), "/home/student"), (socket.gethostname(), "fac-vm"),
                     (os.environ.get("SUDO_USER") or os.environ.get("USER") or getpass.getuser(), "student")):
        if word and word not in ("root", "/", "/root", "fac"):
            text = re.sub(rf"(?<![\w.]){re.escape(word)}(?![\w])", by, text)
    prefix = os.environ.get("FAC_LAB_PREFIX", "fac")
    return re.sub(rf"\b{re.escape(prefix)}-(?=fw|lan|wan|dmz|road)", "fac-", text) if prefix != "fac" else text


class Run:
    """What an example gets: run commands, note facts."""

    def __init__(self, env: str, world):
        self.env, self.world, self.steps, self.facts, self.data = env, world, [], {}, {}

    def run(self, cmd: str, at: str = "fw", fold: bool = False, hide: bool = False, input: str | None = None, timeout: float = 15,
            keep: str | None = None, ns: bool = True, cwd: str | None = None) -> "Res":
        """Run ``cmd`` (as a student would type it) in namespace ``at``. fold: setup, shown closed. hide: not shown at all.
        keep: regular expression, only the lines that match are stored (the page says that lines were left out).
        cwd: the folder the command is run in (for files of FAC, whose folder has another name on every machine)."""
        argv = (["ip", "netns", "exec", self.world.name(at)] if ns else []) + ["sh", "-c", cmd]
        p = subprocess.run(argv, input=input, capture_output=True, text=True, timeout=timeout, env=ENV, cwd=cwd)
        out = private((p.stdout + p.stderr).rstrip("\n"))
        cut = False
        if keep:
            lines = [x for x in out.split("\n") if re.search(keep, x)]
            cut, out = len(lines) != len(out.split("\n")), "\n".join(lines)
        if not hide:
            self.steps.append({"at": at, "cmd": private(cmd), "out": out, "rc": p.returncode, **({"fold": True} if fold else {}),
                               **({"cut": True} if cut else {}), **({"in": private(input)} if input else {})})
        raw = p.stdout + p.stderr
        # what an example decides on is what the page shows: with ``keep`` only those lines, or another rule's counter would count as proof
        return Res(p.returncode, "\n".join(x for x in raw.split("\n") if re.search(keep, x)) if keep else raw)

    def setup(self, *cmds: str, at: str = "fw", fold: bool = True):
        for c in cmds:
            r = self.run(c, at=at, fold=fold)
            assert r.rc == 0, f"{c}: {r.out}"

    def fact(self, **facts):
        self.facts.update(facts)

    def tcp(self, dst: str, port: int, at: str = "pc", hide: bool = False) -> bool:
        """A real TCP connection with curl; True = the server answered."""
        host = f"[{dst}]" if ":" in dst else dst
        return self.run(f"curl -s -S -m 2 http://{host}:{port}/", at=at, hide=hide).rc == 0


    def trace(self, fn, keep: str | None = None, at: str = "fw"):
        """``nft monitor trace`` while ``fn()`` sends a packet: the kernel says itself which chains it went through."""
        p = subprocess.Popen(["ip", "netns", "exec", self.world.name(at), "nft", "monitor", "trace"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, env=ENV)
        time.sleep(0.5)
        fn()
        time.sleep(0.5)
        p.kill()                                     # `unshare` makes everything in here ignore SIGTERM
        lines = private(p.communicate()[0]).rstrip("\n").split("\n")
        ids = [m.group(1) for x in lines if (m := re.match(r"trace id (\w+)", x))]
        lines = [x.replace(f"trace id {ids[0]} ", "") for x in lines if ids and f"trace id {ids[0]} " in x]      # the first packet only
        again = next((i for i, x in enumerate(lines) if i and " packet:" in x and x.split(" packet:")[0] == lines[0].split(" packet:")[0]), len(lines))
        lines = lines[:again]
        kept = [re.sub(r"ether saddr .*? (?=ip6? saddr)|ip dscp .*?(?=ip ttl)|ip id \d+ ip length \d+ |tcp window \d+ ?", "", x) for x in lines
                if not keep or re.search(keep, x)]
        self.steps.append({"at": at, "cmd": "nft monitor trace", "out": "\n".join(kept), "rc": 0, **({"cut": True} if kept != lines else {})})
        return kept


@dataclass
class Res:
    rc: int
    out: str


def _sh(*argv: str, ns: str | None = None):
    p = subprocess.run((["ip", "netns", "exec", ns] if ns else []) + list(argv), capture_output=True, text=True, env=ENV)
    assert p.returncode == 0, f"{argv}: {p.stderr}"
    return p.stdout


class Tri:
    """PC 192.168.10.10 - (ens34) firewall (ens33) - server 203.0.113.50, with IPv6 beside it. Same addresses as the Practice Lab,
    but without FAC: for rules that are written by hand. ``box`` uses only the firewall."""
    NS = {"fw": "ev-fw", "pc": "ev-pc", "web": "ev-web"}

    def __init__(self, hosts: bool = True):
        self.procs = []
        for n in self.NS.values() if hosts else [self.NS["fw"]]:
            _sh("ip", "netns", "add", n)
            _sh("ip", "link", "set", "lo", "up", ns=n)
            _sh("sysctl", "-qw", "net.ipv6.conf.default.accept_dad=0", ns=n)       # no wait of two seconds for each new address
        if not hosts:
            return
        for n, dev, a, b in (("pc", "ens34", "192.168.10", "2001:db8:10::"), ("web", "ens33", "203.0.113", "2001:db8:50::")):
            last = "10" if n == "pc" else "50"
            _sh("ip", "link", "add", dev, "netns", self.NS["fw"], "type", "veth", "peer", "name", "eth0", "netns", self.NS[n])
            for ns, d, ip4, ip6 in ((self.NS["fw"], dev, f"{a}.1/24", f"{b}1/64"), (self.NS[n], "eth0", f"{a}.{last}/24", f"{b}{last}/64")):
                _sh("ip", "addr", "add", ip4, "dev", d, ns=ns)
                _sh("ip", "addr", "add", ip6, "dev", d, "nodad", ns=ns)
                _sh("ip", "link", "set", d, "up", ns=ns)
            _sh("ip", "route", "add", "default", "via", f"{a}.1", ns=self.NS[n])
            _sh("ip", "-6", "route", "add", "default", "via", f"{b}1", ns=self.NS[n])
        for k in ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"):
            _sh("sysctl", "-qw", f"{k}=1", ns=self.NS["fw"])
        self.serve("web", "tcp:80,tcp:22,tcp:443")
        time.sleep(0.5)

    def name(self, at: str) -> str:
        return self.NS[at]

    def serve(self, at: str, what: str):
        self.procs.append(subprocess.Popen(["ip", "netns", "exec", self.NS[at], sys.executable, str(Path(__file__).with_name("serve6.py")), at, what],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

    def close(self):
        for p in self.procs:
            p.kill()
            p.wait()
        for n in self.NS.values():
            subprocess.run(["ip", "netns", "del", n], capture_output=True)


class Lab:
    """FAC itself through its HTTP API (no login), and its Practice Lab."""
    AT = {"fw": "fac-fw", "pc": "fac-lan", "web": "fac-wan", "dmz": "fac-dmz", "road": "fac-road"}

    def __init__(self):
        os.environ["FAC_AUTH"] = "off"
        os.environ["FAC_DATA_DIR"] = self.dir = tempfile.mkdtemp(prefix="fac-academy-")
        from fastapi.testclient import TestClient
        from fac.app import create_app
        self.api = TestClient(create_app(Path(self.dir)), headers={"X-FAC-Request": "1", "X-FAC-Draft": "edu"})
        r = self.post("/api/lab/create")
        assert r["ok"], [s for s in r["steps"] if not s["ok"]]
        self.start = self.get("/api/config")
        self.apply()

    def get(self, path):
        r = self.api.get(path)
        assert r.status_code == 200, f"{path}: {r.status_code} {r.text[:300]}"
        return r.json()

    def post(self, path, body=None, method="post"):
        r = getattr(self.api, method)(path, json=body or {})
        assert r.status_code == 200, f"{path}: {r.status_code} {r.text[:300]}"
        return r.json()

    def apply(self, change=None, fresh=True):
        """Load the baseline, changed by ``change(config)``, into the Lab. fresh: forget the sessions of the example before."""
        cfg = json.loads(json.dumps(self.start))
        if change:
            change(cfg)
        self.post("/api/config", cfg, "put")
        for a, b in zip(cfg["policies"], self.get("/api/config")["policies"]):
            assert a.items() <= b.items(), f"FAC did not take this policy as written: {a}"        # a misspelt field would be ignored
        if fresh:
            subprocess.run(["ip", "netns", "exec", self.name("fw"), "conntrack", "-F"], capture_output=True)
        r = self.post("/api/apply", {"target": "lab", "confirm_timeout": 0, "message": "academy"})
        assert r["ok"], r
        return r

    def name(self, at: str) -> str:
        from fac.engine import runner
        return runner.labns(self.AT.get(at, at))

    def close(self):
        try:
            self.post("/api/lab/destroy")
        finally:
            shutil.rmtree(self.dir, ignore_errors=True)


def versions() -> dict:
    def v(*argv, pat=r"(\d+\.\d+[\w.]*)"):
        try:
            p = subprocess.run(argv, capture_output=True, text=True, env=ENV)
        except FileNotFoundError:
            return None
        m = re.search(pat, p.stdout + p.stderr)
        return m and m.group(1)
    osr = dict(x.split("=", 1) for x in Path("/etc/os-release").read_text().splitlines() if "=" in x)
    return {"os": osr["PRETTY_NAME"].strip('"').rsplit(" LTS", 1)[0], "kernel": re.match(r"\d+\.\d+", platform.release()).group(),
            "nft": v("nft", "-v"), "iptables": v("iptables", "-V"), "iproute2": v("ip", "-V", pat=r"iproute2-([\d.]+)")}


def measure(ids: list[str]) -> tuple[dict[str, dict], list[str]]:
    from apart import isolated
    if not isolated():
        sys.exit("only in a namespace of its own: FAC_RUN=tests/academy/evidence.py tests/agent/run_rootless.sh build")
    done, bad, lab = {}, [], None
    for i in sorted(ids, key=lambda i: (EXAMPLES[i].env == "lab", i)):
        x = EXAMPLES[i]
        world = None
        try:
            if x.env == "lab":
                world = lab = lab or Lab()
                lab.apply()
            else:
                world = Tri(hosts=x.env == "tri")
            e = Run(x.env, world)
            x.fn(e)
            wrong = {k: {"expected": v, "measured": e.facts.get(k)} for k, v in x.expect.items() if e.facts.get(k) != v}
            if wrong:
                bad.append(f"{i}: {wrong}")
                for s in e.steps:
                    print(f"    [{s['at']}] $ {s['cmd']}  -> {s['rc']}\n{s['out']}", file=sys.stderr)
            done[i] = {"kind": x.kind, "env": x.env, "vary": x.vary, "steps": e.steps, "facts": json.loads(private(json.dumps(e.facts, ensure_ascii=False))),
                       **({"data": json.loads(private(json.dumps(e.data, ensure_ascii=False)))} if e.data else {})}
        except Exception as err:        # one broken example must not hide the others
            bad.append(f"{i}: {type(err).__name__}: {err}")
        finally:
            if world and x.env != "lab":
                world.close()
        print(("BAD " if bad and bad[-1].startswith(i + ":") else "ok  ") + i, flush=True)
    if lab:
        lab.close()
    return done, bad


def compare(old: dict, new: dict) -> list[str]:
    """The meaning of two runs of one example: exit codes and facts."""
    diff = [f"fact {k}: stored {old['facts'].get(k)!r}, now {new['facts'].get(k)!r}"
            for k in sorted({*old["facts"], *new["facts"]}) if old["facts"].get(k) != new["facts"].get(k)]
    a, b = ([(s["cmd"], s["rc"]) for s in x["steps"]] for x in (old, new))
    return diff + ([] if a == b else [f"commands or exit codes: stored {a}, now {b}"])


def main(argv: list[str]) -> int:
    mode, units = (argv or [""])[0], argv[1:]
    if mode not in ("build", "check"):
        print(__doc__)
        return 2
    for f in sorted(Path(__file__).parent.glob("ex[0-9]*.py")):
        importlib.import_module(f.stem)
    ids = [i for i in EXAMPLES if not units or i.split("-")[0] in units or i in units]
    if not ids:
        print(f"no example is called {' '.join(units)} (units are written with two digits: 03)")
        return 2
    done, bad = measure(ids)
    groups: dict[str, dict] = {}
    for i, r in sorted(done.items()):
        groups.setdefault(i.split("-")[0], {})[i] = r
    if mode == "build":
        if bad:
            print("\nnot written, these are not what they should be:\n  " + "\n  ".join(bad))
            return 1
        OUT.mkdir(parents=True, exist_ok=True)
        for unit, rs in groups.items():
            f = OUT / f"{unit}.json"
            keep = json.loads(f.read_text())["examples"] if f.exists() else {}
            now = {"date": datetime.date.today().isoformat(), **versions()}
            keep = {k: v for k, v in keep.items() if k in EXAMPLES}
            keep.update({k: {**v, "on": now} for k, v in rs.items()})
            f.write_text(json.dumps({"generated": "tests/academy/evidence.py build", "unit": unit,
                                     "examples": dict(sorted(keep.items()))}, ensure_ascii=False, indent=1) + "\n")
    else:
        for unit, rs in groups.items():
            f = OUT / f"{unit}.json"
            old = json.loads(f.read_text())["examples"] if f.exists() else {}
            for i, r in rs.items():
                bad += [f"{i}: {d}" for d in (compare(old[i], r) if i in old else ["not stored yet"])]
    n = {k: sum(EXAMPLES[i].kind == k for i in done) for k in ("ok", "fail", "answer")}
    cmds = sum(len(r["steps"]) for r in done.values())
    print(f"\n{mode}: {len(done)} examples ({n['ok']} work, {n['fail']} have to fail, {n['answer']} decide an answer), "
          f"{cmds} commands, {len({b.split(':')[0] for b in bad})} wrong")
    for b in bad:
        print("  " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.modules["evidence"] = sys.modules["__main__"]       # the examples import this module by name
    sys.exit(main(sys.argv[1:]))

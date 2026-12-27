"""How fast and how heavy FAC is, for one version or for two in turns. Nothing here can reach a real firewall.

    FAC_RUN=tests/bench/bench.py tests/agent/run_rootless.sh --rounds 7 --out bench.json before=../old after=.

server    seconds from the start of the process to the first answer; memory (RSS and PSS, with children) and CPU time per
          minute when nobody looks at it (30 s, after 10 s of rest)
policies  10, 100, 1000 policies: reading the configuration, compiling it, and a whole apply with its confirm, as the API does
          it (target "host" = this throw-away namespace), and how much of that nft itself needs
gap       while the ruleset is replaced: packets of an open connection and of new ones (one of each every 0.5 ms), how many are
          lost and the longest silence. "none" is the same without an apply: what the machine loses by itself

Every measurement runs in a process of its own; the versions take turns, and who begins changes every round, so a slow moment
hits both. With two versions the paired difference after - before is given with its standard error: a difference smaller than
about twice the error is not one. The first screen is measured by tests/e2e/perf_compare.py (needs a browser)."""
from __future__ import annotations

import argparse
import json
import os
import platform
import random
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve()
SIZES = (10, 100, 1000)


def isolated() -> bool:
    """Root of a network namespace that is not the one of the machine (run_rootless.sh, or "sudo unshare -nm" on a test machine)."""
    if os.geteuid():
        return False
    if Path("/proc/self/uid_map").read_text().split() != ["0", "0", "4294967295"]:
        return True
    return os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")


class TooBig(Exception):
    """Without the real root the kernel takes 200 KB of rules at once (net.core.wmem_max); nft asks for more with SO_SNDBUFFORCE."""


def good(r: dict):
    if "Message too long" in (r.get("error") or ""):
        raise TooBig
    if not r["ok"]:
        raise RuntimeError(r.get("error"))


def sh(*argv, ns=None, ok=True):
    r = subprocess.run([*(["ip", "netns", "exec", ns] if ns else []), *argv], capture_output=True, text=True)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(argv)}: {r.stderr[:300]}")
    return r


# ------------------------------------------------------------- one measurement = one process (argv: --one <what> <folder> ...)
def config(n: int) -> dict:
    """An ordinary firewall with n policies: hosts, networks and groups, a few services, some logged, 10 port forwards at most."""
    from fac.defaults import DEFAULT_CONFIG
    r = random.Random(n)
    c = json.loads(json.dumps(DEFAULT_CONFIG))
    c["addresses"] = [{"name": f"H{i}", "type": "host", "value": [f"10.{i // 250 % 250}.{i % 250}.{1 + i % 200}"]} for i in range(max(20, n // 2))]
    c["addresses"] += [{"name": f"N{i}", "type": "network", "value": [f"10.{100 + i % 100}.{i % 250}.0/24"]} for i in range(max(10, n // 10))]
    names = [a["name"] for a in c["addresses"]]
    c["addresses"] += [{"name": f"G{i}", "type": "group", "value": r.sample(names, 5)} for i in range(max(3, n // 20))]
    names = [a["name"] for a in c["addresses"]]
    svc = [s["name"] for s in c["services"]] or ["any"]
    zones = [z["name"] for z in c["zones"] if z["interfaces"]]
    # the first rule lets the measured traffic through only after all the others were read
    c["policies"] = [{"id": i + 1, "name": f"p{i}", "enabled": True, "src_zone": r.choice(zones), "dst_zone": r.choice(zones), "src": r.sample(names, r.choice((1, 1, 2))),
                      "dst": r.sample(names, r.choice((1, 1, 3))), "service": r.sample(svc, 1), "action": r.choice(("accept", "drop")), "log": i % 7 == 0} for i in range(n - 1)]
    c["policies"].append({"id": n, "name": "last", "enabled": True, "src_zone": "any", "dst_zone": "any", "src": ["any"], "dst": ["any"], "service": ["any"], "action": "accept", "log": False})
    c["nat"] = [{"id": i + 1, "name": f"f{i}", "enabled": True, "type": "dnat", "in_interface": "ens33", "protocol": "tcp", "dport": str(9000 + i), "to_address": "192.168.10.10",
                 "to_port": 80} for i in range(min(10, n // 10))]
    return c


def machine():
    """This namespace is the firewall, with a client behind ens34 and a server behind ens33."""
    sh("ip", "link", "add", "ens35", "type", "veth", "peer", "name", "ens35-peer")
    for dev, ns, fw, peer in (("ens33", "b-wan", "203.0.113.1", "203.0.113.60"), ("ens34", "b-lan", "192.168.10.1", "192.168.10.10")):
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "addr", "add", f"{fw}/24", "dev", dev)
        sh("ip", "link", "set", dev, "up")
        sh("ip", "addr", "add", f"{peer}/24", "dev", "eth0", ns=ns)
        sh("ip", "link", "set", "eth0", "up", ns=ns)
        sh("ip", "route", "add", "default", "via", fw, ns=ns)
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1")


def away():
    for ns in ("b-wan", "b-lan"):
        sh("ip", "netns", "del", ns, ok=False)
    for dev in ("ens33", "ens34", "ens35"):
        sh("ip", "link", "del", dev, ok=False)
    sh("nft", "delete", "table", "inet", "fac", ok=False)


def one_policies(n: int) -> dict:
    from fac.compiler.nft import compile_config
    from fac.engine import runner
    from fac.engine.apply import ApplyManager
    from fac.models import FacConfig
    from fac.store import Store
    raw = config(n)
    spent = {"nft": 0.0}
    real = runner.subprocess.run

    def timed(argv, *a, **k):
        t = time.perf_counter()
        try:
            return real(argv, *a, **k)
        finally:
            if "nft" in argv:
                spent["nft"] += time.perf_counter() - t
    out = {}
    t = time.perf_counter()
    cfg = FacConfig.model_validate(raw)
    out["read_ms"] = time.perf_counter() - t
    t = time.perf_counter()
    compile_config(cfg)
    out["compile_ms"] = time.perf_counter() - t
    machine()
    runner.subprocess.run = timed
    try:
        with tempfile.TemporaryDirectory() as d:
            am = ApplyManager(Store(Path(d) / "data"))
            am.store.save_candidate(cfg)
            for name in ("apply_ms", "again_ms"):      # the first apply on an empty machine, then one more over it
                spent["nft"], c0, t = 0.0, time.process_time(), time.perf_counter()
                good(am.apply("bench", "", "host", 60))
                assert am.confirm("bench")["ok"]
                out[name] = time.perf_counter() - t
                out[name.replace("_ms", "_nft_ms")] = spent["nft"]
                out[name.replace("_ms", "_python_cpu_ms")] = time.process_time() - c0
    except TooBig:
        pass
    finally:
        runner.subprocess.run = real
        away()
    return {k: round(v * 1000, 2) for k, v in out.items()}


SENDER = """
import socket, struct, sys, time
end = time.monotonic() + float(sys.argv[1]); n = 0; step = .0005
old = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); old.bind(("", 5000)); old.connect(("203.0.113.60", 7000))
t = time.monotonic()
while t < end:
    old.send(struct.pack("!cId", b"o", n, t))
    new = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)      # a port of its own: a new connection for the firewall
    new.sendto(struct.pack("!cId", b"n", n, t), ("203.0.113.60", 7000)); new.close()
    n += 1; t += step
    while time.monotonic() < t: pass
print(n)
"""


def one_gap(n: int, apply: bool) -> dict:
    from fac.engine.apply import ApplyManager
    from fac.models import FacConfig
    from fac.store import Store
    machine()
    code = "import socket,sys,time\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.setsockopt(1,8,1<<23);s.bind(('',7000));s.settimeout(3);print(1,flush=True)\n" \
           "import struct\no=[]\ntry:\n while 1:\n  d=s.recv(64);o.append((d[:1].decode(),struct.unpack('!I',d[4:8])[0] if len(d)==16 else 0,time.monotonic()))\nexcept OSError: pass\n" \
           "import json;print(json.dumps(o))"
    code = code.replace("struct.unpack('!I',d[4:8])[0] if len(d)==16 else 0", "struct.unpack('!cId',d)[1]")
    try:
        with tempfile.TemporaryDirectory() as d:
            am = ApplyManager(Store(Path(d) / "data"))
            am.store.save_candidate(FacConfig.model_validate(config(n)))
            good(am.apply("bench", "", "host", 0))
            sink = subprocess.Popen(["ip", "netns", "exec", "b-wan", sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
            sink.stdout.readline()
            result: dict = {}
            src = subprocess.Popen(["ip", "netns", "exec", "b-lan", sys.executable, "-c", SENDER, "4"], stdout=subprocess.PIPE, text=True)
            time.sleep(1.2)
            if apply:
                raw = config(n)
                raw["policies"][0]["name"] = "changed"
                raw["policies"][0]["action"] = "reject"
                am.store.save_candidate(FacConfig.model_validate(raw))
                worker = threading.Thread(target=lambda: result.update(am.apply("bench", "", "host", 0)))
                worker.start()
                worker.join()
                assert result["ok"], result
            sent = int(src.communicate()[0])
            got = json.loads(sink.communicate()[0])
    except TooBig:
        return {}
    finally:
        away()
    out = {}
    for kind, name in (("o", "open"), ("n", "new")):
        mine = [(i, t) for k, i, t in got if k == kind]
        gaps = [b[1] - a[1] for a, b in zip(mine, mine[1:])]
        out[f"{name}_lost"] = sent - len({i for i, _ in mine})
        out[f"{name}_longest_silence_ms"] = round(max(gaps) * 1000, 2)
    return out


def _tree(pid: int) -> list[int]:
    kids = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    return [pid] + [x for k in kids for x in _tree(int(k))]


def one_server(folder: str, rest: float = 10, watch: float = 30) -> dict:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with tempfile.TemporaryDirectory() as d:
        env = dict(os.environ, FAC_DATA_DIR=d, FAC_AUTH="off")
        t0 = time.perf_counter()
        p = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--host", "127.0.0.1", "--port", str(port)],
                             cwd=Path(folder) / "backend", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            while True:
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/api/me", timeout=2).read()
                    break
                except OSError:
                    if p.poll() is not None or time.perf_counter() - t0 > 60:
                        raise RuntimeError("the server did not start")
                    time.sleep(.005)
            start = time.perf_counter() - t0

            def cpu():
                f = Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()
                return sum(int(x) for x in f[11:15]) / os.sysconf("SC_CLK_TCK")     # own time and that of ended children
            time.sleep(rest)
            a = cpu()
            time.sleep(watch)
            b = cpu()
            mem = {"rss": 0, "pss": 0}
            for pid in _tree(p.pid):
                for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
                    if line.startswith(("Rss:", "Pss:")):
                        mem[line[:3].lower()] += int(line.split()[1])
        finally:
            p.terminate()
            p.wait(20)
    return {"start_ms": round(start * 1000), "idle_cpu_ms_per_min": round((b - a) * 1000 * 60 / watch), "rss_mb": round(mem["rss"] / 1024, 1), "pss_mb": round(mem["pss"] / 1024, 1)}


# ------------------------------------------------------------- the whole table
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("versions", nargs="+", help="name=folder, one or two")
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--only", default="server,policies,gap")
    ap.add_argument("--sizes", default=",".join(map(str, SIZES)))
    ap.add_argument("--out", type=Path)
    a = ap.parse_args()
    if not isolated():
        sys.exit("only in a throw-away namespace: FAC_RUN=tests/bench/bench.py tests/agent/run_rootless.sh ...")
    versions = [(n, str(Path(f).resolve())) for n, f in (v.split("=", 1) for v in a.versions)]
    jobs = []
    for what in a.only.split(","):
        jobs += [("server", [])] if what == "server" else [(what, [s, *x]) for s in a.sizes.split(",") for x in ([["none"], ["apply"]] if what == "gap" else [[]])]
    runs: dict = {}
    for i in range(a.rounds):
        for job, extra in jobs:
            for name, folder in versions[::-1 if i % 2 else 1]:
                r = subprocess.run([sys.executable, str(HERE), "--one", job, folder, *extra], capture_output=True, text=True)
                if r.returncode:
                    sys.exit(f"{name} {job} {extra}: {r.stderr[-1500:]}")
                for k, v in json.loads(r.stdout.splitlines()[-1]).items():
                    runs.setdefault(" ".join([job, *extra, k]), {}).setdefault(name, []).append(v)
    table = {}
    for k, v in runs.items():
        row = {n: {"median": round(statistics.median(x), 2), "min": min(x), "max": max(x)} for n, x in v.items()}
        if len(versions) == 2 and a.rounds > 1:
            d = [y - x for x, y in zip(*(v[n] for n, _ in versions))]
            m, e = statistics.mean(d), statistics.stdev(d) / len(d) ** .5
            row["difference"] = {"mean": round(m, 2), "standard_error": round(e, 2), "real": abs(m) > 2 * e and abs(m) > 0}
        table[k] = row
    info = {"kernel": platform.release(), "python": platform.python_version(), "nft": sh("nft", "--version").stdout.strip(), "cpus": os.cpu_count(),
            "load": os.getloadavg(), "rounds": a.rounds, "versions": [n for n, _ in versions]}
    if a.out:
        a.out.write_text(json.dumps({"machine": info, "table": table, "runs": runs}, indent=1))
    print(f"{info}\n\n| | " + " | ".join(n for n, _ in versions) + (" | difference (± error) |" if len(versions) == 2 else " |") + "\n|---|" + "---:|" * (len(versions) + (len(versions) == 2)))
    for k, row in table.items():
        cells = [f"{row[n]['median']:g} ({row[n]['min']:g}–{row[n]['max']:g})" for n, _ in versions]
        if "difference" in row:
            x = row["difference"]
            cells.append(f"{x['mean']:+g} ± {x['standard_error']:g}" + ("" if x["real"] else " (none)"))
        print(f"| {k} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--one"]:
        what, where, *rest = sys.argv[2:]
        if not isolated():
            sys.exit("only in a throw-away namespace")
        sys.path.insert(0, str(Path(where) / "backend"))
        print(json.dumps(one_server(where) if what == "server" else one_policies(int(rest[0])) if what == "policies" else one_gap(int(rest[0]), rest[1] == "apply")))
    else:
        main()

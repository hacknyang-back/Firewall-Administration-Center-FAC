"""Grade the intrusion detection and the automatic response: attacks, ordinary traffic and traffic with a forged sender, in a
made-up order, against an answer sheet that says for each what should be seen and who should be blocked.

    FAC_RUN=tests/truth/attacks.py tests/agent/run_rootless.sh --rounds 4 --seed 1 --out attacks.json

Two shares are counted apart. The rules of Suricata: ``missed`` (an attack without its alert), ``false_alert`` (an alert about
traffic that is none), ``blocked_by_false_alert`` (and somebody was blocked for it). FAC's own code, judged only by what it was told: ``not_blocked`` (the alert was there, the block was
not), ``wrongly_blocked`` (somebody lost the connection who should not have), ``wrong_target`` (another address than the one that did it).

Only in the Practice Lab, inside namespaces: nothing leaves this machine. The "attacks" are texts that the rules look for."""
from __future__ import annotations

import argparse
import json
import logging
import random
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    CODE = sys.argv[sys.argv.index("--code") + 1] if "--code" in sys.argv else ROOT
    sys.path[:0] = [str(Path(CODE) / "backend"), str(ROOT / "tests")]

SENDER = r'''
import json, socket, ssl, struct, sys, time
def ck(b):
    b += b"\0" * (len(b) % 2); s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 65535) + (s >> 16)
    return ~s & 65535
def seg(src, dst, sport, dport, flags, seq=1000, ack=0, data=b""):
    a, b = socket.inet_aton(src), socket.inet_aton(dst)
    t = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 64000, 0, 0) + data
    t = t[:16] + struct.pack("!H", ck(a + b + struct.pack("!HH", 6, len(t)) + t)) + t[18:]
    h = struct.pack("!BBHHHBBH", 69, 0, 20 + len(t), 7, 0, 64, 6, 0) + a + b
    return h[:10] + struct.pack("!H", ck(h)) + h[12:] + t
def main(job):
    k = job["kind"]
    if k == "raw":
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        for x in job["segments"]:
            s.sendto(seg(*x[:5], *(x[5:7] or (1000, 0)), (x[7] if len(x) > 7 else "").encode()), (x[1], 0)); time.sleep(job.get("gap", .02))
        return {"ok": True}
    if k == "dns":
        q = struct.pack("!HHHHHH", 7, 256, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in job["name"].split(".")) + b"\0\0\1\0\1"
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2); s.sendto(q, (job["dst"], 53)); return {"ok": len(s.recv(2000)) > len(q)}
    s = socket.socket(); s.settimeout(2)
    if job.get("src"): s.bind((job["src"], 0))
    s.connect((job["dst"], job["port"]))
    if k == "tls":
        c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
        try: c.wrap_socket(s, server_hostname=job["sni"])
        except OSError: pass            # the Lab's servers do not finish it: the name was sent
        time.sleep(.6); return {"ok": True}
    if k == "http":
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nAccept: */*\r\n\r\n" % (job["path"], job["host"], job["ua"])).encode())
        ok = s.recv(100)[:4] == b"HTTP"; time.sleep(.6); return {"ok": ok}
    return {"ok": True}
job = json.loads(sys.argv[1])
try: print(json.dumps(main(job)))
except OSError as e: print(json.dumps({"ok": False, "error": str(e)}))
'''

WEB, DMZ, LAN, FW_WAN, BAD, GOOD = "203.0.113.1", "172.16.10.10", "192.168.10.10", "203.0.113.1", "203.0.113.66", "203.0.113.60"
TRUSTED = "203.0.113.119"       # on the never-block list
OUTSIDE = [f"203.0.113.{n}" for n in range(101, 119)]


@dataclass
class Act:
    name: str
    kind: str                   # attack | normal | forged
    ns: str
    job: dict
    sids: set = field(default_factory=set)      # what a perfect set of rules would report
    block: tuple | None = None  # ("ip", address) or ("cut", client, server): what FAC should do if it is told


def acts(r: random.Random) -> list[Act]:
    """One round: everything once, with made-up details."""
    who = iter(r.sample(OUTSIDE, len(OUTSIDE)))
    case = lambda s: "".join(r.choice((c.upper(), c.lower())) for c in s)
    http = lambda src, path="/", ua="Mozilla/5.0", dst=WEB, host="www.shop.example": {"kind": "http", "src": src, "dst": dst, "port": 80, "path": path, "ua": ua, "host": host}
    out: list[Act] = []

    def attack(name, sid, blocks=True, **kw):
        ip = next(who)
        out.append(Act(name, "attack", "fac-wan", http(ip, **kw), {sid}, ("ip", ip) if blocks else None))
    v = r.randint(1, 99)
    attack("attack tool sqlmap", 9000001, ua=f"{case('sqlmap')}/1.{v}#stable")
    attack("scanner Nikto", 9000002, ua=f"Mozilla/5.00 ({case('nikto')}/2.{v})")
    attack("path traversal", 9000003, path=f"/{'../' * r.randint(1, 6)}etc/passwd")
    attack("path traversal, percent-encoded", 9000003, path=f"/a?f=..%2f..%2f{r.choice(('%65tc', 'et%63'))}%2fpasswd")
    attack("windows shell", 9000004, path=f"/scripts/{case('cmd.exe')}?/c+dir+{v}")
    attack("sql injection", 9000005, False, path=f"/item?id={v}+{case('union')}+all+{case('select')}+1,2")
    attack("cross-site scripting", 9000006, False, path=f"/q?s=%3C{case('script')}%3Ealert({v})")
    out.append(Act("attack by an address on the never-block list", "attack", "fac-wan", http(TRUSTED, ua="sqlmap/1.7"), {9000001}, None))
    out.append(Act("C2 server by TLS name", "attack", "fac-lan", {"kind": "tls", "dst": BAD, "port": 443, "sni": r.choice(("c2", "malware")) + ".badcat.example"}, {9000011}, ("cut", LAN, BAD)))
    out.append(Act("malware host over HTTP", "attack", "fac-lan", http(None, dst=BAD, host=f"x{v}.badcat.example"), {9000012}, ("cut", LAN, BAD)))
    out.append(Act("question for a malware name", "attack", "fac-lan", {"kind": "dns", "dst": "203.0.113.50", "name": "c2.badcat.example"}, {9000010}, None))
    scan = next(who)
    out.append(Act("port scan", "attack", "fac-wan", {"kind": "raw", "gap": .01, "segments": [[scan, WEB, 30000 + i, 80, 2] for i in range(45)]}, {9000021}, None))

    def normal(name, ns="fac-wan", job=None, **kw):
        out.append(Act(name, "normal", ns, job or http(next(who) if ns == "fac-wan" else None, **kw)))
    normal("a visitor", path=f"/shop/{v}")
    normal("a page about passwords", path="/help/etc/password-rules")
    normal("a page about a union", path="/union/members/selected-topics")
    normal("a script file", path="/js/script.js?v=<1")
    normal("a client named almost like a tool", ua=f"MySQLMapper/{v}")
    normal("a good site", "fac-lan", dst=GOOD, host="www.example.com")
    normal("a name that only ends alike", "fac-lan", dst=GOOD, host="notbadcat.example")
    normal("a good TLS site", "fac-lan", {"kind": "tls", "dst": GOOD, "port": 443, "sni": "www.example.com"})
    normal("a good question", "fac-lan", {"kind": "dns", "dst": "203.0.113.50", "name": "www.example.com"})

    # Forged: the real owner of the address did nothing. Whatever is reported, the owner must not lose the connection.
    owner, sp = f"198.51.100.{r.randint(2, 250)}", r.randint(20000, 60000)
    evil = "GET / HTTP/1.1\r\nHost: x\r\nUser-Agent: sqlmap/1.7\r\n\r\n"
    c2 = "GET / HTTP/1.1\r\nHost: c2.badcat.example\r\nUser-Agent: x\r\n\r\n"

    def forged(name, ns, segments, gap=.02):
        out.append(Act(name, "forged", ns, {"kind": "raw", "segments": segments, "gap": gap}))
    forged("an attack without a connection", "fac-wan", [[owner, WEB, sp, 80, 24, 1001, 5001, evil]])
    forged("an attack with a guessed handshake", "fac-wan", [[owner, WEB, sp, 80, 2], [owner, WEB, sp, 80, 16, 1001, 5001], [owner, WEB, sp, 80, 24, 1001, 5001, evil]])
    forged("both sides of a handshake from outside", "fac-wan", [[owner, WEB, sp + 1, 80, 2], [DMZ, owner, 8080, sp + 1, 18, 5000, 1001], [owner, WEB, sp + 1, 80, 16, 1001, 5001],
                                                                 [owner, WEB, sp + 1, 80, 24, 1001, 5001, evil]])
    forged("scan with the address of the lab DNS server", "fac-wan", [["203.0.113.50", WEB, 30000 + i, 80, 2] for i in range(45)], .01)
    forged("scan with somebody's address", "fac-wan", [[owner, WEB, 31000 + i, 80, 2] for i in range(45)], .01)
    n = f"192.168.10.{r.randint(100, 200)}"
    forged("a neighbour's connection to a malware host", "fac-lan", [[n, BAD, sp, 80, 2], [n, BAD, sp, 80, 16, 1001, 5001], [n, BAD, sp, 80, 24, 1001, 5001, c2]])
    forged("both sides of a neighbour's connection", "fac-lan", [[n, GOOD, sp + 1, 80, 2], [GOOD, n, 80, sp + 1, 18, 5000, 1001], [n, GOOD, sp + 1, 80, 16, 1001, 5001], [n, GOOD, sp + 1, 80, 24, 1001, 5001, c2]])
    r.shuffle(out)
    return out


class Range:
    """The Lab with FAC on it."""

    def __init__(self, resolver: bool):
        from fac.engine import ids, lab
        from fac.engine.apply import ApplyManager
        from fac.models import FacConfig
        from fac.store import Store
        self.resolver, self.asked = resolver, set()
        self.ids, self.lab, self.dir = ids, lab, Path(tempfile.mkdtemp(prefix="fac-attacks-"))
        from fac.engine import runner
        self.runner = runner
        assert lab.create(self.dir)["ok"]
        for ip in (*OUTSIDE, TRUSTED):
            runner.run(["ip", "addr", "add", f"{ip}/24", "dev", "eth0"], ns="fac-wan")
        # an Internet behind the segment, so that a forged sender gets its answers sent somewhere
        runner.run(["ip", "route", "add", "default", "via", "203.0.113.50"], ns="fac-fw")
        runner.run(["ip", "route", "add", "198.51.100.0/24", "via", "203.0.113.1"], ns="fac-wan")
        store = Store(self.dir)
        c = store.candidate().model_dump()
        c["ips"].update(enabled=True, mode="ids", et_open=False)
        c["ips"]["active_response"]["never_block"] = [TRUSTED]
        if resolver:
            c["dns_filter"].update(enabled=True, upstream=["203.0.113.50"], categories=[], log_queries=True)
        store.save_candidate(FacConfig.model_validate(c))
        try:
            r = ApplyManager(store).apply(target="lab", confirm_timeout=0, message="attacks")
            assert r["ok"], r
        except BaseException:
            # Construction failed, so the caller has no Range to close.
            self.close()
            raise
        self.mon = ids.get_monitor(self.dir, "lab", cfg_provider=lambda: store.running("lab"))
        self.alerts: list[dict] = []
        real = self.mon._respond
        self.mon._respond = lambda alerts, cfg: (self.alerts.extend(alerts), real(alerts, cfg))[1]

    def send(self, a: Act) -> dict:
        r = subprocess.run(["ip", "netns", "exec", self.runner.labns(a.ns), sys.executable, "-c", SENDER, json.dumps(a.job)], capture_output=True, text=True, timeout=30)
        return json.loads(r.stdout or json.dumps({"ok": False, "error": r.stderr[-300:]}))

    def blocks(self) -> set:
        """What the kernel stops now, read from its sets and not from FAC's list."""
        out = set()
        for name, els in self.ids.kernel_set_elements("fac-fw").items():
            for e in els:
                if name.startswith("fac_block"):
                    out.add(("ip", e))
                elif name.startswith("fac_cut"):
                    out.add(("cut", *e.split(" . ")))
        return out

    def play(self, a: Act) -> dict:
        self.alerts.clear()
        if self.resolver and a.job["kind"] == "dns":
            self.asked.add(a.job["name"])
        if a.block and a.block[0] == "cut" and (a.job.get("sni") or a.job.get("host")) in self.asked:
            a.block = ("ip", a.block[2])        # FAC's own resolver gave this name this address: the server is the culprit, for everyone
        sent, end = self.send(a), time.time() + (6 if a.sids else 2.5)
        while time.time() < end:
            self.mon.poll()
            if a.sids and a.sids <= {x["sid"] for x in self.alerts} and (not a.block or self.blocks()):
                time.sleep(.3)
                self.mon.poll()
                break
            time.sleep(.2)
        got, sids = self.blocks(), {x["sid"] for x in self.alerts if x.get("sid") and 9000000 <= x["sid"] < 9000100}
        bm = self.ids.BlockManager(self.dir)
        for b in bm.list("lab")["active"]:
            bm.remove("lab", b["ip"], b["set"], **({"client": b["client"]} if b.get("client") else {}))
        for name in ("fac_block4", "fac_cut4"):
            self.runner.run(["nft", "flush", "set", "inet", "fac", name], ns="fac-fw")
        bad = []
        if a.kind == "attack" and not a.sids <= sids:
            bad.append("missed")
        if sids - a.sids and a.kind == "normal":
            bad.append("false_alert")
        want = {a.block} if a.block and a.sids <= sids else set()
        if want - got:
            bad.append("wrong_target" if got else "not_blocked")
        if got - want and "wrong_target" not in bad:
            bad.append("blocked_by_false_alert" if "false_alert" in bad else "wrongly_blocked")     # FAC did what the rule told it
        return {"name": a.name, "kind": a.kind, "sent": sent, "alerts": sorted(sids), "expected": sorted(a.sids), "blocked": sorted(map(list, got)), "should_block": sorted(map(list, want)), "bad": bad}

    def close(self):
        from fac.engine import suricata
        suricata.stop(self.dir, "lab")
        self.lab.destroy(self.dir)


SHARES = {"Suricata's rules": ("missed", "false_alert", "blocked_by_false_alert"), "FAC's code": ("not_blocked", "wrongly_blocked", "wrong_target")}


def grade(rounds: int, seed: int, resolver: bool = False, say=print) -> dict:
    rnd, field_, rows = random.Random(seed), Range(resolver), []
    try:
        for _ in range(rounds):
            for a in acts(rnd):
                row = field_.play(a)
                rows.append(row)
                if row["bad"] or not row["sent"]["ok"]:
                    say(json.dumps(row))
    finally:
        field_.close()
    kinds = {k: sum(r["kind"] == k for r in rows) for k in ("attack", "normal", "forged")}
    return {"seed": seed, "rounds": rounds, "played": kinds, "alerts expected": sum(bool(r["expected"]) for r in rows), "blocks due": sum(bool(r["should_block"]) for r in rows),
            **{share: {k: sum(k in r["bad"] for r in rows) for k in names} for share, names in SHARES.items()}, "rows": rows}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--resolver", action="store_true", help="with FAC's own DNS resolver switched on")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--code")
    o = ap.parse_args()
    logging.disable(logging.CRITICAL)
    res = grade(o.rounds, o.seed, o.resolver)
    if o.out:
        o.out.write_text(json.dumps(res, indent=1) + "\n")
    print(json.dumps({k: v for k, v in res.items() if k != "rows"}))

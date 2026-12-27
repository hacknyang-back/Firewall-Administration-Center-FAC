"""A real machine that is thrown away afterwards (GitHub Actions, or a VM of your own): install, a real firewall on the host, a crash,
the upgrade from the version before, an upgrade that fails, and the way back. Everything through the installed service, as an
administrator would do it.

    sudo python3 tests/machine/check.py --old <folder of the version before> --out machine.json --this-is-a-disposable-machine

The machine becomes a router between two network namespaces, "client" (LAN) and "outside" (WAN), so that real packets say what
the firewall does. Its own network card stays out of the configuration; the connections the machine opened itself stay
open under every ruleset, and a timer of systemd takes FAC's table away if this script should ever get stuck."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parents[2]
RESULT: list[dict] = []
WEB = "import http.server as h\nclass H(h.BaseHTTPRequestHandler):\n def do_GET(s): s.send_response(200); s.end_headers(); s.wfile.write(s.client_address[0].encode())\n def log_message(*a): pass\nh.ThreadingHTTPServer(('', {port}), H).serve_forever()"


def sh(*argv, ns=None, ok=True, timeout=900, **kw):
    r = subprocess.run([*(["ip", "netns", "exec", ns] if ns else []), *map(str, argv)], capture_output=True, text=True, timeout=timeout, **kw)
    if ok and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, argv))[:200]} -> {r.returncode}: {(r.stderr or r.stdout)[-1500:]}")
    return r.stdout.strip()


def step(name: str):
    def deco(fn):
        def run(*a):
            t, row = time.time(), {"step": name, "ok": False}
            try:
                row["seen"] = fn(*a) or {}
                row["ok"] = True
            except Exception as e:  # noqa: BLE001 - every step is reported, the next ones are tried
                row["error"] = f"{type(e).__name__}: {e}"[:2000]
                traceback.print_exc()
            row["seconds"] = round(time.time() - t, 1)
            RESULT.append(row)
            print(("ok   " if row["ok"] else "FAIL ") + name, json.dumps(row.get("seen") or row.get("error"), ensure_ascii=False)[:600], flush=True)
            return row["ok"]
        return run
    return deco


def check(yes, what):
    if not yes:
        raise AssertionError(what if isinstance(what, str) else json.dumps(what)[:1500])


# ---------------------------------------------------------------- talking to the installed FAC
class Api:
    """From the LAN client, as the administrator's browser does it: over the firewall that is being changed."""

    def __init__(self, password: str, ns: str | None = "client", host="192.168.10.1"):
        self.ns, self.url, self.token = ns, f"https://{host}:8443", None
        self.token = self("/api/login", {"username": "admin", "password": password})["token"]

    def __call__(self, path: str, body: dict | None = None, method: str | None = None, timeout=60) -> dict:
        argv = ["curl", "-sk", "--max-time", timeout, "-w", "\n%{http_code}", "-H", "X-FAC-Request: 1", "-H", "Content-Type: application/json"]
        if self.token:
            argv += ["-H", f"X-FAC-Session: {self.token}"]
        if method or body is not None:
            argv += ["-X", method or "POST", "-d", "@-"]
        text, _, code = sh(*argv, self.url + path, ns=self.ns, input=json.dumps(body) if body is not None else "", timeout=timeout + 10).rpartition("\n")
        check(code.startswith("2"), f"{path}: HTTP {code} {text[:600]}")
        return json.loads(text)


def password() -> str:
    return Path("/etc/fac/initial-admin-password").read_text().strip()


def wait(fn, sec=40, what="timeout"):
    end, last = time.time() + sec, None
    while time.time() < end:
        try:
            if v := fn():
                return v
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(.5)
    raise AssertionError(f"{what} (after {sec} s, last: {last})")


def answers(ns=None, host="127.0.0.1"):
    return sh("curl", "-sk", "--max-time", 3, "-o", "/dev/null", "-w", "%{http_code}", f"https://{host}:8443/", ns=ns, ok=False) == "200"


def table() -> str:
    return re.sub(r"packets \d+ bytes \d+| expires [\dhms]+", "", sh("nft", "list", "table", "inet", "fac", ok=False))     # what changes by itself


def others() -> str:
    """Every rule on this machine that is not FAC's."""
    text = re.sub(r"packets \d+ bytes \d+", "", sh("nft", "list", "ruleset"))
    return re.sub(r"^table inet fac \{.*?^\}\n?", "", text, flags=re.S | re.M).strip()


def web(ns, url) -> str | None:
    r = sh("curl", "-s", "--max-time", 3, url, ns=ns, ok=False)
    return r or None


def installed_version() -> str:
    return Path("/opt/fac/VERSION").read_text().strip()


# ---------------------------------------------------------------- the machine around the firewall
CARDS = {"ens33": ("outside", "203.0.113.1", "203.0.113.50"), "ens34": ("client", "192.168.10.1", "192.168.10.10"), "ens35": ("dmz", "172.16.10.1", "172.16.10.10")}


def build():
    for ns in ("outside", "client", "dmz"):
        sh("ip", "netns", "add", ns)
        sh("ip", "link", "set", "lo", "up", ns=ns)
    for card, (ns, own, far) in CARDS.items():
        sh("ip", "link", "add", card, "type", "veth", "peer", "name", "eth0", "netns", ns)
        sh("ip", "addr", "add", f"{own}/24", "dev", card)
        sh("ip", "link", "set", card, "up")
        sh("ip", "addr", "add", f"{far}/24", "dev", "eth0", ns=ns)
        sh("ip", "link", "set", "eth0", "up", ns=ns)
        if ns != "outside":
            sh("ip", "route", "add", "default", "via", own, ns=ns)
    for ns, port in (("outside", 80), ("outside", 22), ("client", 80), ("dmz", 8080)):
        subprocess.Popen(["ip", "netns", "exec", ns, sys.executable, "-c", WEB.format(port=port)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    # Docker on the test machine drops everything that is forwarded: this is a test of FAC, not of the two together
    sh("systemctl", "stop", "docker.socket", "docker", ok=False)
    sh("iptables", "-P", "FORWARD", "ACCEPT", ok=False)
    sh("nft", "-f", "-", input='table inet other {\n chain watch {\n  type filter hook input priority 10; policy accept;\n  tcp dport 9 counter drop comment "not of FAC"\n }\n}\n')
    sh("systemd-run", "--on-active=2400", "--unit=fac-safety", "nft", "delete", "table", "inet", "fac")     # the machine always comes back
    time.sleep(1)


def traffic() -> dict:
    return {"lan to web": web("client", "http://203.0.113.50/"), "lan to a closed port": web("client", "http://203.0.113.50:22/"),
            "published server": web("outside", "http://203.0.113.1/"), "outside to lan": web("outside", "http://192.168.10.10/"), "dmz to lan": web("dmz", "http://192.168.10.10/")}


FILTERED = {"lan to web": "203.0.113.1", "lan to a closed port": None, "published server": "203.0.113.50", "outside to lan": None, "dmz to lan": None}


class Silence(threading.Thread):
    """A ping every 20 ms through the firewall: how many answers are missing while something happens to it."""

    def __enter__(self):
        self.p = subprocess.Popen(["ip", "netns", "exec", "client", "ping", "-n", "-i", "0.02", "203.0.113.50"], stdout=subprocess.PIPE, text=True)
        time.sleep(1)
        return self

    def __exit__(self, *_):
        time.sleep(1)
        self.p.send_signal(2)
        text = self.p.communicate(timeout=20)[0]
        m = re.search(r"(\d+) packets transmitted, (\d+) received", text)
        seq = [int(x) for x in re.findall(r"icmp_seq=(\d+)", text)]
        self.seen = {"sent": int(m[1]), "lost": int(m[1]) - int(m[2]), "longest silence ms": max((b - a - 1 for a, b in zip(seq, seq[1:])), default=0) * 20}


# ---------------------------------------------------------------- the steps
@step("a fresh installation with apt and systemd")
def fresh(src: Path):
    sh("bash", src / "install.sh", "--with-suricata", "--with-dnsmasq", "--with-wireguard", "--no-rules", cwd="/", timeout=1500)
    wait(answers, 60, "the service does not answer")
    check(sh("systemctl", "is-active", "fac") == "active", "fac.service is not active")
    check(sh("systemctl", "is-enabled", "fac", "fac-lockdown").split() == ["enabled", "enabled"], "the units are not enabled")
    check(not table(), "an installation must not load a firewall")
    check(sh("sysctl", "-n", "net.ipv4.ip_forward") == FORWARD[0], "an installation must not switch forwarding on")
    doctor = json.loads(sh("/opt/fac/run.sh", "--doctor", "--json", ok=False) or "{}")
    modes = {p: oct(os.stat(p).st_mode & 0o777) for p in ("/var/lib/fac", "/etc/fac", "/etc/fac/tls/fac.key", "/etc/fac/initial-admin-password")}
    check(all(m[-2:] == "00" for m in modes.values()), modes)
    return {"version": installed_version(), "doctor": doctor.get("summary") or sorted(doctor), "modes": modes, "engines": sh("sh", "-c", "suricata -V; dnsmasq --version | head -1; nft --version", ok=False)}


@step("an apply that nobody confirms goes back by itself")
def unconfirmed():
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1")     # a router before FAC: that is what has to come back
    try:
        return _unconfirmed()
    finally:
        sh("sysctl", "-qw", f"net.ipv4.ip_forward={FORWARD[0]}")


def _unconfirmed():
    api, foreign, before = Api(password()), others(), traffic()
    check(before["dmz to lan"], f"the machine does not forward: nothing to compare {before}")
    v = api("/api/validate", {"target": "host"})
    check(v["ok"], v["errors"] if "errors" in v else v)
    r = api("/api/apply", {"target": "host", "confirm_timeout": 15, "message": "nobody confirms"})
    check(r["ok"] and r["state"] == "pending_confirm", r)
    during = traffic()
    check(during == FILTERED, during)
    wait(lambda: not api("/api/apply/status?target=host")["pending"], 40, "it is still pending")
    st = api("/api/apply/status?target=host")
    check(st["last_event"]["type"] == "rolled_back" and st["last_event"]["ok"] and not st["alerts"], st["last_event"])
    check(not table() and others() == foreign, "something else than before is loaded")
    check(sh("sysctl", "-n", "net.ipv4.ip_forward") == "1" and traffic() == before, "the traffic is not what it was")
    return {"before": before, "while it waited": during, "after": st["last_event"]["reason"]}


@step("an apply that is confirmed does what the policy says")
def confirmed():
    api, foreign = Api(password()), others()
    r = api("/api/apply", {"target": "host", "confirm_timeout": 60, "message": "confirmed"})
    check(r["ok"], r)
    api = Api(password())       # a new connection from outside of the machine: that is what a confirm is worth
    c = api("/api/confirm", {})
    check(c["ok"], c)
    now, st = traffic(), api("/api/apply/status?target=host")
    check(now == FILTERED, now)
    check(st["live"]["state"] == "loaded" and not st["alerts"], st["live"])
    check(others() == foreign, "rules that are not FAC's were changed")
    return {"traffic": now, "live": st["live"]["state"], "milliseconds": r.get("duration_ms")}


@step("a rule from outside is noticed, and the next apply puts it right")
def outside_rule():
    api = Api(password())
    sh("nft", "insert", "rule", "inet", "fac", "forward", "accept")
    time.sleep(3.5)
    state = api("/api/apply/status?target=host")["live"]["state"]
    check(state == "changed", f"the screen says {state!r}")
    check(traffic()["dmz to lan"], "the inserted rule does nothing: the test is worth nothing")
    check(api("/api/apply", {"target": "host", "confirm_timeout": 60, "message": "again"})["ok"], "the apply failed")
    check(Api(password())("/api/confirm", {})["ok"], "not confirmed")
    check(traffic() == FILTERED, traffic())
    return {"said": state}


@step("killed while it waits for the confirm: the service starts again and goes back")
def killed():
    api = Api(password())
    was = table()
    c = api("/api/config")
    cfg = c.get("config", c)
    next(p for p in cfg["policies"] if p["id"] == 10)["action"] = "drop"
    api("/api/config", cfg, "PUT")
    r = api("/api/apply", {"target": "host", "confirm_timeout": 300, "message": "killed"})
    check(r["ok"] and traffic()["lan to web"] is None, r)
    pid = sh("systemctl", "show", "-p", "MainPID", "--value", "fac")
    sh("kill", "-9", pid)
    wait(lambda: sh("systemctl", "show", "-p", "MainPID", "--value", "fac") not in (pid, "0") and answers(), 60, "the service did not come back")
    api = wait(lambda: Api(password()), 30, "no login")
    st = api("/api/apply/status?target=host")
    check(not st["pending"] and st["live"]["state"] == "loaded" and table() == was, {k: st[k] for k in ("pending", "live", "alerts", "last_event")})
    check(traffic() == FILTERED, traffic())
    api("/api/config/discard?target=host", {})
    return {"event": (st["last_event"] or {}).get("type"), "live": st["live"]["state"]}


@step("the service is stopped: the firewall stays")
def stopped():
    was = table()
    sh("systemctl", "stop", "fac")
    check(table() == was and traffic() == FILTERED, traffic())
    sh("systemctl", "start", "fac")
    wait(answers, 60, "the service does not answer")
    check(table() == was, "the start changed the ruleset")


@step("the version before, installed and in use")
def old_version(src: Path):
    sh("bash", src / "install.sh", "--with-dnsmasq", "--with-wireguard", "--no-rules", cwd="/", timeout=1500)
    wait(answers, 60, "the service does not answer")
    api = Api(password())
    check(api("/api/apply", {"target": "host", "confirm_timeout": 60, "message": "old"})["ok"], "apply")
    check(Api(password())("/api/confirm", {})["ok"], "confirm")
    api("/api/security/blocks", {"target": "host", "ip": "203.0.113.77", "timeout": 3600})
    check(traffic() == FILTERED, traffic())
    return {"version": installed_version()}


def kept():
    api = Api(password())
    st = api("/api/apply/status?target=host")
    check(st["live"]["state"] == "loaded" and not st["alerts"], st["live"] | {"alerts": st["alerts"]})
    blocks = [b["ip"] for b in api("/api/security/blocks?target=host")["active"]]
    check(blocks == ["203.0.113.77"] and "203.0.113.77" in table(), f"blocks: {blocks}")
    check(traffic() == FILTERED, traffic())


@step("the upgrade keeps the configuration, the blocks and the traffic")
def upgrade(src: Path):
    cfg = Path("/var/lib/fac/running.json").read_text()
    pw = Path("/var/lib/fac/users.json").read_text()
    with Silence() as s:
        sh("bash", src / "install.sh", "--with-dnsmasq", "--with-wireguard", "--no-rules", cwd="/", timeout=1500)
        wait(answers, 60, "the service does not answer")
    kept()
    check(Path("/var/lib/fac/users.json").read_text() == pw, "the account changed")
    a, b = json.loads(cfg), json.loads(Path("/var/lib/fac/running.json").read_text())
    check(a == b, "the confirmed configuration changed")
    check(s.seen["lost"] <= 5, s.seen)
    return {"version": installed_version(), "ping during the upgrade": s.seen}


@step("an upgrade that fails half way leaves the running firewall alone, and the version before can be put back")
def failed_upgrade(new: Path, old: Path):
    sh("bash", old / "install.sh", "--no-rules", cwd="/", timeout=1500)
    wait(answers, 60, "the version before does not start on the data of the new one")
    kept()
    was, pid = table(), sh("systemctl", "show", "-p", "MainPID", "--value", "fac")
    broken = Path(tempfile.mkdtemp()) / "fac"      # this version, but it needs a package that cannot be fetched
    shutil.copytree(new, broken, symlinks=True, ignore=shutil.ignore_patterns(".git", ".venv"))
    with open(broken / "requirements.txt", "a") as f:
        f.write("\nfac-no-such-package==1\n")
    bad = subprocess.run(["bash", str(broken / "install.sh"), "--no-rules", "--skip-packages"], cwd="/", capture_output=True, text=True, timeout=600)
    check(bad.returncode != 0, "the installer did not notice that the packages could not be fetched")
    check(answers() and sh("systemctl", "show", "-p", "MainPID", "--value", "fac") == pid, "the running service was touched")
    check(table() == was, "the running firewall was touched")
    between = installed_version()
    sh("bash", old / "install.sh", "--no-rules", cwd="/", timeout=1500)
    wait(answers, 60, "the service does not answer")
    kept()
    back = installed_version()
    sh("bash", new / "install.sh", "--no-rules", cwd="/", timeout=1500)
    wait(answers, 60, "the service does not answer")
    kept()
    return {"the installer said": bad.stderr.strip().splitlines()[-1][:200], "files after the failure": between, "after going back": back, "at the end": installed_version()}


@step("uninstalled: nothing of FAC is left, everything else is")
def uninstall(src: Path):
    foreign = others()
    sh("bash", src / "install.sh", "--uninstall", "--purge", cwd="/")
    left = [p for p in ("/opt/fac", "/etc/fac", "/var/lib/fac", "/etc/systemd/system/fac.service", "/etc/systemd/system/fac-lockdown.service", "/etc/sysctl.d/90-fac.conf") if os.path.exists(p)]
    check(not left and not table(), f"left: {left}")
    check(others() == foreign, "rules that are not FAC's were changed")
    check(sh("sysctl", "-n", "net.ipv4.ip_forward") == FORWARD[0], "forwarding is not what it was")


FORWARD = ["0"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--old", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("machine.json"))
    ap.add_argument("--this-is-a-disposable-machine", action="store_true", dest="yes")
    o = ap.parse_args()
    if os.geteuid() or not o.yes or subprocess.run(["systemd-detect-virt", "-q"]).returncode:
        ap.error("this installs FAC and replaces the firewall of THIS machine: only as root of a virtual machine that is thrown away, with --this-is-a-disposable-machine")
    if os.path.exists("/opt/fac") or os.path.exists("/var/lib/fac"):
        ap.error("FAC is installed here: this is no disposable machine")
    old = o.old.resolve()
    sh("sysctl", "-qw", "net.ipv4.ip_forward=0")
    try:
        build()
        if fresh(HERE):
            unconfirmed() and confirmed() and outside_rule()
            killed()
            stopped()
        uninstall(HERE)
        if old_version(old):
            upgrade(HERE)
            failed_upgrade(HERE, old)
        uninstall(HERE)
    finally:
        sh("nft", "delete", "table", "inet", "fac", ok=False)
        o.out.write_text(json.dumps({"system": sh("sh", "-c", ". /etc/os-release; echo $PRETTY_NAME; uname -r"), "steps": RESULT}, indent=1, ensure_ascii=False) + "\n")
        print(sh("sh", "-c", "journalctl -u fac --no-pager -n 40", ok=False) if not all(r["ok"] for r in RESULT) else "")
    return 0 if RESULT and all(r["ok"] for r in RESULT) else 1


if __name__ == "__main__":
    sys.exit(main())

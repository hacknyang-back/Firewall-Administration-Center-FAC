"""Exercise the actual private CLI and browser. Run as an ordinary user. Write aggregate data only.

FAC_CHROME=/path/to/chrome .venv/bin/python tests/bench/classroom.py DIR [--rounds 100 --minutes 60]
"""
import argparse
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import time

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
clock = time.monotonic


def start():
    if os.getuid() == 0:
        # Browser too may be in an outer network namespace owned by a regular user.
        mapping = Path("/proc/self/uid_map").read_text().split()
        if len(mapping) != 3 or mapping[1] == "0" or mapping[2] != "1" or not os.getenv("FAC_TOOLS"):
            raise RuntimeError("use an ordinary account")
    args = [sys.executable, "scripts/classroom.py"]
    fds = ()
    if tools := os.environ.get("FAC_TOOLS"):
        # Same private test overlay as tests/agent/run_rootless.sh. No host installation.
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        fds = (sock.fileno(),)
        args = ["unshare", "-Urnmpf", "--kill-child", "--mount-proc", "bash", "-ec",
                'mount -t overlay test -o "lowerdir=$FAC_TOOLS/usr:/usr" /usr; exec "$@"', "_",
                *args, "inside", str(fds[0])]
    return subprocess.Popen(args, cwd=ROOT, pass_fds=fds, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
                                 "FAC_TOOLS": os.environ.get("FAC_TOOLS", "")})


def tree(pid):
    result = {}
    try:
        base = Path("/proc") / str(pid)
        stat = (base / "stat").read_text().split(") ", 1)[1].split()
        fd = list((base / "fd").iterdir())
        io = dict(line.split(": ") for line in (base / "io").read_text().splitlines())
        result[pid] = dict(rss=int(stat[21]) * os.sysconf("SC_PAGE_SIZE"), fd=len(fd),
                           sockets=sum(os.readlink(f).startswith("socket:") for f in fd if f.exists() or f.is_symlink()),
                           ticks=int(stat[11]) + int(stat[12]) + int(stat[13]) + int(stat[14]),
                           read=int(io["read_bytes"]), write=int(io["write_bytes"]))
        for f in base.glob("task/*/children"):
            for child in f.read_text().split():
                result.update(tree(int(child)))
    except OSError:
        pass
    return result


def resources(pid, driver):
    def total(data):
        return {key: sum(v[key] for v in data.values()) for key in next(iter(data.values()), {})}
    children = tree(pid)
    children.pop(pid, None)  # outer unshare
    main = min(children) if children else 0
    fac = children.pop(main, {})
    return dict(fac=fac, children=total(children), browser=total(tree(driver)))


class Trial:
    def __init__(self, page, proc):
        self.p, self.proc = page, proc
        self.samples = set()
        self.buf = b""
        self.bytes = self.requests = self.snapshots = 0
        self.last = {}
        page.on("response", self.observe)
        page.add_locator_handler(page.locator(".modal .mini-h", has_text="엔진별 롤백 결과"),
                                 lambda: page.locator(".modal", has_text="엔진별 롤백 결과").locator(".btn.primary").last.click())
        self.login(self.prompt())

    def observe(self, response):
        self.requests += 1
        if response.url.split("?")[0].endswith("/api/lab/classroom") and response.status == 200:
            self.snapshots += 1
            data = response.json()
            if "records" not in data:
                assert data["session"] == self.last["session"]
                data["records"] = self.last["records"]
            self.last = data
            self.bytes += len(response.body())

    def prompt(self):
        end = clock() + 25
        while b"classroom> " not in self.buf:
            if not select.select([self.proc.stdout], [], [], max(end - clock(), 0))[0]:
                raise TimeoutError("no prompt")
            chunk = os.read(self.proc.stdout.fileno(), 4096)
            if not chunk:
                raise RuntimeError("terminal closed early")
            self.buf += chunk
        line, self.buf = self.buf.split(b"classroom> ", 1)
        if b"Stopped:" in line:
            raise RuntimeError(line.decode()[-150:])
        return line.decode()

    def login(self, text):
        self.url = re.search(r"http://127.0.0.1:\d+/#/academy/lab", text)[0]
        self.p.goto(self.url)
        self.p.fill("#login-pass", re.search(r"admin (\S+)", text)[1])
        self.p.click("button[type=submit]")
        self.p.wait_for_selector(".cr-state b")

    def cmd(self, cmd):
        self.proc.stdin.write((cmd + "\n").encode())
        self.proc.stdin.flush()
        return self.prompt()

    def refresh(self):
        start = clock()
        with self.p.expect_response(lambda r: r.url.split("?")[0].endswith("/api/lab/classroom") and r.status == 200) as resp:
            self.p.locator(".cr-board > .ac-row button").click()
        resp.value.finished()
        self.p.locator('.cr-board > .ac-row button:enabled').wait_for()
        return round((clock() - start) * 1000)

    def probe(self, cmd="probe lan wan 9000", success=True, auto=False):
        p = self.p
        fields = p.locator(".cr-board select")
        mode = cmd if cmd in ("open", "again") else "new"
        fields.nth(3).select_option(mode)
        if mode == "new":
            for i, value in enumerate(cmd.split()[1:]):
                fields.nth(i).select_option(value)
        fields.nth(4).select_option("yes" if success else "no")
        p.locator(".cr-board .is-primary").click()
        t = clock()
        out = self.cmd(cmd)
        key = re.search(r"^([a-f0-9]{16}) ", out)[1]
        assert key not in self.samples
        self.samples.add(key)
        if not auto:
            self.refresh()
        p.wait_for_selector(f'[data-sample="{key}"]')
        r = self.last["records"][0]
        assert r["id"] == key and r["verified"] is success and r["stable"], r
        assert p.locator(".cr-trace .ac-col").first.inner_text().strip()[-1] != "—", "prediction missing"
        assert len({x["id"] for x in self.last["records"]}) == len(self.last["records"]) <= 6
        if success and r["port"] == "9000":
            assert r["receipt"]["id"] == key
        if success and os.environ.get("FAC_TOOLS"):
            assert r["ct"] and str(r["ct"][0]["orig"]["sport"]) == str(r["result"]["sport"])
        return r, round((clock() - t) * 1000)

    def cycle(self, i):
        row = {}
        first, row["open"] = self.probe("open", auto=True)
        assert first["sim"]["verdict"] == "accept"
        t = clock()
        self.cmd("block")
        self.refresh()
        assert self.last["policy"] != first["policy"] and self.last["overlaps"][0]["kind"] == "shadow"
        row["policy"] = round((clock() - t) * 1000)
        held, row["reuse"] = self.probe("again")
        assert held["opened"] == first["id"] and held["hits"]["fac:sys:est"] > 0
        assert first["result"]["sport"] == held["result"]["sport"]
        new, row["deny"] = self.probe(success=False)
        assert new["hits"]["fac:pol:4"] and new["sim"]["verdict"] == held["sim"]["verdict"] == "drop"
        assert self.p.locator(".cr-pair .ac-col").count() == 2
        assert new["result"]["sport"] != held["result"]["sport"]
        t = clock()
        self.cmd("reset")
        self.refresh()
        assert not self.last["records"] and self.last["policy"] == first["policy"]
        row["reset"] = round((clock() - t) * 1000)
        _, row["restored"] = self.probe()
        nat, row["nat"] = self.probe("probe wan fw 80")
        assert nat["result"]["reply"]["port"] == 8080 and nat["hits"]["fac:nat:100"]
        t = clock()
        self.p.evaluate("location.hash = '#/academy/15'")
        self.p.locator(".ac-compare").wait_for()
        self.p.evaluate("location.hash = '#/academy/lab'")
        self.p.wait_for_selector('[data-sample="' + nat["id"] + '"]')
        row["return"] = round((clock() - t) * 1000)
        return row


    def scenes(self):
        # Independent shell invocation. The gateway is in fac-lan. No external interface is involved.
        results = {}
        for action, undo in [("off", "on"), ("bad-route", "route")]:
            self.cmd(action)
            self.refresh()
            failed, results[action] = self.probe(success=False)
            assert failed["sim"]["verdict"] == "accept"
            if action == "off":
                assert not self.last["listener"] and failed["hits"]["fac:pol:5"]
            else:
                assert ".254" in failed["route"] and not failed["hits"].get("fac:pol:5")
            self.cmd(undo)
            _, results[undo] = self.probe()

        self.cmd("edit")
        self.refresh()
        assert self.last["editing"] and self.last["unsaved"]
        t = clock()
        shell = "ip netns exec fac-fw nft insert rule inet fac forward tcp dport 9000 counter drop"
        self.proc.stdin.write(b"shell\n")
        self.proc.stdin.flush()
        assert b"Private Lab" in self.proc.stdout.readline()
        self.cmd(shell + "\nexit")
        self.p.locator(".cr-state b", has_text="changed").wait_for()
        results["external_auto"] = round((clock() - t) * 1000)
        assert self.last["unsaved"] and self.last["editing"]
        bad, _ = self.probe(success=False)
        assert bad["live"] == "changed" and bad["sim"]["verdict"] == "accept"
        self.cmd("reset")
        results["external_manual"] = self.refresh()
        assert self.last["live"] == "loaded"
        self.probe()
        for choice in ["cancel", "timeout", "confirm", "interrupt"]:
            self.cmd("edit")
            self.cmd("save")
            self.cmd("check")
            self.refresh()
            assert self.last["validated"] == self.last["draft"] != self.last["confirmed"]
            self.cmd("apply")
            self.refresh()
            assert self.last["pending"]
            self.probe(success=False)
            self.probe("probe lan wan 80")
            t = clock()
            if choice == "timeout":
                # Exercise timer independence from the document visibility API.
                visible = """hidden => {
                    Object.defineProperty(document,'hidden',{value:hidden,configurable:true});
                    Object.defineProperty(document,'visibilityState',{value:hidden?'hidden':'visible',configurable:true});
                    document.dispatchEvent(new Event('visibilitychange'));
                }"""
                self.p.evaluate(visible, True)
                self.p.wait_for_timeout(1000)
                asleep = self.snapshots
                self.p.wait_for_timeout(19500)
                assert asleep == self.snapshots
                assert "이전 기록" in self.p.locator(".cr-board > .ac-row small").inner_text()
                with self.p.expect_response(lambda r: "/api/lab/classroom" in r.url and r.ok):
                    self.p.evaluate(visible, False)
                self.p.locator(".cr-board > .ac-row button:enabled").wait_for()
            elif choice == "interrupt":
                self.login(self.cmd("interrupt"))
            else:
                self.cmd(choice)
            self.refresh()
            assert not self.last["pending"]
            assert self.last["event"]["type"] == ("confirmed" if choice == "confirm" else "rolled_back")
            assert self.last["event"].get("ok", True)
            assert self.last["live"] == "loaded"
            results[choice] = round((clock() - t) * 1000)
            self.probe(success=choice != "confirm")
            self.probe("probe lan wan 80")
            self.cmd("reset")
            self.refresh()
            self.probe()
        return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("directory", type=Path)
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--minutes", type=float, default=0)
    ap.add_argument("--scenes", action="store_true")
    ap.add_argument("--browser", default="chromium")
    a = ap.parse_args()
    a.directory.mkdir(parents=True, exist_ok=True)
    log = (a.directory / "metrics.jsonl").open("x")
    errors = []
    proc = start()
    try:
        with sync_playwright() as pw:
            opt = dict(executable_path=os.environ["FAC_CHROME"]) if a.browser == "chromium" else {}
            if a.browser == "webkit" and os.getenv("FAC_WEBKIT"):
                opt["executable_path"] = os.environ["FAC_WEBKIT"]
            b = getattr(pw, a.browser).launch(**opt)
            p = b.new_page(viewport=dict(width=1366, height=768), reduced_motion="reduce")
            p.on("pageerror", lambda err: errors.append(str(err)))
            p.add_init_script("localStorage.setItem('fac.lang','ko')")
            p.set_default_timeout(12000)
            trial = Trial(p, proc)
            start_at = clock()
            driver = next(int(x) for x in Path(f"/proc/self/task/{os.getpid()}/children").read_text().split() if int(x) != proc.pid)
            i = 0
            while i < a.rounds or clock() - start_at < a.minutes * 60:
                data = trial.cycle(i)
                if a.scenes or (a.minutes and i % 3 == 2):
                    data.update(trial.scenes())
                assert not errors, errors
                print(json.dumps(dict(i=i, t=round(clock() - start_at, 2), ms=data, samples=len(trial.samples),
                                      responses=trial.requests, snapshot_bytes=trial.bytes, resource=resources(proc.pid, driver))), file=log, flush=True)
                if i == 0:
                    p.screenshot(path=a.directory / "class.png")
                i += 1
            assert len(trial.samples) == 5 * i + 26 * (i if a.scenes else i // 3 if a.minutes else 0)
            assert not errors, errors
            owned = set(tree(proc.pid)) | set(tree(driver))
            b.close()
    finally:
        log.close()
        proc.stdin.close()
        proc.wait(timeout=12)
        assert proc.returncode == 0
    for _ in range(50):
        residual = [pid for pid in owned if Path(f"/proc/{pid}").exists()]
        if not residual:
            break
        time.sleep(.1)
    print("remaining sampled processes", len(residual))
    assert not residual


if __name__ == "__main__":
    main()

"""Common browser path in a disposable namespace, one server at a time. No production address.

FAC_RUN=tests/bench/course.py tests/agent/run_rootless.sh FILE.jsonl old=PATH start=PATH candidate=.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen

from classroom import tree, sync_playwright, clock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apart import isolated

# Only private, synthetic UDP data. One destination, one port, unique local source ports.
TRAFFIC = """
import socket
sockets = []
for _ in range(600):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sockets.append(s)
    s.sendto(b'example', ('203.0.113.50', 53))
"""
VISIBILITY = """v => { Object.defineProperty(document, 'hidden', {value:v, configurable:true});
Object.defineProperty(document, 'visibilityState', {value:v?'hidden':'visible', configurable:true});
document.dispatchEvent(new Event('visibilitychange')); }"""


def group(pid):
    values = tree(pid)
    return {k: sum(r[k] for r in values.values()) for k in values.get(pid, {})}


def measure(browser, driver, folder, data, prefix):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"

    def api(path, body=None):
        req = Request(base + "/api/" + path, data=json.dumps(body).encode() if body is not None else None,
                      headers={"X-FAC-Request": "1", "Content-Type": "application/json"})
        with urlopen(req, timeout=30) as res:
            return json.load(res)

    def elapsed(t):
        return round((clock() - t) * 1000)

    t0 = clock()
    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--port", str(port),
                            "--log-level", "error"], cwd=folder / "backend",
                           env=dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off", FAC_LAB_PREFIX=prefix,
                                    FAC_RESTORE_ON_START="0", PYTHONDONTWRITEBYTECODE="1"))
    ctx = browser.new_context(viewport=dict(width=1366, height=768), reduced_motion="reduce")
    p = ctx.new_page()
    p.add_init_script("localStorage.setItem('fac.lang','ko');localStorage.setItem('fac.target','lab')")
    p.set_default_timeout(15000)
    errors, row = [], {}
    p.on("pageerror", lambda e: errors.append(str(e)))
    paths = []
    p.on("response", lambda response: paths.append(response.url.split("/")[-1].split("?")[0]))
    traffic = [0]
    cdp = ctx.new_cdp_session(p)
    cdp.send("Network.enable")
    cdp.on("Network.loadingFinished", lambda x: traffic.__setitem__(0, traffic[0] + x["encodedDataLength"]))

    def sample():
        return dict(server=tree(srv.pid).get(srv.pid), total=group(srv.pid), browser=group(driver),
                    received=traffic[0], t=elapsed(t0))

    def study(phase):
        row[phase] = [sample()]
        p.wait_for_timeout(2400)
        row[phase].append(sample())

    created = False
    try:
        for _ in range(200):
            try:
                api("me")
                break
            except OSError:
                time.sleep(.05)
        row["start"] = elapsed(t0)
        assert api("lab/create", {})["ok"]
        created = True
        assert api("apply", {"target": "lab", "confirm_timeout": 0})["ok"]
        study("idle")
        for visit in ("cold", "warm"):
            t = clock()
            if visit == "cold":
                p.goto(base + "/#/academy/06")
            else:
                p.reload()
            p.locator(".ac-swap button").nth(1).click()
            p.locator(".ac-swap tr", has_text="block-https").first.wait_for()
            row[visit] = elapsed(t)
            row[visit + "_paint"] = p.evaluate("performance.getEntriesByName('first-contentful-paint')[0]?.startTime")
            t = clock()
            p.locator(".ac-ask .edu-btn").click()
            p.locator(".ac-asked tbody tr").first.wait_for()
            row[visit + "_judge"] = elapsed(t)
        study("lesson")
        for load in ("empty", "large"):
            if load == "large":
                subprocess.run(["ip", "netns", "exec", prefix + "-lan", sys.executable, "-c", TRAFFIC],
                               check=True, timeout=10)
                row["entries"] = api("sessions?target=lab")["count"]
                assert row["entries"] >= 600
            t = clock()
            p.evaluate("location.hash = '#/sessions?group=none'")
            p.locator(".sx-groups").first.wait_for(state="attached")
            p.locator(".sx-bar").filter(has_text="conntrack").first.wait_for()
            if load == "large":
                p.locator("tr.clickable").first.wait_for()
            row[load + "_ms"] = elapsed(t)
            # v0.7 starts a second reader on entry. Measure first render first,
            # then give all versions the same gap before leaving the page.
            p.wait_for_timeout(750)
            row[load + "_reads"] = paths.count("sessions")
            paths.clear()
            if load == "large":
                study(load)
            t = clock()
            p.evaluate("location.hash = '#/academy/15'")
            p.locator(".ac-tabs button").nth(5).click()
            row[load + "_back"] = elapsed(t)
        p.evaluate(VISIBILITY, True)
        study("hidden")
        p.evaluate(VISIBILITY, False)
        study("visible")
        t = clock()
        before = api("config")
        assert api("apply", {"target": "lab", "confirm_timeout": 0})["ok"]
        row["reapply"] = elapsed(t)
        assert before == api("config")
        assert not errors, errors
        return row
    except Exception:
        print(p.url.split("#")[-1], paths[-15:], errors, p.locator("main").first.inner_text(timeout=1500)[:260])
        raise
    finally:
        ctx.close()
        if created:
            api("lab/destroy", {})
        srv.terminate()
        srv.wait(15)


if __name__ == "__main__":
    if not isolated():
        sys.exit("Use tests/agent/run_rootless.sh")
    # Ensure a killed measurement cannot leave detached agents behind.
    if os.getpid() != 1:
        os.execvp("unshare", ["unshare", "--pid", "--fork", "--mount-proc", "--kill-child",
                              sys.executable, *sys.argv])
    versions = [v.split("=", 1) for v in sys.argv[2:]]
    with Path(sys.argv[1]).open("x") as out, sync_playwright() as pw:
        b = pw.chromium.launch(executable_path=os.environ["FAC_CHROME"], args=["--no-sandbox"])
        pid = int(Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()[0])
        for i in range(int(os.environ.get("PERF_ROUNDS", 3))):
            for n, (name, path) in enumerate(versions):
                with tempfile.TemporaryDirectory() as data:
                    r = measure(b, pid, Path(path).resolve(), data, f"lesson{i}{n}")
                    print(json.dumps(dict(round=i, name=name, **r)), file=out, flush=True)
            versions.append(versions.pop(0))
        b.close()

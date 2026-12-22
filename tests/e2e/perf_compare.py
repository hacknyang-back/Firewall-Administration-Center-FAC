"""Before/after measurement of the GUI on ONE machine (not a pytest file). Opens and reads pages, never presses a button.

    python tests/e2e/perf_compare.py out.json before=http://127.0.0.1:8091 after=http://127.0.0.1:8092 [--only=startup,polling,back,cpu,leak] [--cond=...]

startup  5 cold loads per server (PERF_ROUNDS), alternating: navigation timing, first paint, the moment the dashboard shows its
         first real value (data), requests and bytes on the wire. With two servers also the paired difference second - first
         with its standard error: a difference smaller than about twice the error is not one (use 20 rounds or more).
         --cond=loopback (default) | net (10 Mbit/s, 40 ms) | cpu (four times slower)
polling  API requests per route while the tab is shown (12 s each) and on the dashboard while it is hidden (12 s)
back     the tab is hidden for 3 s and for 17 s (longer than every timer) and shown again: how many API requests start in the
         first 50 ms, in the busiest 100 ms and in 1.5 s, how many are on their way at once, when the apply status is asked
         and when the last answer is there
cpu      3 alternating rounds of 6 s on dashboard, traffic, topology: renderer busy time, and the load-proof counts
         (animation frames, layouts, style recalculations per second), JS heap
leak     ten rounds through the routes: DOM nodes, event listeners, JS heap after garbage collection
Timing phases (startup, cpu) must not run while another measurement or test is running on the machine.
FAC_CHROME selects the browser (default /usr/bin/google-chrome).
"""
from __future__ import annotations

import json
import os
import statistics
import sys

from playwright.sync_api import sync_playwright

CHROME = os.environ.get("FAC_CHROME", "/usr/bin/google-chrome")
POLL_ROUTES = ["dashboard", "sessions", "traffic", "policies", "threats", "topology", "engines"]
LEAK_ROUTES = ["dashboard", "policies", "sessions", "traffic", "addresses", "topology", "threats", "ids"]
# when the dashboard's first real value is on screen (the policy count comes from the configuration)
DATA_MARK = """() => { const t0 = performance.now(); new MutationObserver((_, o) => {
  const v = document.querySelector('[data-kpi="pol"] .kpi-val span');
  if (v && v.textContent.trim()) { window.__dataAt = performance.now(); o.disconnect(); } }).observe(document, { subtree: true, childList: true, characterData: true }); }"""
START = """() => { const n = performance.getEntriesByType('navigation')[0], res = performance.getEntriesByType('resource');
  const fcp = performance.getEntriesByName('first-contentful-paint')[0];
  return { dcl: n.domContentLoadedEventEnd, load: n.loadEventEnd, fcp: fcp ? fcp.startTime : null, data: window.__dataAt ?? null,
    requests: res.length + 1, kb: ((n.transferSize || 0) + res.reduce((s, r) => s + (r.transferSize || 0), 0)) / 1024,
    decoded_kb: ((n.decodedBodySize || 0) + res.reduce((s, r) => s + (r.decodedBodySize || 0), 0)) / 1024 }; }"""
HIDDEN = ("v => { Object.defineProperty(document, 'hidden', { value: v, configurable: true }); Object.defineProperty(document, "
          "'visibilityState', { value: v ? 'hidden' : 'visible', configurable: true }); document.dispatchEvent(new Event('visibilitychange')); }")


def context(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    ctx.add_init_script("try { localStorage.setItem('fac.target', 'host'); localStorage.setItem('fac.lang', 'ko'); } catch (e) {}")
    return ctx


def med(xs):
    xs = [x for x in xs if x is not None]
    return {"median": round(statistics.median(xs), 1), "min": round(min(xs), 1), "max": round(max(xs), 1), "n": len(xs)} if xs else None


def startup(browser, servers, rounds=5, cond="loopback"):
    runs = {k: [] for k in servers}
    for i in range(rounds + 1):                                # the first round warms the servers up and is not counted
        for name, url in list(servers.items())[::-1 if i % 2 else 1]:      # alternate, so a slow moment hits both
            ctx = context(browser)
            p = ctx.new_page()
            cdp = ctx.new_cdp_session(p)
            if cond == "net":
                cdp.send("Network.enable")
                cdp.send("Network.emulateNetworkConditions", {"offline": False, "latency": 40, "downloadThroughput": 10e6 / 8, "uploadThroughput": 10e6 / 8})
            if cond == "cpu":
                cdp.send("Emulation.setCPUThrottlingRate", {"rate": 4})
            p.add_init_script(f"({DATA_MARK})()")
            p.goto(url + "/#/dashboard")
            p.wait_for_function("() => window.__dataAt", timeout=20000)
            p.wait_for_timeout(300)
            if i:
                runs[name].append(p.evaluate(START))
            ctx.close()
    out = {k: {m: med([r[m] for r in v]) for m in v[0]} for k, v in runs.items()}
    if len(servers) == 2 and rounds > 1:
        a, b = runs.values()
        diff = {m: [y[m] - x[m] for x, y in zip(a, b)] for m in ("fcp", "data")}
        out["paired_difference"] = {m: {"mean": round(statistics.mean(d), 1), "standard_error": round(statistics.stdev(d) / len(d) ** .5, 1),
                                        "median": round(statistics.median(d), 1), "n": len(d)} for m, d in diff.items()}
    return out


def api_calls(page):
    seen = []
    page.on("request", lambda r: "/api/" in r.url and seen.append(r.url.split("/api/")[1].split("?")[0]))
    return seen


def polling(browser, url, seconds=12):
    out = {}
    ctx = context(browser)
    p = ctx.new_page()
    seen = api_calls(p)
    for r in POLL_ROUTES:
        p.goto(url + "/#/" + r)
        p.wait_for_timeout(3000)                                # the first load of the page is not polling
        seen.clear()
        p.wait_for_timeout(seconds * 1000)
        out[r] = {"requests": len(seen), "per_min": round(len(seen) * 60 / seconds, 1), "paths": dict(sorted({x: seen.count(x) for x in set(seen)}.items()))}
    p.goto(url + "/#/dashboard")
    p.wait_for_timeout(3000)
    p.evaluate(HIDDEN, True)
    p.wait_for_timeout(500)
    seen.clear()
    p.wait_for_timeout(seconds * 1000)
    out["dashboard_hidden"] = {"requests": len(seen), "paths": sorted(set(seen))}
    seen.clear()
    p.evaluate(HIDDEN, False)
    p.wait_for_timeout(1500)
    out["dashboard_shown_again_1500ms"] = {"requests": len(seen), "paths": sorted(set(seen))}
    ctx.close()
    return out


BACK = """() => { const f = window.fetch; window.__req = []; window.fetch = (u, o) => {
  const r = { path: String(u).split('/api/')[1]?.split('?')[0], at: performance.now(), end: null }; if (r.path) window.__req.push(r);
  const p = f(u, o), done = () => { r.end = performance.now(); }; p.then(done, done); return p; }; }"""


AWAY = """([away, after]) => new Promise((ok) => setTimeout(() => { const set = %s;
  set(true); setTimeout(() => { window.__req.length = 0; const t0 = performance.now(); set(false);
    setTimeout(() => ok(window.__req.map((r) => [r.at - t0, (r.end ?? 1e9) - t0, r.path])), 2000); }, away); }, after))""" % HIDDEN


def back(browser, url):
    """Every route in its own page. Each is away for exactly the same time; they come back 2 s apart, so one does not load the other."""
    pages = {}
    for r in POLL_ROUTES:
        ctx = context(browser)
        p = pages[r] = ctx.new_page()
        p.add_init_script(f"({BACK})()")
        p.goto(url + "/#/" + r)
        p.wait_for_selector(f".page[data-page='{r}'] h1")
    pages[r].wait_for_timeout(3000)
    out = {}
    for away in (3, 17):
        for i, p in enumerate(pages.values()):
            p.evaluate("([f, a]) => { window.__back = eval(f)(a); }", [AWAY, [away * 1000, i * 2000]])
        for r, p in pages.items():
            q = p.evaluate("window.__back")
            first = [x for x in q if x[0] < 1500]
            out[f"{r}_{away}s"] = {
                "first_50ms": sum(a < 50 for a, _, _ in q), "busiest_100ms": max([sum(a <= b < a + 100 for b, _, _ in q) for a, _, _ in q] or [0]),
                "at_once": max([sum(b <= a < e for b, e, _ in q) for a, _, _ in q] or [0]), "in_1500ms": len(first),
                "status_at_ms": next((round(a) for a, _, x in q if x == "apply/status"), None), "all_answered_ms": round(max([e for _, e, _ in first] or [0])),
                "order": [f"{round(a)} {x}" for a, _, x in first]}
    for p in pages.values():
        p.context.close()
    return out


RAF = "window.__raf = 0; const o = requestAnimationFrame.bind(window); window.requestAnimationFrame = (f) => { window.__raf++; return o(f); };"
CPU_ROUTES = ["dashboard", "traffic", "topology"]


def cpu_once(browser, url, route, seconds):
    ctx = context(browser)
    p = ctx.new_page()
    p.add_init_script(RAF)
    cdp = ctx.new_cdp_session(p)
    cdp.send("Performance.enable")
    metrics = lambda: {x["name"]: x["value"] for x in cdp.send("Performance.getMetrics")["metrics"]}
    p.goto(url + "/#/" + route)
    p.wait_for_timeout(3000)
    a, ra = metrics(), p.evaluate("window.__raf")
    p.wait_for_timeout(seconds * 1000)
    b, rb = metrics(), p.evaluate("window.__raf")
    ctx.close()
    per_s = lambda k, f=1: (b[k] - a[k]) * f / seconds
    # counts are much less sensitive to machine load than durations
    return {"task_ms_per_s": per_s("TaskDuration", 1000), "script_ms_per_s": per_s("ScriptDuration", 1000), "raf_per_s": (rb - ra) / seconds,
            "layouts_per_s": per_s("LayoutCount"), "style_recalcs_per_s": per_s("RecalcStyleCount"), "heap_mb": b["JSHeapUsedSize"] / 1e6, "nodes": b["Nodes"]}


def cpu(browser, servers, rounds=3, seconds=6):
    runs = {k: {r: [] for r in CPU_ROUTES} for k in servers}
    for _ in range(rounds):
        for r in CPU_ROUTES:
            for name, url in servers.items():                  # alternate, so a busy moment hits both
                runs[name][r].append(cpu_once(browser, url, r, seconds))
    return {k: {r: {m: med([x[m] for x in v]) for m in v[0]} for r, v in per.items()} for k, per in runs.items()}


def leak(browser, url):
    ctx = context(browser)
    p = ctx.new_page()
    p.goto(url + "/#/" + LEAK_ROUTES[0])
    p.wait_for_timeout(2500)
    cdp = ctx.new_cdp_session(p)
    cdp.send("Performance.enable")

    def count():
        p.evaluate("r => { location.hash = '#/' + r; }", LEAK_ROUTES[0])
        p.wait_for_timeout(1500)
        for _ in range(3):
            cdp.send("HeapProfiler.collectGarbage")
        m = {x["name"]: x["value"] for x in cdp.send("Performance.getMetrics")["metrics"]}
        return m["Nodes"], m["JSEventListeners"], round(m["JSHeapUsedSize"] / 1e6, 2)

    def walk(n):
        for _ in range(n):
            for r in LEAK_ROUTES:
                p.evaluate("r => { location.hash = '#/' + r; }", r)
                p.wait_for_timeout(350)
    walk(2)
    a = count()
    walk(10)
    b = count()
    ctx.close()
    return {"nodes": [a[0], b[0]], "listeners": [a[1], b[1]], "heap_mb": [a[2], b[2]]}


def main(argv):
    out_path = argv[0]
    only, cond = None, "loopback"
    servers = {}
    for a in argv[1:]:
        if a.startswith("--only="):
            only = set(a.split("=", 1)[1].split(","))
        elif a.startswith("--cond="):
            cond = a.split("=", 1)[1]
        elif "=" in a:
            k, v = a.split("=", 1)
            servers[k] = v.rstrip("/")
    phases = only or {"startup", "polling", "back", "cpu", "leak"}
    res = {}
    with sync_playwright() as pw:
        b = pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        if "startup" in phases:
            res["startup"] = startup(b, servers, rounds=int(os.environ.get("PERF_ROUNDS", "5")), cond=cond)
        if "cpu" in phases:
            res["cpu"] = cpu(b, servers, rounds=int(os.environ.get("PERF_ROUNDS", "3")))
        for ph, fn in (("polling", polling), ("back", back), ("leak", leak)):
            if ph in phases:
                res[ph] = {k: fn(b, u) for k, u in servers.items()}
        b.close()
    with open(out_path, "w") as f:
        json.dump(res, f, ensure_ascii=False, indent=1)
    print(json.dumps(res, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])

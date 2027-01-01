"""HackNyang Shared Foundation (HSF 1.3.0) in the FAC console: the shared frame, its four designs in light and dark, and the stability and
"doing less" rules of HSF docs/STABILITY.md and docs/PERFORMANCE.md as they apply to FAC.

Starts the real backend (temp data dir, FAC_AUTH=off). Applies nothing: the pending change of the safety test is a
pretended /api/apply/status answer, and its Confirm/Rollback answers are pretended too.
Run: pytest -q tests/e2e/test_hsf_shell.py
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BACKEND = ROOT / "backend"
CHROME = next((p for p in (os.environ.get("FAC_CHROME"), "/usr/bin/google-chrome", shutil.which("google-chrome"),
                            shutil.which("chromium"), shutil.which("chromium-browser")) if p and os.path.exists(p)), None)
sync_api = pytest.importorskip("playwright.sync_api")
if not CHROME:
    pytest.skip("Chrome/Chromium not available", allow_module_level=True)

MODES = [(d, t) for d in ("classic", "ember", "arena", "dense") for t in ("light", "dark")]
LAYOUT = {"arena": "ember", "dense": "classic"}   # Arena and Dense are looks on top of a layout (HSF ADAPTER.md)
LOOK = "[document.documentElement.dataset.design, document.documentElement.dataset.theme, document.documentElement.dataset.skin || null]"


def _look(design, theme):
    return [LAYOUT.get(design, design), theme, design if design in LAYOUT else None]
HIDDEN = ("v => { Object.defineProperty(document, 'hidden', { value: v, configurable: true }); Object.defineProperty(document, "
          "'visibilityState', { value: v ? 'hidden' : 'visible', configurable: true }); document.dispatchEvent(new Event('visibilitychange')); }")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    data = tempfile.mkdtemp(prefix="fac-hsf-")
    env = dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off", FAC_LAB_PREFIX="hs")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--host", "127.0.0.1",
                             "--port", str(port)], cwd=BACKEND, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(150):
        try:
            urllib.request.urlopen(base + "/api/me", timeout=1)
            break
        except Exception:
            if proc.poll() is not None:
                pytest.fail("backend exited during startup")
            time.sleep(0.1)
    yield base
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


def _open(browser, base, route="dashboard", design="classic", theme="light", width=1440, target="host"):
    ctx = browser.new_context(viewport={"width": width, "height": 844 if width < 500 else 900})
    ctx.add_init_script(f"localStorage.setItem('fac.design','{design}'); localStorage.setItem('fac.theme','{theme}');"
                        f"localStorage.setItem('fac.target','{target}'); localStorage.setItem('fac.lang','ko');")
    pg = ctx.new_page()
    pg.problems = []
    pg.on("pageerror", lambda e: pg.problems.append(f"pageerror: {e}"))
    pg.on("console", lambda m: (m.type == "error" or "[hn-shell]" in m.text) and pg.problems.append(f"console: {m.text}"))
    pg.goto(f"{base}/#/{route}")
    pg.wait_for_selector(f".page[data-page='{route}'] h1")
    return ctx, pg


def test_adapter_valid_and_modes_applied(browser, server):
    """HSF validateAdapter() runs inside createShell and warns '[hn-shell] …' for every problem: there must be none.
    Every FAC page is in the menu, each mode is applied before the first paint, and the default stays Classic."""
    for design, theme in MODES:
        ctx, pg = _open(browser, server, design=design, theme=theme)
        assert pg.evaluate(LOOK) == _look(design, theme)
        ids = pg.evaluate("[...document.querySelectorAll('.hn-nav a[data-id]')].map(a => a.dataset.id)")
        for page in ("easy", "learn", "dashboard", "boarding", "policies", "nat", "sessions", "threats", "ids", "vpn", "qos",
                     "simulator", "capture", "cli", "ruleset", "configuration", "engines", "admin", "trust", "about", "lab", "topology"):
            assert page in ids, page
        assert len(ids) == len(set(ids)) == 34   # 31 console pages + Easy Center + Learning Center + Firewall Academy
        assert pg.locator(".hn-nav a[data-id='dashboard']").get_attribute("aria-current") == "page"
        assert not pg.problems, pg.problems
        ctx.close()
    ctx = browser.new_context()
    pg = ctx.new_page()
    pg.goto(server + "/#/dashboard")
    pg.wait_for_selector(".page h1")
    assert pg.evaluate("document.documentElement.dataset.design") == "classic"   # a browser that never chose keeps FAC's layout
    ctx.close()


def test_mode_switch_keeps_the_page(browser, server):
    """Same DOM in both layouts: switching the mode does not rebuild <main> or lose what is being typed."""
    ctx, pg = _open(browser, server, route="addresses")
    pg.evaluate("window.__main = document.querySelector('main'); window.__page = document.querySelector('.page')")
    for design, theme in (("ember", "dark"), ("arena", "dark"), ("dense", "light"), ("classic", "dark"), ("ember", "light")):
        assert pg.evaluate(f"HN.setDesign('{design}').then((ok) => {{ HN.setTheme('{theme}'); return ok !== false; }})")
        assert pg.evaluate(LOOK) == _look(design, theme)
        assert pg.locator("link[data-hn-skin]").count() == (2 if design in LAYOUT else 0)      # only the chosen design stays
        assert pg.evaluate("window.__main === document.querySelector('main') && window.__page.isConnected")
    assert pg.evaluate("localStorage.getItem('fac.design')") == "ember"
    assert not pg.problems, pg.problems
    ctx.close()


@pytest.mark.parametrize("design,theme", MODES)
@pytest.mark.parametrize("width", [390, 1440])
def test_pending_change_controls_reachable(browser, server, design, theme, width):
    """Firewall safety kept inside the shared frame: with a change waiting for confirmation, Confirm, Rollback and the
    countdown are visible and on top (not covered) in every mode and width, also after scrolling the page."""
    ctx = browser.new_context(viewport={"width": width, "height": 844 if width < 500 else 900})
    ctx.add_init_script(f"localStorage.setItem('fac.design','{design}'); localStorage.setItem('fac.theme','{theme}'); localStorage.setItem('fac.target','lab')")
    now = time.time()
    status = ('{"pending": {"id": "t1", "target": "lab", "started": %f, "deadline": %f, "steps": []}, "dirty": false, "now": %f,'
              ' "last_event": null, "alerts": [], "live": {"state": "loaded", "expected": true}}') % (now, now + 600, now)
    ctx.route("**/api/apply/status*", lambda r: r.fulfill(status=200, content_type="application/json", body=status))
    ctx.route("**/api/confirm", lambda r: r.fulfill(status=200, content_type="application/json", body='{"ok": true, "revision": 1}'))
    pg = ctx.new_page()
    pg.goto(server + "/#/policies")
    pg.wait_for_selector(".banner.pending .btn.primary")
    pg.evaluate("document.querySelector('main').scrollTop = 10000")
    pg.wait_for_timeout(200)
    hidden = pg.evaluate("""() => [...document.querySelectorAll('.banner.pending .btn, .banner.pending .count')].filter((b) => {
        const r = b.getBoundingClientRect();
        if (!r.width || r.bottom < 0 || r.top > innerHeight) return true;
        const hit = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2);
        return !b.contains(hit);
      }).map((b) => b.innerText)""")
    assert not hidden, hidden
    assert pg.locator(".banner.pending .btn").count() >= 3      # extend, rollback, confirm
    pg.locator(".banner.pending .btn.primary").click()          # confirm: one request, answered by the pretend server
    pg.wait_for_timeout(300)
    ctx.close()


def test_countdown_moves_while_the_server_is_silent(browser, server):
    """The confirm countdown (dialog and banner) keeps falling when status reads hang: the timers never wait for a read."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    ctx.add_init_script("localStorage.setItem('fac.target','lab')")
    now = time.time()
    status = ('{"pending": {"id": "t1", "target": "lab", "started": %f, "deadline": %f, "steps": []}, "dirty": false, "now": %f,'
              ' "last_event": null, "alerts": [], "live": {"state": "loaded", "expected": true}}') % (now, now + 600, now)
    silent = []

    def answer(r):      # once silent, the request is never answered (it hangs until the page closes)
        if not silent:
            r.fulfill(status=200, content_type="application/json", body=status)

    ctx.route("**/api/apply/status*", answer)
    pg = ctx.new_page()
    pg.goto(server + "/#/policies")
    pg.wait_for_selector(".banner.pending .btn.primary")
    pg.locator(".hn-topbar .visor .vbtn.primary").click()
    pg.wait_for_selector(".big-count")
    silent.append(True)                                          # from here on no status read is answered
    secs = lambda: (int(pg.inner_text(".big-count").rstrip("s")), int(pg.inner_text(".banner.pending .count").rstrip("s")))
    pg.wait_for_timeout(1500)
    a = secs()
    pg.wait_for_timeout(4000)
    b = secs()
    assert a[0] - b[0] >= 3 and a[1] - b[1] >= 3, (a, b)
    ctx.close()



def test_hidden_tab_asks_nothing(browser, server):
    """HSF PERFORMANCE: a hidden tab makes no requests; shown again, it reads at once."""
    for route in ("dashboard", "traffic", "policies", "threats"):
        ctx, pg = _open(browser, server, route=route)
        asked = []
        pg.on("request", lambda r: "/api/" in r.url and asked.append(r.url))
        pg.wait_for_timeout(1500)
        pg.evaluate(HIDDEN, True)
        pg.wait_for_timeout(600)         # what was already on its way may arrive
        asked.clear()
        pg.wait_for_timeout(9000)
        assert not asked, (route, asked)
        pg.evaluate(HIDDEN, False)
        pg.wait_for_timeout(1200)
        assert any("/api/apply/status" in u for u in asked), (route, asked)     # back: current at once, not after a tick
        ctx.close()


def test_stored_mode_is_there_before_the_foundation(browser, server):
    """The small boot script in <head> is enough for the stored layout and brightness: with the foundation itself still on
    its way the page already has them (no flash of the other mode), and gets the same answer from the foundation later."""
    for design, theme in MODES:
        ctx = browser.new_context()
        ctx.add_init_script(f"localStorage.setItem('fac.design','{design}'); localStorage.setItem('fac.theme','{theme}')")
        held = []
        ctx.route("**/hn/dist/hn-foundation.js", lambda r: held.append(r))
        pg = ctx.new_page()
        pg.goto(server + "/#/policies", wait_until="commit")
        pg.wait_for_function("() => document.styleSheets.length >= 7 && document.getElementById('app')")
        assert held and pg.evaluate("typeof window.HN") == "undefined" and pg.evaluate(LOOK) == _look(design, theme)
        held[0].continue_()
        pg.wait_for_selector(".page[data-page='policies'] h1")
        assert pg.evaluate(LOOK) == _look(design, theme)
        ctx.close()


COUNT_FETCH = """() => { const f = window.fetch; window.__req = []; window.fetch = (u, o) => {
  const r = { path: String(u).split('/api/')[1]?.split('?')[0], at: performance.now(), end: Infinity }; if (r.path) window.__req.push(r);
  const p = f(u, o), done = () => { r.end = performance.now(); }; p.then(done, done); return p; }; }"""


@pytest.mark.parametrize("route", ["dashboard", "threats"])
def test_shown_again_the_apply_status_comes_first_and_the_rest_in_turn(browser, server, route):
    """Back after a long absence, everything is due. The apply status (is a change waiting for confirmation?) is asked in the
    same moment, the page's own reads follow, never more than four at once: v0.4.3 sent 13 to 15 requests in one moment."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    ctx.add_init_script("localStorage.setItem('fac.target','host')")
    ctx.add_init_script(f"({COUNT_FETCH})()")
    pg = ctx.new_page()
    pg.goto(f"{server}/#/{route}")
    pg.wait_for_selector(f".page[data-page='{route}'] h1")
    pg.wait_for_timeout(2500)
    pg.evaluate(HIDDEN, True)
    pg.wait_for_timeout(16000)
    t0 = pg.evaluate(f"() => {{ window.__req.length = 0; const t = performance.now(); ({HIDDEN})(false); return t; }}")
    pg.wait_for_timeout(2500)
    req = [(r["path"], r["at"] - t0, r["end"] - t0) for r in pg.evaluate("window.__req.map((r) => ({ ...r, end: Math.min(r.end, 1e9) }))")]
    assert req[0][0] == "apply/status" and req[0][1] < 50, req
    assert sum(at < 50 for _, at, _ in req) == 1, req
    reads = [r for r in req if r[0] != "apply/status"]
    assert max(sum(b <= at < e for _, b, e in reads) for _, at, _ in reads) <= 4, req
    assert len(reads) >= 12, req                                 # nothing is left out: every value on the page is read again
    ctx.close()


def test_a_short_look_away_asks_only_what_is_due(browser, server):
    """Away for 2.5 s: the apply status is read at once all the same, the dashboard's 10 s values are not old enough."""
    ctx, pg = _open(browser, server)
    pg.wait_for_timeout(1500)
    pg.evaluate(HIDDEN, True)
    pg.wait_for_timeout(2500)
    asked = []
    pg.on("request", lambda r: "/api/" in r.url and asked.append(r.url.split("/api/")[1].split("?")[0]))
    pg.evaluate(HIDDEN, False)
    pg.wait_for_timeout(300)
    assert asked and asked[0] == "apply/status" and "dashboard" not in asked and "security/status" not in asked, asked
    ctx.close()


def test_reads_without_an_answer_leave_the_way_free(browser, server):
    """A browser opens six connections to one server. Page reads that hang take four at most, so the apply status is still
    read and a rollback is still sent; a queued read goes out when one of the four ends. With the page after it, five at most."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    ctx.add_init_script("localStorage.setItem('fac.target','host'); localStorage.setItem('fac.lang','ko')")
    now = time.time()
    status = ('{"pending": {"id": "t1", "target": "host", "started": %f, "deadline": %f, "steps": []}, "dirty": false, "now": %f,'
              ' "last_event": null, "alerts": [], "live": {"state": "loaded", "expected": true}}') % (now, now + 600, now)
    seen, held, sent = [], [], []
    ctx.route("**/api/**", lambda r: held.append(r) if r.request.method == "GET" else r.abort())
    ctx.route("**/api/apply/status*", lambda r: (seen.append(1), r.fulfill(status=200, content_type="application/json", body=status)))
    ctx.route("**/api/rollback", lambda r: (sent.append(r.request.post_data_json), r.fulfill(status=200, content_type="application/json", body='{"ok": true, "results": []}')))
    for path in ("session", "me", "config"):
        ctx.route(f"**/api/{path}", lambda r: r.continue_())
    pg = ctx.new_page()
    pg.goto(server + "/#/threats")
    pg.wait_for_selector(".banner.pending .btn.danger")

    def reads(n):     # a slow machine sends them later: wait until they are out, then make sure that no more follow
        for _ in range(80):
            if len(held) >= n:
                break
            pg.wait_for_timeout(250)
        pg.wait_for_timeout(1500)
        return len(held)
    assert reads(4) == 4, [r.request.url for r in held]
    n = len(seen)
    pg.wait_for_timeout(4500)
    assert len(seen) > n
    pg.locator(".banner.pending .btn.danger").click()
    pg.wait_for_timeout(300)
    assert sent == [{"id": "t1"}]
    next(r for r in held if "/api/security/" in r.request.url).abort()
    pg.wait_for_timeout(300)
    assert len(held) == 5
    # the next page hangs too: it gets one read out, and one connection stays free for the status and the rollback
    pg.goto(server + "/#/ids")
    assert reads(6) == 6 and "/api/security/" in held[5].request.url, [r.request.url for r in held]
    n = len(seen)
    pg.wait_for_timeout(4500)
    assert len(seen) > n and len(held) == 6
    pg.locator(".banner.pending .btn.danger").click()
    pg.wait_for_timeout(300)
    assert sent == [{"id": "t1"}] * 2
    ctx.close()


def test_slow_reads_get_their_time_and_the_page_on_the_screen_goes_first(browser, server):
    """api.js alone, with a clock and a server made for the test: on a slow server the reads that waited for their turn are not
    given up early; on a silent one the page says so after 30 s as a whole; the reads of the page that was left wait last."""
    pg = browser.new_page()
    pg.goto(server + "/hn/hn-foundation.lock.json")      # same origin, no console running
    got = pg.evaluate("""async () => {
      let now = 1e12; Date.now = () => now;
      let sent = [], limits = [];
      AbortSignal.timeout = (ms) => { limits.push(ms); return new AbortController().signal; };
      window.fetch = (u) => new Promise((ok, no) => sent.push({ u: u.slice(4), ok: () => ok(new Response('{}', { headers: { 'content-type': 'application/json' } })), no }));
      const { api, leavePage } = await import('/js/api.js');
      const settle = () => new Promise((r) => setTimeout(r, 20)), out = {};
      const read = (...ps) => ps.forEach((p) => api.get(p).catch(() => {}));
      leavePage(); read('/a1', '/a2', '/a3', '/a4', '/a5'); await settle();
      now += 25000; sent[0].ok(); await settle();
      out.slow = [sent.map((s) => s.u), limits.at(-1)];
      sent.forEach((s) => s.ok()); await settle();
      leavePage(); sent = []; read('/b1', '/b2', '/b3', '/b4', '/b5'); await settle();
      now += 30000; sent[0].no(new DOMException('', 'TimeoutError')); await settle();
      out.silent = [sent.length, limits.at(-1)];
      read('/b6', '/b7'); leavePage(); read('/c1', '/c2'); await settle();
      out.before = sent.map((s) => s.u).slice(5);
      sent[1].ok(); await settle();
      out.after = sent.map((s) => s.u).slice(5);
      return out;
    }""")
    assert got["slow"] == [["/a1", "/a2", "/a3", "/a4", "/a5"], 30000]
    assert got["silent"] == [5, 1]
    assert got["before"] == ["/c1"] and got["after"] == ["/c1", "/c2"]     # b6 and b7 were asked for earlier
    pg.close()


def test_failed_read_is_named(browser, server):
    """A read that fails is shown as a failure with its kind, never as an empty list."""
    ctx = browser.new_context(viewport={"width": 1440, "height": 900})
    ctx.add_init_script("localStorage.setItem('fac.target','host'); localStorage.setItem('fac.lang','ko')")
    pg = ctx.new_page()
    pg.goto(server + "/#/dashboard")
    pg.wait_for_selector(".page h1")
    ctx.route("**/api/cli/history*", lambda r: r.abort())
    pg.goto(server + "/#/cli")
    pg.wait_for_selector(".page .empty.error h3")
    assert pg.inner_text(".page .empty.error h3") == "서버에 연결할 수 없습니다"
    ctx.unroute("**/api/cli/history*")
    ctx.route("**/api/cli/history*", lambda r: r.fulfill(status=500, content_type="application/json", body='{"detail": "boom"}'))
    pg.reload()
    pg.wait_for_selector(".page .empty.error h3")
    assert pg.inner_text(".page .empty.error h3") == "서버에서 오류가 났습니다"
    ctx.close()


def test_dashboard_failure_is_not_shown_as_live(browser, server):
    """The dashboard keeps its values when its reader fails, and the frame says they are not current."""
    ctx, pg = _open(browser, server)
    pg.wait_for_timeout(500)
    pg.context.route("**/api/dashboard*", lambda r: r.abort())
    pg.wait_for_selector(".banner.pending", timeout=15000)       # the next 10 s read fails
    assert "대시보드 요약" in pg.inner_text(".banners")
    pg.context.unroute("**/api/dashboard*")
    pg.wait_for_function("() => !document.querySelector('.banners').innerText.includes('대시보드 요약')", timeout=15000)
    pg.goto(server + "/#/policies")                               # a stale notice of a page does not outlive the page
    pg.wait_for_selector(".page[data-page='policies'] h1")
    assert "대시보드 요약" not in pg.inner_text(".banners")
    ctx.close()


def test_text_never_becomes_a_handler_or_a_script_address(browser, server):
    """FAC builds its pages with its own h() (admin pages and education pages): the rule of HN.h in HSF 1.2.0 holds there too."""
    pg = browser.new_page()
    pg.goto(server + "/#/dashboard")
    for module in ("core.js", "edu/dom.js"):
        got = pg.evaluate("""async (m) => {
          const { h } = await import('/js/' + m); let clicks = 0;
          const el = h('a', { onclick: 'void 0', onClick: 'void 0', href: ' java\\tscript:void 0', title: 't' }, 'x');
          const ok = h('a', { onclick: () => clicks++, href: '#/policies' }, 'x'); ok.addEventListener('click', (e) => e.preventDefault()); ok.click();
          return [el.getAttributeNames(), ok.getAttribute('href'), clicks];
        }""", module)
        assert got == [["title"], "#/policies", 1], module
    pg.close()


@pytest.mark.parametrize("lang", ["ko", "en"])
def test_no_page_is_wider_than_the_smallest_phone(browser, server, lang):
    """320 px: no page can be pushed sideways. What is wide (tables, code) scrolls inside its own box."""
    ctx = browser.new_context(viewport={"width": 320, "height": 700})
    ctx.add_init_script(f"localStorage.setItem('fac.target','host'); localStorage.setItem('fac.lang','{lang}')")
    pg = ctx.new_page()
    pg.goto(server + "/#/dashboard")
    pg.wait_for_selector(".page h1")
    bad = {}
    for route in pg.evaluate("[...document.querySelectorAll('.hn-nav a[data-id]')].map(a => a.dataset.id)"):
        pg.evaluate("(r) => { location.hash = '#/' + r; }", route)
        pg.wait_for_function("(r) => document.querySelector('.hn-nav a[aria-current=page]')?.dataset.id === r && document.querySelector('.page h1')", arg=route)
        pg.wait_for_timeout(300)
        over = pg.evaluate("(() => { const m = document.querySelector('main'); return m.scrollWidth - m.clientWidth; })()")
        if over > 1:
            bad[route] = over
    assert not bad, bad
    ctx.close()


def test_big_numbers_do_not_push_the_traffic_page_sideways(browser, server):
    """Found because the test above failed only while the machine was busy: the rates of an interface did not wrap."""
    ctx = browser.new_context(viewport={"width": 320, "height": 700})
    ctx.add_init_script("localStorage.setItem('fac.target','host'); localStorage.setItem('fac.lang','en')")
    pg = ctx.new_page()

    def busy(route):
        d = route.fetch().json()
        d["rates"] = {"ens33": {"rx_bps": 987654321.0, "tx_bps": 987654321.0, "rx_pps": 123456.0, "tx_pps": 123456.0}}    # not the cards of this machine: it may have none
        route.fulfill(json=d)
    pg.route("**/api/throughput*", busy)
    pg.goto(server + "/#/traffic")
    pg.wait_for_function("() => document.querySelector('.panel-head .tools')?.textContent.includes('988 Mbps')")
    assert pg.evaluate("(() => { const m = document.querySelector('main'); return m.scrollWidth - m.clientWidth; })()") <= 1
    ctx.close()


@pytest.mark.parametrize("design", ["classic", "ember", "arena", "dense"])
def test_top_bar_on_phones(browser, server, design):
    """The state of the change is visible in the top bar at every phone width (a button, or the dot when there is nothing to do),
    no button is outside the window, the page keeps its name, and the bar takes two rows at most."""
    now = time.time()
    states = {"synced": {}, "off": {"live": {"state": "absent", "expected": True}}, "dirty": {"dirty": True},
              "pending": {"pending": {"id": "t1", "target": "host", "started": now, "deadline": now + 600, "steps": []}}}
    bad = []
    for lang in ("ko", "en"):
        for name, more in states.items():
            ctx = browser.new_context(viewport={"width": 700, "height": 700})
            ctx.add_init_script(f"localStorage.setItem('fac.design','{design}'); localStorage.setItem('fac.lang','{lang}'); localStorage.setItem('fac.target','host')")
            body = {"pending": None, "dirty": False, "now": now, "last_event": None, "alerts": [], "live": {"state": "loaded", "expected": True}} | more
            ctx.route("**/api/apply/status*", lambda r, _q, body=body: r.fulfill(json=body))
            pg = ctx.new_page()
            pg.goto(server + "/#/policies")
            pg.wait_for_selector(f".visor.{name}")
            for w in (320, 360, 390, 430, 480, 520, 600):
                pg.set_viewport_size({"width": w, "height": 700})
                pg.wait_for_timeout(120)
                bad += [(lang, name, w, x) for x in pg.evaluate("""() => {
                  const bar = document.querySelector('.hn-topbar'), seen = (e) => e.getBoundingClientRect().width > 5, out = [];
                  if (bar.offsetHeight > 100) out.push('height ' + bar.offsetHeight);
                  for (const b of bar.querySelectorAll('button')) { const r = b.getBoundingClientRect(); if (r.width && (r.left < 0 || r.right > innerWidth)) out.push('outside: ' + (b.ariaLabel || b.innerText)); }
                  if (![...bar.querySelectorAll('.visor .vbtn, .visor .state-dot')].some(seen)) out.push('empty state');
                  if (bar.querySelector('.hn-crumb').getBoundingClientRect().width < 48) out.push('no page name');
                  return out; }""")]
            ctx.close()
    assert not bad, bad


DETACHED = """function () {
  let n = 0;
  for (const e of this) { try { if (!e.isConnected && e.ownerDocument === document) n++; } catch (x) { /* a prototype */ } }
  return n; }"""


def test_frame_leaves_nothing_behind(browser, server):
    """Rounds through pages, languages, targets and the four designs (a target or language change rebuilds the whole frame): detached
    DOM nodes that are still reachable (Runtime.queryObjects), all DOM nodes and all event listeners do not grow. The
    counters are read after the queried objects are released and garbage is collected, or the query itself keeps nodes."""
    ctx, pg = _open(browser, server)
    cdp = ctx.new_cdp_session(pg)
    cdp.send("Performance.enable")
    rounds = ["location.hash = '#/policies'", "location.hash = '#/sessions'", "document.querySelector(\".hn-topbar [data-lang='en']\").click()",
              "location.hash = '#/threats'", "document.querySelector(\".hn-topbar [data-lang='ko']\").click()",
              "document.querySelector(\".hn-topbar [data-target='lab']\").click()", "location.hash = '#/dashboard'",
              "document.querySelector(\".hn-topbar [data-target='host']\").click()",
              "HN.setDesign('arena')", "HN.setDesign('dense')", "HN.setDesign('ember')", "HN.setDesign('classic')"]

    def go(n):
        for _ in range(n):
            for s in rounds:
                pg.evaluate(s)
                pg.wait_for_timeout(300)

    def detached():
        pg.wait_for_timeout(1500)
        for _ in range(3):
            cdp.send("HeapProfiler.collectGarbage")
        proto = cdp.send("Runtime.evaluate", {"expression": "Node.prototype", "objectGroup": "leak"})["result"]["objectId"]
        arr = cdp.send("Runtime.queryObjects", {"prototypeObjectId": proto, "objectGroup": "leak"})["objects"]["objectId"]
        n = cdp.send("Runtime.callFunctionOn", {"objectId": arr, "functionDeclaration": DETACHED, "returnByValue": True})["result"]["value"]
        cdp.send("Runtime.releaseObjectGroup", {"objectGroup": "leak"})
        for _ in range(3):
            cdp.send("HeapProfiler.collectGarbage")
        m = {x["name"]: x["value"] for x in cdp.send("Performance.getMetrics")["metrics"]}
        return n, int(m["Nodes"]), int(m["JSEventListeners"])

    go(2)
    a = detached()
    go(8)
    b = detached()
    assert b[0] - a[0] <= 40 and b[0] < 400, (a, b)      # 8 more rounds rebuild the frame 32 times; one kept frame alone is > 400 nodes
    assert b[1] - a[1] <= 60 and b[2] - a[2] <= 9, (a, b)  # all nodes and listeners, read after a collection
    assert not [p for p in pg.problems if "[hn-shell]" in p or "pageerror" in p], pg.problems
    ctx.close()


def test_a_page_left_while_loading_stays_quiet(browser, server):
    """The dashboard is left while it still waits for the configuration. When the answer comes it must not start its timers any more:
    they used to go into the clean-up list of the next page, so the left dashboard kept asking the server and stayed in memory until
    the next change of page (the cause of the now and then failing test_frame_leaves_nothing_behind)."""
    ctx, pg = _open(browser, server, route="policies")
    pg.wait_for_load_state("networkidle")
    held, asked = [], []
    pg.route("**/api/config", lambda r: held.append(r))
    pg.on("request", lambda r: asked.append(r.url.split("/api")[-1]))
    pg.evaluate("location.hash = '#/dashboard'")
    for _ in range(80):
        if held:
            break
        pg.wait_for_timeout(100)
    assert held
    pg.evaluate("location.hash = '#/addresses'")
    pg.wait_for_timeout(300)
    late = list(held)
    for r in late:
        r.continue_()
    pg.unroute("**/api/config")
    pg.wait_for_selector(".page[data-page='addresses'] h1")
    pg.wait_for_timeout(1500)
    asked.clear()
    pg.wait_for_timeout(11000)       # the dashboard reads every 2, 4, 5 and 10 seconds
    own = [u for u in asked if u.startswith(("/throughput", "/sessions", "/counters", "/dashboard", "/engines"))]
    assert not own, own
    assert not pg.problems, pg.problems
    ctx.close()


def test_foundation_retry_keeps_the_selected_design(browser, server):
    """A transient empty static response must not leave the whole console blank."""
    context = browser.new_context()
    try:
        page = context.new_page()
        page.add_init_script("localStorage.setItem('fac.design','dense')")
        seen = []
        page.on("request", lambda r: seen.append(r.url) if "/hn-foundation.js" in r.url else None)
        page.route("**/hn/dist/hn-foundation.js",
                   lambda r: r.fulfill(status=200, content_type="application/javascript", body=""))
        page.goto(server + "/#/academy")
        page.locator(".ac-parts").wait_for()
        assert len(seen) == 2 and seen[-1].endswith("?retry=1")
        assert page.evaluate("window.HN.getDesign()") == "dense"
    finally:
        context.close()


def test_session_read_cannot_restore_an_old_hash(browser, server):
    context, page = _open(browser, server, route="academy", target="lab")
    try:
        held = []
        page.route("**/api/sessions?*", lambda r: held.append(r))
        with page.expect_request("**/api/sessions?target=lab"):
            page.evaluate("location.hash = '#/sessions?group=none'")
        page.locator(".sx-groups").wait_for(state="attached")
        page.evaluate("location.hash = '#/academy/15'")
        page.locator(".ac-compare").wait_for()
        assert len(held) == 1
        with page.expect_response("**/api/sessions?target=lab"):
            held[0].fulfill(json={"source": "delayed", "sessions": [], "count": 0})
        page.wait_for_timeout(200)
        assert page.evaluate("location.hash") == "#/academy/15"
        assert page.locator(".ac-compare").is_visible() and not page.problems
    finally:
        context.close()

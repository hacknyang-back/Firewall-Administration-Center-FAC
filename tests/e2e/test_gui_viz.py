"""GUI visualization tests for HackNyang FAC v0.2.0 (Playwright + headless Chrome).

Covers the reusable visual components with real data:
  * live topology renders zones/hosts/Internet sites for the Practice Lab and animates flow particles
  * packet-flow simulator: prediction + "Send real packet" overlay (kernel rule hits + conntrack tuple)
  * NAT before/after visualizer on the NAT page and in the session drawer
  * sessions explorer: filters live in the URL hash, group cards filter the table
  * command palette (Ctrl+K)
  * every route x {light, dark} x {ko, en} renders with zero console errors

The lab tests build an isolated Practice Lab (network namespaces, prefix "gv") and apply the
candidate configuration to target "lab" only - never to the host. They skip without root/netns.
Run: python3 -m pytest -q tests/e2e/test_gui_viz.py
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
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

sys.path.insert(0, str(ROOT / "tests"))
from conftest import NETNS  # noqa: E402

ROUTES = [
    "dashboard", "interfaces", "zones", "routes", "topology", "lab", "policies", "addresses", "services", "nat",
    "sessions", "traffic", "fwlog", "audit", "reports", "threats", "ids", "appctrl", "dns", "vpn", "qos", "simulator",
    "capture", "cli", "ruleset", "configuration", "engines", "admin", "about",
]
IGNORED = ("/css/edu.css", "/js/edu/")
needs_lab = pytest.mark.skipif(not NETNS, reason="needs root + nftables + network namespaces")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _req(base, method, path, body=None, timeout=60):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(base + "/api" + path, data=data, method=method,
                               headers={"X-FAC-Request": "1", "Content-Type": "application/json"})
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return json.loads(resp.read() or b"null")


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    data = tempfile.mkdtemp(prefix="fac-gui-viz-")
    env = dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off", FAC_LAB_PREFIX="gv")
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
    else:
        proc.kill()
        pytest.fail("backend did not start")
    yield base
    try:
        _req(base, "POST", "/lab/destroy", {})
    except Exception:
        pass
    proc.terminate()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="module")
def lab(server):
    if not NETNS:
        pytest.skip("needs root + network namespaces")
    r = _req(server, "POST", "/lab/create", {}, timeout=120)
    if not r.get("ok"):
        pytest.skip("Practice Lab could not be created: " + str(r.get("error")))
    a = _req(server, "POST", "/apply", {"target": "lab", "confirm_timeout": 0}, timeout=120)
    assert a.get("ok"), a
    return server


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


def _page(browser, base, *, tgt="host", theme="light", lang="ko", width=1440):
    ctx = browser.new_context(viewport={"width": width, "height": 900})
    ctx.add_init_script(f"localStorage.setItem('fac.target','{tgt}');localStorage.setItem('fac.theme','{theme}');localStorage.setItem('fac.lang','{lang}');")
    pg = ctx.new_page()
    pg.errors = []

    def on_console(msg):
        if msg.type == "error" and not any(x in (msg.location or {}).get("url", "") + msg.text for x in IGNORED):
            pg.errors.append(f"console: {msg.text} @ {(msg.location or {}).get('url')}")

    pg.on("console", on_console)
    pg.on("pageerror", lambda e: pg.errors.append(f"pageerror: {e}"))
    pg.base = base
    pg.ctx = ctx
    return pg


def _traffic(base, seconds=6):
    """Real lab traffic in the background so the topology has non-zero rates."""
    def run():
        try:
            _req(base, "POST", "/lab/bulk", {"src": "fac-lan", "ip": "203.0.113.62", "seconds": seconds}, timeout=seconds + 20)
        except Exception:
            pass
    th = threading.Thread(target=run, daemon=True)
    th.start()
    return th


@needs_lab
def test_topology_renders_and_animates_with_lab(browser, lab):
    pg = _page(browser, lab, tgt="lab", theme="dark", lang="en")
    th = _traffic(lab, 8)
    pg.goto(f"{lab}/#/topology")
    pg.wait_for_selector(".topo2 svg .tp-zone", timeout=15000)
    assert pg.locator(".topo2 .tp-zone").count() >= 3, "WAN/LAN/DMZ zone cards"
    assert pg.locator(".topo2 .tp-host").count() >= 3, "lab hosts drawn inside the zones"
    assert pg.locator(".topo2 .tp-site").count() == 7, "Internet sites 203.0.113.60-66"
    # live rates arrive and particles move along the busy link
    pg.wait_for_function("() => document.querySelectorAll('.topo2 .tp-p').length > 0", timeout=20000)
    p1 = pg.eval_on_selector(".topo2 .tp-p", "c => c.getAttribute('cx') + ',' + c.getAttribute('cy')")
    pg.wait_for_timeout(400)
    p2 = pg.eval_on_selector(".topo2 .tp-p", "c => c.getAttribute('cx') + ',' + c.getAttribute('cy')")
    assert p1 != p2, "flow particles animate"
    rate = pg.locator(".topo2 .tp-rate").first.text_content()
    assert "bps" in rate
    # clicking a zone drills into its sessions (filter kept in the URL)
    pg.locator(".topo2 .tp-zone[data-zone='LAN']").click()
    pg.wait_for_selector(".page[data-page='sessions'] .sx-chip[data-filter='zone']", timeout=10000)
    assert "zone=LAN" in pg.url
    th.join(30)
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


@needs_lab
def test_simulator_real_probe_overlay(browser, lab):
    pg = _page(browser, lab, tgt="lab", theme="light", lang="en")
    pg.goto(f"{lab}/#/simulator")
    pg.wait_for_selector("[data-testid='sim-real']:not([disabled])", timeout=15000)
    pg.locator(".page .btn.sm", has_text="Internet → Web (DNAT)").click()
    pg.wait_for_selector(".pl-stage.lit[data-stage='dnat']", timeout=10000)
    pg.click("[data-testid='sim-real']")
    # kernel counters overlay the prediction
    pg.wait_for_selector(".pl-stage.measured[data-stage='filter']", timeout=20000)
    assert pg.locator(".pl-stage.measured[data-stage='dnat']").count() == 1, "DNAT rule counter moved"
    assert pg.locator(".pl-rule.measured.s-match").count() == 1, "measured policy equals the predicted match"
    assert pg.locator(".pl-real .natviz").count() == 1, "conntrack tuple shown as NAT before/after"
    assert "172.16.10.10" in pg.locator(".pl-real .natviz").inner_text()
    assert pg.locator(".pl-mm").count() == 0, "prediction and kernel agree for the published web server"
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


@needs_lab
def test_session_drawer_and_url_filters(browser, lab):
    _req(lab, "POST", "/lab/probe", {"src": "fac-wan", "proto": "tcp", "dst": "203.0.113.1", "port": 80})
    pg = _page(browser, lab, tgt="lab", theme="dark", lang="ko")
    pg.goto(f"{lab}/#/sessions?group=state&nat=1")
    pg.wait_for_selector(".tbl tbody tr.clickable", timeout=15000)
    assert pg.locator(".sx-bar .seg [data-group='state'][aria-pressed='true']").count() == 1
    assert pg.locator(".switch input:checked").count() >= 1
    pg.locator(".sx-group").first.click()
    pg.wait_for_function("() => location.hash.includes('state=')", timeout=5000)
    pg.locator(".tbl tbody tr.clickable").first.click()
    drawer = pg.locator(".drawer")
    drawer.wait_for()
    assert drawer.locator(".natviz").count() == 1
    assert drawer.locator(".nv-ep.chg").count() >= 1, "NATed session highlights the rewritten field"
    pg.keyboard.press("Escape")
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


def test_nat_page_translation_map(browser, server):
    pg = _page(browser, server, theme="dark", lang="en")
    pg.goto(f"{server}/#/nat")
    pg.wait_for_selector(".natmap .natviz", timeout=10000)
    enabled = sum(1 for r in _req(server, "GET", "/config")["nat"] if r["enabled"])
    assert pg.locator(".natmap .natviz").count() == enabled
    assert pg.locator(".natmap .nv-ep.chg").count() >= enabled
    dnat = pg.locator(".natmap-item", has_text="DNAT").first.inner_text()
    assert "172.16.10.10" in dnat
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


def test_dashboard_components(browser, server):
    pg = _page(browser, server, theme="light", lang="en")
    pg.goto(f"{server}/#/dashboard")
    pg.wait_for_selector(".kpi-strip .kpi", timeout=10000)
    assert pg.locator(".kpi-strip .kpi").count() == 6
    pg.wait_for_selector(".topo2 svg .tp-fw", timeout=10000)
    pg.wait_for_selector(".evfeed", timeout=10000)
    assert pg.locator(".inspect-flow").count() == 1
    assert pg.locator(".heat-grid").count() == 1
    assert pg.locator(".donut").count() == 1
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


def test_command_palette(browser, server):
    pg = _page(browser, server, lang="en")
    pg.goto(f"{server}/#/dashboard")
    pg.wait_for_selector(".page h1")
    pg.keyboard.press("Control+k")
    pg.wait_for_selector(".cmdk input")
    pg.keyboard.type("threat")
    pg.keyboard.press("Enter")
    pg.wait_for_selector(".page[data-page='threats'] h1", timeout=10000)
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


@pytest.mark.parametrize("theme,lang", [("light", "ko"), ("dark", "en"), ("dark", "ko"), ("light", "en")])
def test_every_route_theme_lang_no_console_errors(browser, server, theme, lang):
    pg = _page(browser, server, theme=theme, lang=lang)
    for r in ROUTES:
        pg.goto(f"{server}/#/{r}")
        pg.wait_for_selector(f".page[data-page='{r}'] h1", timeout=10000)
        pg.wait_for_timeout(250)
        assert pg.locator("html").get_attribute("data-theme") == theme
        assert pg.locator("html").get_attribute("lang") == lang
        assert not pg.locator(".page .empty.error").count(), f"error state on {r}"
        # no untranslated keys leaked into the page (keys look like 'dash.foo' / 'ses.bar')
        leaked = pg.evaluate(r"""() => [...document.querySelectorAll('.page *')].filter(e => e.children.length === 0 && !e.closest('td, code, pre, .mono'))
            .map(e => e.textContent.trim()).filter(s => /^[a-z]{2,6}\.[a-zA-Z0-9.]+$/.test(s) && !/^(fac|www|ads|ens|eth)/.test(s) && !/\.(example|com|net|org|local|lan|test)$/.test(s)).slice(0, 5)""")
        assert not leaked, f"untranslated strings on {r}: {leaked}"
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()

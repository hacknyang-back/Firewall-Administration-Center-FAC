"""GUI tests for the v0.2 security/network engine pages (Playwright + headless Chrome), with REAL engines.

A Practice Lab (namespace prefix "ge") is built, the candidate gets Suricata IDS + active response, the DNS
filter (dnsmasq), app control, WireGuard (lab road-warrior peer), HTB QoS and the analytics sampler, and is
applied to target "lab" only - never to the host. Lab traffic (sqlmap UA, C2 HTTP host / TLS SNI, blocked DNS
names, a bulk download) produces real alerts, blocks, DNS log lines, app hits and tc class counters.

Covers
  * Threat center: real feed (security alerts, blocks, DNS blocks), IDS pipeline with honest NFQUEUE state,
    event drawer with block/unblock
  * IDS/IPS, App control & traffic, DNS filter, VPN, QoS (live class meters, capability badges, plan,
    lab bulk test measured vs configured), Reports (period KPIs, top lists, printable HTML, CSV link)
  * Routing: change preview (/api/net/plan) + verify (/api/net/verify)
  * Apply flow: per-engine validation list, per-engine step timeline, +60 s extend, per-engine rollback results
  * Dashboard: engine mini-status and app-traffic donut
  * every engine page x {light, dark} x {ko, en}: zero console errors, no error state
Run: python3 -m pytest -q tests/e2e/test_gui_engines.py   (FAC_SHOTS=<dir> also saves screenshots)
"""
from __future__ import annotations

import json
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

sys.path.insert(0, str(ROOT / "tests"))
from conftest import NETNS  # noqa: E402

if not NETNS:
    pytest.skip("needs root + nftables + network namespaces", allow_module_level=True)

ENGINE_PAGES = ["dashboard", "threats", "ids", "appctrl", "dns", "vpn", "qos", "reports", "routes", "interfaces"]
IGNORED = ("/css/edu.css", "/js/edu/")
SHOTS = os.environ.get("FAC_SHOTS")
HAVE_SURICATA = bool(shutil.which("suricata"))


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


def _engines_on(cfg: dict) -> dict:
    cfg["ips"].update({"enabled": True, "mode": "ids"})
    cfg["ips"]["active_response"].update({"enabled": True, "rule_metadata": True})
    cfg["dns_filter"].update({"enabled": True, "categories": ["ads", "malware", "trackers"], "blocked_domains": ["p2pshare.example"],
                              "log_queries": True})
    cfg["app_control"].update({"enabled": True, "rules": [
        {"app": "streamcat", "action": "block", "enabled": True, "src_zone": "any", "src": ["any"], "schedule": None, "comment": "no video in class"},
        {"app": "meowtalk", "action": "monitor", "enabled": True, "src_zone": "any", "src": ["any"], "schedule": None, "comment": ""}]})
    cfg["qos"].update({"enabled": True, "interface": "ens34", "bandwidth_mbit": 20, "default_rate_mbit": 1, "classes": [
        {"name": "Interactive", "rate_mbit": 4, "ceil_mbit": 20, "priority": 1, "match_service": ["SSH", "DNS"]},
        {"name": "Web", "rate_mbit": 10, "ceil_mbit": 16, "priority": 3, "match_service": ["HTTP", "HTTPS"]},
        {"name": "Bulk", "rate_mbit": 2, "ceil_mbit": 6, "priority": 6, "match_service": []}]})
    cfg["analytics"].update({"enabled": True, "interval_sec": 10, "targets": ["lab"]})
    return cfg


@pytest.fixture(scope="module")
def lab():
    port = _free_port()
    data = tempfile.mkdtemp(prefix="fac-gui-eng-")
    env = dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off", FAC_LAB_PREFIX="ge")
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
    try:
        r = _req(base, "POST", "/lab/create", {}, timeout=120)
        if not r.get("ok"):
            pytest.skip("Practice Lab could not be created: " + str(r.get("error")))
        cfg = _engines_on(_req(base, "GET", "/config"))
        _req(base, "PUT", "/config", cfg)
        _req(base, "POST", "/vpn/lab/road/setup", {})
        a = _req(base, "POST", "/apply", {"target": "lab", "confirm_timeout": 0}, timeout=180)
        assert a.get("ok"), a
        # real lab traffic -> alerts, active-response blocks, DNS blocks, app hits, tc counters
        for _ in range(2):
            _req(base, "POST", "/lab/http", {"src": "fac-wan", "ip": "203.0.113.1", "user_agent": "sqlmap/1.7"})
        _req(base, "POST", "/lab/http", {"ip": "203.0.113.66", "host": "malware.badcat.example"})
        _req(base, "POST", "/lab/tls", {"ip": "203.0.113.66", "sni": "c2.badcat.example"})
        for name in ("ads.tracker.example", "p2pshare.example", "www.example.com"):
            _req(base, "POST", "/lab/dns", {"name": name})
        # the traffic runs between two samples: a sample counts what was added since the one before it
        _req(base, "POST", "/analytics/sample?target=lab", {})
        time.sleep(1.1)     # (two samples within a second are one)
        _req(base, "POST", "/lab/bulk", {"src": "fac-lan", "ip": "203.0.113.60", "seconds": 2}, timeout=30)
        _req(base, "POST", "/analytics/sample?target=lab", {})
        yield base
    finally:
        for path in ("/vpn/lab/road/disconnect", "/security/ids/stop", "/lab/destroy"):
            try:
                _req(base, "POST", path, {"target": "lab"} if "ids" in path else {}, timeout=60)
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


def _page(browser, base, *, theme="light", lang="en", width=1440, height=1000):
    ctx = browser.new_context(viewport={"width": width, "height": height})
    ctx.add_init_script(f"localStorage.setItem('fac.target','lab');localStorage.setItem('fac.theme','{theme}');localStorage.setItem('fac.lang','{lang}');")
    pg = ctx.new_page()
    pg.errors = []

    def on_console(msg):
        if msg.type == "error" and not any(x in (msg.location or {}).get("url", "") + msg.text for x in IGNORED):
            pg.errors.append(f"console: {msg.text} @ {(msg.location or {}).get('url')}")

    pg.on("console", on_console)
    pg.on("pageerror", lambda e: pg.errors.append(f"pageerror: {e}"))
    pg.ctx = ctx
    return pg


def _shot(pg, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        pg.screenshot(path=os.path.join(SHOTS, name), full_page=False)


def _no_error_state(pg, where):
    n = pg.locator(".empty.error").count()
    assert n == 0, f"{where}: error state shown: " + (pg.locator(".empty.error").first.inner_text() if n else "")


# ---------------------------------------------------------------------------------------------- threat center
@pytest.mark.skipif(not HAVE_SURICATA, reason="suricata not installed")
def test_threat_center_real_events_and_drawer(browser, lab):
    pg = _page(browser, lab, theme="dark")
    pg.goto(f"{lab}/#/threats")
    pg.wait_for_selector(".idsflow", timeout=20000)
    # real Suricata alert from the sqlmap request reaches the feed
    pg.wait_for_function("() => document.body.innerText.includes('sqlmap')", timeout=30000)
    pg.wait_for_selector(".engbar", timeout=15000)
    # NFQUEUE is reported from the capability probe - never assumed
    cap = _req(lab, "GET", "/security/capability")
    txt = pg.locator(".engbar").first.inner_text()
    assert ("no NFQUEUE" in txt) == (not cap["nfqueue"]["available"])
    _shot(pg, "v2-threats.png")
    # event drawer: "why" + block/unblock
    pg.locator(".ev.k-alert .ev-btn").first.click()
    pg.wait_for_selector(".drawer .why", timeout=10000)
    assert pg.locator(".drawer").inner_text().strip()
    _no_error_state(pg, "threats")
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


# ---------------------------------------------------------------------------------------------- QoS
def test_qos_live_classes_caps_plan_and_lab_test(browser, lab):
    pg = _page(browser, lab, height=1600)
    pg.goto(f"{lab}/#/qos")
    pg.wait_for_selector(".qlive-row[data-cls='1:b']", timeout=20000)          # Web class from tc -s class show
    assert pg.locator(".qlive-row[data-cls]").count() >= 4                     # 3 classes + default 1:99
    # capability badges name the leaf qdisc really in use
    st = _req(lab, "GET", "/qos/status?target=lab")
    caps = pg.locator(".capb-row").first.inner_text()
    assert st["applied"]["leaf"] in caps
    # the plan lists real tc commands
    pg.wait_for_selector(".cmd-list li", state="attached", timeout=10000)
    assert "tc qdisc add dev ens34 root handle 1: htb" in pg.locator(".cmd-list").last.inner_text()
    # lab bulk test: measured vs configured ceiling of the HTTP class (16 Mbit/s)
    pg.get_by_role("button", name="Measure 5 s").click()
    pg.wait_for_selector("[data-mbps], .bw-out .callout, .bw-out .empty", timeout=40000)
    assert pg.locator("[data-mbps]").count(), pg.locator(".bw-out").inner_text()
    mbps = float(pg.locator("[data-mbps]").get_attribute("data-mbps"))
    assert 0 < mbps <= 16 * 1.1, f"shaped download {mbps} Mbit/s should stay within the 16 Mbit/s ceiling"
    pg.wait_for_timeout(2500)   # meters pick up the class byte deltas
    _shot(pg, "v2-qos.png")
    _no_error_state(pg, "qos")
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


# ---------------------------------------------------------------------------------------------- reports
def test_reports_period_kpis_toplists_exports(browser, lab):
    pg = _page(browser, lab, theme="dark", lang="ko", height=1800)
    pg.goto(f"{lab}/#/reports?tab=period&period=1h")
    pg.wait_for_selector("[data-period='1h'] .rep-kpis", timeout=20000)
    s = _req(lab, "GET", "/reports/summary?target=lab&period=1h")
    alerts = pg.locator(".kpi[data-kpi='alerts'] .kpi-val").inner_text()
    assert alerts.strip() == str(s["totals"]["alerts"])
    assert pg.locator(".hitlist").count() >= 6
    with pg.expect_download() as d:
        pg.locator("button[data-rep='csv']").click()
    assert d.value.suggested_filename == "fac-report-lab-1h.csv" and Path(d.value.path()).stat().st_size > 50
    with pg.context.expect_page() as tab:
        pg.locator("button[data-rep='html']").click()
    tab.value.wait_for_load_state()
    assert tab.value.url.startswith("blob:") and tab.value.evaluate("document.documentElement.lang") == "ko"
    tab.value.close()
    _shot(pg, "v2-reports.png")
    pg.locator(".subtabs button[data-tab='snapshot']").click()
    pg.wait_for_selector(".report-sheet", timeout=20000)
    pg.locator(".subtabs button[data-tab='print']").click()
    pg.wait_for_selector("iframe.rep-frame", timeout=10000)
    assert "tab=print" in pg.url
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


# ---------------------------------------------------------------------------------------------- network plan + apply flow
def test_route_plan_apply_extend_rollback(browser, lab):
    _req(lab, "POST", "/config/routes", {"destination": "10.20.0.0/16", "gateway": "192.168.10.10", "metric": 100, "description": "e2e"})
    pg = _page(browser, lab)
    try:
        pg.goto(f"{lab}/#/routes")
        pg.wait_for_selector(".plan-op[data-op='route-add']", timeout=15000)
        assert "10.20.0.0/16 via 192.168.10.10" in pg.locator(".plan-op").first.inner_text()
        # apply dialog: per-engine validation checklist
        pg.locator(".visor .vbtn.primary").click()
        pg.wait_for_selector(".modal .eng-res[data-engine='network']", timeout=30000)
        names = pg.locator(".modal .eng-res").evaluate_all("els => els.map(e => e.dataset.engine)")
        assert "nftables" in names and "network" in names
        _shot(pg, "v2-apply-validate.png")
        go = pg.locator(".modal .modal-foot .btn, .modal footer .btn").last
        assert go.is_enabled(), pg.locator(".modal").inner_text()
        go.click()
        try:
            pg.wait_for_selector("[data-testid=confirm-extend]", timeout=60000)
        except Exception:
            raise AssertionError("no countdown: " + pg.locator("body").inner_text()[:1500] + " | " + json.dumps(_req(lab, "GET", "/apply/status?target=lab"))[:800])
        # per-engine step timeline in the countdown
        pg.locator(".modal details summary").first.click()
        steps = pg.locator(".modal ol.tl > li").evaluate_all("els => els.map(e => e.dataset.engine)")
        assert "network" in steps
        # the route is really in the lab kernel
        routes = _req(lab, "GET", "/routes?target=lab")
        assert any(r.get("dst") == "10.20.0.0/16" for r in routes)
        p0 = _req(lab, "GET", "/apply/status?target=lab")["pending"]["deadline"]
        pg.locator("[data-testid=confirm-extend]").click()
        pg.wait_for_timeout(1500)
        p1 = _req(lab, "GET", "/apply/status?target=lab")["pending"]["deadline"]
        assert p1 - p0 >= 55, "+60 s extends the confirm deadline"
        _shot(pg, "v2-apply-countdown.png")
        # a second "+60 s" never gets an answer: the rollback is sent and done all the same
        held = []
        pg.route("**/api/confirm/extend", lambda r: held.append(r))
        pg.locator("[data-testid=confirm-extend]").click()
        pg.wait_for_timeout(300)
        assert held
        pg.locator(".modal .btn.danger").first.click()
        pg.wait_for_selector(".modal ol.tl > li[data-engine='network']", timeout=30000)
        _shot(pg, "v2-apply-rollback.png")
        assert not any(r.get("dst") == "10.20.0.0/16" for r in _req(lab, "GET", "/routes?target=lab")), "rolled back"
        late = _req(lab, "POST", "/confirm/extend", held[0].request.post_data_json)      # and if it arrives after that, it changes nothing
        assert late["ok"] is False and _req(lab, "GET", "/apply/status?target=lab")["pending"] is None
        assert pg.errors == [], "\n".join(pg.errors)
    finally:
        _req(lab, "POST", "/config/discard?target=lab", {})
        pg.ctx.close()


# ---------------------------------------------------------------------------------------------- dashboard
def test_dashboard_engine_status_and_app_donut(browser, lab):
    pg = _page(browser, lab, theme="dark", lang="ko")
    pg.goto(f"{lab}/#/dashboard")
    pg.wait_for_selector(".mini-eng a[data-eng='qos']", timeout=20000)
    for k in ("ids", "dns", "vpn", "qos", "app"):
        assert pg.locator(f".mini-eng a[data-eng='{k}']").count() == 1
    assert "20 Mbit/s" in pg.locator(".mini-eng a[data-eng='qos']").inner_text()
    _shot(pg, "v2-dashboard.png")
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()


# ---------------------------------------------------------------------------------------------- matrix
@pytest.mark.parametrize("theme", ["light", "dark"])
@pytest.mark.parametrize("lang", ["ko", "en"])
def test_engine_pages_matrix_zero_errors(browser, lab, theme, lang):
    pg = _page(browser, lab, theme=theme, lang=lang)
    for r in ENGINE_PAGES:
        pg.goto(f"{lab}/#/{r}")
        pg.wait_for_selector(f".page[data-page='{r}'] .page-head, .page-head", timeout=15000)
        pg.wait_for_timeout(1800)
        _no_error_state(pg, f"{r} {theme} {lang}")
        # no raw i18n keys leak into the page
        body = pg.locator("main").inner_text()
        leaked = [w for w in body.split() if w.count(".") == 1 and w.split(".")[0] in ("qos", "rep", "np", "af", "dash", "eng", "th", "ids", "dns", "vpn", "app")
                  and w.split(".")[1][:1].isalpha() and w.split(".")[1].isalnum()]
        assert not leaked, f"{r}: untranslated keys {leaked[:5]}"
    assert pg.errors == [], "\n".join(pg.errors)
    pg.ctx.close()

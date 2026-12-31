"""End-to-end Easy Center labs against the REAL Practice Lab (opt-in).

Runs labs through the browser exactly like a learner: pick a prediction when a
step asks for one, press the step's action button and require that the step's
automatic verification passes. Finally the lab must show its finale and the
candidate config must be restored (no lab leftovers).

    sudo FAC_EDU_LAB=1 FAC_LAB_PREFIX=edu python3 -m pytest -q tests/e2e/test_edu_labs.py

Needs root, iproute2, nftables, conntrack (and tcpdump for tls-sni). The lab
namespaces are prefixed with FAC_LAB_PREFIX so this does not disturb another
FAC server's lab.
"""
from __future__ import annotations

import json
import os
import re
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
if os.environ.get("FAC_EDU_LAB") != "1" or os.geteuid() != 0:
    pytest.skip("set FAC_EDU_LAB=1 and run as root", allow_module_level=True)

# 5 core + all new labs that only need the firewall core + lab tools
LABS = [
    "first-ping", "default-deny", "policy-order", "masquerade", "port-forward",
    "dns-policy", "http-vhost", "ip-vs-name", "tls-sni", "egress-c2",
    "dmz-least-priv", "shadow-hunt", "udp-state", "bulk-baseline", "find-the-rule", "broken-office",
    "first-policy", "zone-isolation", "drop-vs-reject", "stateful", "sim-vs-real", "two-tables",
]


def test_no_lab_is_left_out():
    """Every lab of the Easy Center runs here or in test_edu_seclabs.py."""
    from test_edu_seclabs import SEC_LABS
    ids = {m for f in (ROOT / "frontend/js/edu/content").glob("labs*.js") for m in re.findall(r"^    id: '([a-z0-9-]+)'", f.read_text(), re.M)}
    assert ids == set(LABS) | set(SEC_LABS)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    data = tempfile.mkdtemp(prefix="fac-edu-labs-")
    env = dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off", FAC_LAB_PREFIX=os.environ.get("FAC_LAB_PREFIX", "edu"))
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--host", "127.0.0.1",
                             "--port", str(port)], cwd=BACKEND, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/api/me", timeout=1)
            break
        except Exception:
            if proc.poll() is not None:
                pytest.fail("backend did not start")
            time.sleep(0.1)
    yield base
    try:
        req = urllib.request.Request(base + "/api/lab/destroy", method="POST", data=b"{}",
                                     headers={"X-FAC-Request": "1", "Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=20)
    except Exception:
        pass
    proc.terminate()
    proc.wait(10)
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


def _get(base, path):
    return json.loads(urllib.request.urlopen(base + "/api" + path, timeout=10).read())


def _special(lab, i, st, pg):
    """learner actions for interactive steps"""
    if lab == "broken-office" and st.locator(".edu-diag").count():
        btns = st.locator(".edu-diag .edu-live-btns button")
        for j in range(btns.count()):
            btns.nth(j).click()
            pg.wait_for_function("(b) => !b.disabled", arg=btns.nth(j).element_handle(), timeout=30000)
    if lab == "broken-office" and st.locator(".edu-fixes").count():
        boxes = st.locator(".edu-fixes input")
        boxes.nth(0).check()  # add DNS back to policy 10
        boxes.nth(1).check()  # delete policy 11


@pytest.mark.parametrize("lab", LABS)
def test_lab_end_to_end(server, browser, lab):
    before = _get(server, "/config")
    ctx = browser.new_context(viewport={"width": 1360, "height": 900})
    ctx.add_init_script("localStorage.setItem('fac.lang','en');")
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.goto(f"{server}/edu-dev.html?lang=en#/easy/{lab}")
    pg.wait_for_selector(".edu-step")
    steps = pg.locator(".edu-step")
    for i in range(steps.count()):
        st = steps.nth(i)
        _special(lab, i, st, pg)
        if st.locator(".edu-guess button").count():
            st.locator(".edu-guess button").first.click()
        st.locator(".edu-step-actions button").first.click()
        st.locator(".edu-verdict:not([hidden]), .edu-error").first.wait_for(timeout=90000)
        if st.locator(".edu-verdict.is-ok").count() == 0 and st.locator(".edu-step-actions button").count() > 1:
            # a step without an action button: its first button is "Verify"
            pass
        assert st.locator(".edu-verdict.is-ok").count() == 1, f"{lab} step {i + 1}: {st.inner_text()[:1500]}"
    pg.wait_for_selector(".edu-finale:not([hidden])", timeout=10000)
    # auto-restore: no snapshot left and no lab leftovers in the candidate config
    pg.wait_for_function("() => !Object.keys(localStorage).some((k) => k.startsWith('fac.edu.snap.'))", timeout=30000)
    cfg = _get(server, "/config")
    assert cfg == before, "the lab changed the administrator's configuration"
    assert not _get(server, "/config/draft")["active"]
    left = [p["id"] for p in cfg["policies"] if p.get("comment") == "edu lab"]
    left += [n["id"] for n in cfg["nat"] if n.get("comment") == "edu lab"]
    assert not left, f"leftovers after {lab}: {left}"
    assert not errors, errors
    ctx.close()


def _press(pg, i):
    st = pg.locator(".edu-step").nth(i)
    if st.locator(".edu-guess button").count():
        st.locator(".edu-guess button").first.click()
    st.locator(".edu-step-actions button").first.click()
    st.locator(".edu-verdict:not([hidden]), .edu-error").first.wait_for(timeout=90000)
    return st


def _open(server, browser, lab):
    ctx = browser.new_context(viewport={"width": 1360, "height": 900})
    ctx.add_init_script("localStorage.setItem('fac.lang','en');")
    pg = ctx.new_page()
    pg.goto(f"{server}/edu-dev.html?lang=en#/easy/{lab}")
    pg.wait_for_selector(".edu-step")
    return ctx, pg


def test_a_dead_server_is_not_a_block(server, browser):
    """The connection fails without the firewall: the "blocked" step must not pass."""
    prefix = os.environ["FAC_LAB_PREFIX"]
    ctx, pg = _open(server, browser, "first-policy")
    assert _press(pg, 0).locator(".edu-verdict.is-ok").count() == 1
    cut = ["ip", "netns", "exec", f"{prefix}-lan", "ip", "route"]
    subprocess.run([*cut, "add", "blackhole", "203.0.113.50/32"], check=True)  # the packet never reaches the firewall
    try:
        st = _press(pg, 1)
        assert st.locator(".edu-verdict.is-ok").count() == 0 and "no firewall rule" in st.inner_text()
    finally:
        subprocess.run([*cut, "del", "blackhole", "203.0.113.50/32"], check=True)
    ctx.close()


def test_the_log_step_fails_without_logging(server, browser):
    ctx, pg = _open(server, browser, "find-the-rule")
    assert _press(pg, 0).locator(".edu-verdict.is-ok").count() == 1
    # logging of denied traffic off, inside the practice draft
    pg.evaluate("""async () => {
      const api = (await import('/js/api.js')).eduApi;
      const cfg = await api.get('/config'); cfg.settings.log_denied = false; await api.put('/config', cfg);
      const r = await api.post('/apply', { target: 'lab', confirm_timeout: 0, message: 'no log' });
      if (!r.ok) throw new Error(JSON.stringify(r));
    }""")
    assert _press(pg, 1).locator(".edu-verdict.is-ok").count() == 1
    assert _press(pg, 2).locator(".edu-verdict.is-ok").count() == 0
    ctx.close()


def test_a_failed_capture_is_shown_as_a_failure(server, browser):
    ctx, pg = _open(server, browser, "tls-sni")
    for i in range(2):
        assert _press(pg, i).locator(".edu-verdict.is-ok").count() == 1
    pg.route("**/api/capture", lambda r: r.fulfill(json={"ok": False, "command": "tcpdump", "error": "tcpdump: permission denied"}))
    st = _press(pg, 2)
    assert "permission denied" in st.locator(".edu-error").inner_text() and st.locator(".edu-verdict.is-ok").count() == 0
    ctx.close()



@pytest.mark.parametrize("n", [1, 2, 3, 4, 5, 7])
def test_academy_unit_15_sends_the_same_packet_now(server, browser, n):
    """The course's comparison: what the Lab answers now is what is stored, and the practice draft is as it was before:
    none if there was none, and an unfinished lab (the tests above leave one) keeps its own."""
    before = _get(server, "/config/draft")["active"]
    pg = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
    pg.add_init_script("localStorage.setItem('fac.lang', 'ko')")
    pg.goto(server + "/#/academy/15")
    pg.locator(".ac-tabs button").nth(n - 1).click()
    pg.locator("input[name$='-res']").first.check()
    pg.locator("input[name$='-why']").first.check()
    pg.locator(".ac-col.is-mine .is-primary").click()
    cols = pg.locator(".ac-four .ac-verdict")
    stored = cols.all_inner_texts()
    rules = set(re.findall(r"fac:(?:pol|nat|app|sys:fwd)[^ ]*", pg.locator(".ac-col.is-evid").inner_text()))
    pg.locator(".ac-after button", has_text="지금 Lab에서").click()
    build = pg.locator(".ac-after button", has_text="실습망 만들기")
    live = pg.locator(".ac-col.is-evid .ac-src", has_text="지금 Lab에서 읽은 결과")
    build.or_(live).first.wait_for(timeout=60000)
    if build.count():
        build.click()
        live.wait_for(timeout=90000)
    assert cols.all_inner_texts() == stored
    assert set(re.findall(r"fac:(?:pol|nat|app|sys:fwd)[^ ]*", pg.locator(".ac-col.is-evid").inner_text())) == rules
    assert _get(server, "/config/draft")["active"] is before
    pg.context.close()


def test_academy_unit_15_leaves_no_draft_of_its_own(server, browser):
    urllib.request.urlopen(urllib.request.Request(server + "/api/config/draft", method="DELETE", headers={"X-FAC-Request": "1"}), timeout=20)
    test_academy_unit_15_sends_the_same_packet_now(server, browser, 3)
    assert _get(server, "/config/draft")["active"] is False


def _post(server, path, body=b"{}"):
    return urllib.request.urlopen(urllib.request.Request(server + "/api" + path, method="POST", data=body, headers={"X-FAC-Request": "1", "Content-Type": "application/json"}), timeout=60)


def _predict(pg, n):
    pg.locator(".ac-tabs button").nth(n - 1).click()
    pg.locator("input[name$='-res']").first.check()
    pg.locator("input[name$='-why']").first.check()
    pg.locator(".ac-col.is-mine .is-primary").click()


def _unit15(server, browser):
    _post(server, "/lab/create")
    pg = browser.new_context(viewport={"width": 1440, "height": 900}).new_page()
    pg.add_init_script("localStorage.setItem('fac.lang', 'ko')")
    pg.goto(server + "/#/academy/15")
    return pg


def test_academy_unit_15_sends_one_packet_at_a_time(server, browser):
    """Two sends at once changed the same practice configuration: the second one told the student a wrong result."""
    before = _get(server, "/config/draft")["active"]
    pg = _unit15(server, browser)
    _predict(pg, 3)
    _predict(pg, 4)
    stored = pg.locator(".ac-four .ac-verdict").all_inner_texts()
    pg.locator(".ac-tabs button").nth(2).click()
    pg.locator(".ac-after .ac-send").click()
    pg.locator(".ac-tabs button").nth(3).click()
    send = pg.locator(".ac-after .ac-send")
    assert send.is_disabled()
    send.and_(pg.locator(":enabled")).wait_for(timeout=60000)
    assert _get(server, "/config/draft")["active"] is before
    send.click()
    pg.locator(".ac-col.is-evid .ac-src", has_text="지금 Lab에서 읽은 결과").wait_for(timeout=60000)
    assert pg.locator(".ac-four .ac-verdict").all_inner_texts() == stored
    assert _get(server, "/config/draft")["active"] is before
    pg.context.close()


def test_a_table_left_by_the_lab_two_tables_does_not_change_other_results(server, browser):
    _post(server, "/lab/create")
    _post(server, "/lab/other-table", b'{"preset": "drop-after", "target": "lab"}')
    assert _get(server, "/lab/other-table")["rules"]
    test_academy_unit_15_sends_the_same_packet_now(server, browser, 1)
    assert not _get(server, "/lab/other-table")["rules"]


def test_academy_unit_15_switches_every_engine_off(server, browser):
    import json
    pg = _unit15(server, browser)
    sent = []

    def config(route):
        if route.request.method == "PUT":
            sent.append(route.request.post_data_json)
            return route.continue_()
        r = route.fetch()
        body = r.json()
        for e in ("ips", "dns_filter", "app_control", "qos", "wireguard"):
            body[e]["enabled"] = True
        route.fulfill(response=r, body=json.dumps(body))

    pg.route("**/api/config", config)
    pg.route("**/api/apply", lambda r: r.fulfill(json={"ok": False, "error": "stop here"}))      # only what the page asks for matters
    _predict(pg, 1)
    pg.locator(".ac-after .ac-send").click()
    pg.locator(".ac-after .is-warn").wait_for(timeout=30000)
    assert sent and not [e for e in ("ips", "dns_filter", "app_control", "qos", "wireguard") if sent[0][e]["enabled"]]
    pg.unroute_all()
    pg.context.close()
    urllib.request.urlopen(urllib.request.Request(server + "/api/config/draft", method="DELETE", headers={"X-FAC-Request": "1"}), timeout=20)

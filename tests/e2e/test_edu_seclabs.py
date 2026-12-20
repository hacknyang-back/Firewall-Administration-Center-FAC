"""End-to-end v0.2 engine labs (Easy Center tracks "Security services" and
"Ops & safety") against the REAL Practice Lab and the REAL engines (opt-in).

Like test_edu_labs.py, the browser plays the learner: pick a prediction, press
each step's action button and require the step's automatic verification to
pass. After the finale the candidate config AND the engine state must be back
to the baseline: no "edu lab" policies/NAT, no quarantine entries with the edu
reason, the road-warrior client disconnected and no pending confirm-apply.

    sudo FAC_EDU_LAB=1 FAC_LAB_PREFIX=edu2 python3 -m pytest -q tests/e2e/test_edu_seclabs.py

A lab is skipped (not failed) when its engine binary is missing on this host
(suricata, dnsmasq, wg). Needs root, iproute2, nftables, conntrack, tc.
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
if os.environ.get("FAC_EDU_LAB") != "1" or os.geteuid() != 0:
    pytest.skip("set FAC_EDU_LAB=1 and run as root", allow_module_level=True)

# lab id -> binaries it needs (skip gracefully when missing)
SEC_LABS = {
    "ids-detect": ["suricata"],
    "active-response": ["suricata"],
    "c2-callback": ["suricata"],
    "dns-filter": ["dnsmasq"],
    "app-control": [],
    "vpn-road": ["wg"],
    "qos-shaping": ["tc"],
    "safe-rollback": [],
    "threat-report": ["suricata"],
}
LAB_BLOCK_IPS = {"203.0.113.50", "203.0.113.60", "203.0.113.61", "203.0.113.62", "203.0.113.63", "203.0.113.64",
                 "203.0.113.65", "203.0.113.66", "203.0.113.80", "172.16.10.10", "192.168.10.10"}
SHOTS = os.environ.get("FAC_EDU_SHOTS")  # directory: save one screenshot per lab


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server():
    port = _free_port()
    data = tempfile.mkdtemp(prefix="fac-edu-sec-")
    env = dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off", FAC_LAB_PREFIX=os.environ.get("FAC_LAB_PREFIX", "edu2"))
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
        urllib.request.urlopen(req, timeout=30)
    except Exception:
        pass
    proc.terminate()
    proc.wait(15)
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


def _get(base, path, headers={}):
    try:
        return json.loads(urllib.request.urlopen(urllib.request.Request(base + "/api" + path, headers=headers), timeout=15).read())
    except Exception:
        return None


@pytest.mark.parametrize("lab", list(SEC_LABS))
def test_engine_lab_end_to_end(server, browser, lab):
    missing = [b for b in SEC_LABS[lab] if not shutil.which(b)]
    if missing:
        pytest.skip(f"{lab}: engine binary missing: {', '.join(missing)}")
    before = _get(server, "/config")
    ctx = browser.new_context(viewport={"width": 1360, "height": 900})
    ctx.add_init_script("try { localStorage.setItem('fac.lang','en'); } catch (e) {}")  # also runs in the sandboxed report iframe
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.goto(f"{server}/edu-dev.html?lang=en#/easy/{lab}")
    pg.wait_for_selector(".edu-step")
    steps = pg.locator(".edu-step")
    for i in range(steps.count()):
        st = steps.nth(i)
        if st.locator(".edu-guess button").count():
            st.locator(".edu-guess button").first.click()
        st.locator(".edu-step-actions button").first.click()
        st.locator(".edu-verdict:not([hidden]), .edu-error").first.wait_for(timeout=150000)
        assert st.locator(".edu-verdict.is-ok").count() == 1, f"{lab} step {i + 1}: {st.inner_text()[:1500]}"
        if SHOTS and i == steps.count() - 2:
            st.scroll_into_view_if_needed()
            pg.screenshot(path=os.path.join(SHOTS, f"lab-{lab}.png"), full_page=False)
    pg.wait_for_selector(".edu-finale:not([hidden])", timeout=15000)
    pg.wait_for_function("() => !Object.keys(localStorage).some((k) => k.startsWith('fac.edu.snap.') || k.startsWith('fac.edu.eng.'))",
                         timeout=60000)
    cfg = _get(server, "/config")
    left = [p["id"] for p in cfg["policies"] if p.get("comment") == "edu lab"]
    left += [n["id"] for n in cfg["nat"] if n.get("comment") == "edu lab"]
    assert not left, f"leftovers after {lab}: {left}"
    assert cfg == before, "the lab changed the administrator's configuration"
    blocks = (_get(server, "/security/blocks?target=lab") or {}).get("active", [])
    assert not [b for b in blocks if b.get("reason") == "edu lab" or b.get("ip") in LAB_BLOCK_IPS], \
        f"quarantine leftovers after {lab}: {blocks}"
    apply_st = _get(server, "/apply/status?target=lab") or {}
    assert not apply_st.get("pending"), f"pending confirm-apply after {lab}: {apply_st}"
    road = _get(server, "/vpn/lab/road/status")
    if isinstance(road, dict):
        assert not road.get("connected"), f"road client still connected after {lab}"
    assert not errors, errors
    ctx.close()


# ------------------------------------------------------------ Learning Center engine "try it live" buttons
REFS = json.loads((ROOT / "frontend" / "js" / "edu" / "content" / "references.json").read_text(encoding="utf-8"))
ENGINE_KINDS = {"ids-live": ["suricata"], "ar-live": ["suricata"], "eve-events": ["suricata"], "c2-live": ["suricata"],
                "dns-filter-live": ["dnsmasq"], "vpn-live": ["wg"], "qos-live": ["tc"], "app-live": [],
                "quarantine-live": [], "apply-status": [], "rollback-live": [], "capture": ["tcpdump"], "sni-capture": ["tcpdump"]}
LIVE_CASES = [(ls["id"], i, kind) for ls in REFS["lessons"] for i, kind in enumerate(ls["live"]) if kind in ENGINE_KINDS]


@pytest.mark.parametrize("lesson,idx,kind", LIVE_CASES, ids=[f"{a}-{c}" for a, _, c in LIVE_CASES])
def test_lesson_engine_live_button(server, browser, lesson, idx, kind):
    missing = [b for b in ENGINE_KINDS[kind] if not shutil.which(b)]
    if missing:
        pytest.skip(f"{kind}: engine binary missing: {', '.join(missing)}")
    ctx = browser.new_context(viewport={"width": 1360, "height": 900})
    ctx.add_init_script("try { localStorage.setItem('fac.lang','en'); } catch (e) {}")
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(f"{server}/edu-dev.html?lang=en#/learn/{lesson}")
    pg.wait_for_selector(".edu-live-btns button")
    btn = pg.locator(".edu-live-btns button").nth(idx)
    out = pg.locator(".edu-live-out")
    btn.click()
    pg.wait_for_function("(b) => !b.disabled", arg=btn.element_handle(), timeout=150000)
    if out.locator(".edu-callout button").count():  # lab not built yet: build it like a learner would
        out.locator(".edu-callout button").click()
        pg.wait_for_function("(b) => !b.disabled", arg=btn.element_handle(), timeout=150000)
        pg.wait_for_function("(o) => !o.querySelector('.edu-skeleton') && !o.querySelector('.edu-callout')",
                             arg=out.element_handle(), timeout=150000)
    assert out.locator(".edu-error").count() == 0, f"{lesson}/{kind}: {out.inner_text()[:1500]}"
    assert out.inner_text().strip(), f"{lesson}/{kind}: empty output"
    if SHOTS:
        out.scroll_into_view_if_needed()
        pg.screenshot(path=os.path.join(SHOTS, f"live-{lesson}-{kind}.png"), full_page=False)
    # temporary: nothing left behind
    cfg = _get(server, "/config")
    left = [p["id"] for p in cfg["policies"] if p.get("comment") == "edu lab"]
    left += [n["id"] for n in cfg["nat"] if n.get("comment") == "edu lab"]
    assert not left, f"leftovers after {lesson}/{kind}: {left}"
    blocks = (_get(server, "/security/blocks?target=lab") or {}).get("active", [])
    assert not [b for b in blocks if b.get("reason") == "edu lab" or b.get("ip") in LAB_BLOCK_IPS], blocks
    assert not (_get(server, "/apply/status?target=lab") or {}).get("pending")
    assert not errors, errors
    ctx.close()


# ------------------------------------------------------------ sandbox engine switches (auto-restore)
def test_sandbox_engine_toggles_restore(server, browser):
    ctx = browser.new_context(viewport={"width": 1360, "height": 900})
    ctx.add_init_script("try { localStorage.setItem('fac.lang','en'); } catch (e) {}")
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    before = _get(server, "/config")
    pg.goto(f"{server}/edu-dev.html?lang=en#/easy/sandbox")
    pg.wait_for_selector(".edu-eng input[data-eng]")
    wanted = [e for e, need in (("ids", "suricata"), ("dns", "dnsmasq"), ("app", None)) if not need or shutil.which(need)]
    msg = pg.locator(".edu-eng-msg")
    for e in wanted:
        sw = pg.locator(f".edu-eng input[data-eng='{e}']")
        sw.click()
        pg.wait_for_function("() => [...document.querySelectorAll('.edu-eng input')].every((i) => !i.disabled)", timeout=150000)
        assert sw.is_checked(), f"{e}: {msg.inner_text()}"
    assert _get(server, "/config") == before  # the sandbox works on the practice draft only
    cfg = _get(server, "/config", {"X-FAC-Draft": "edu"})
    if "ids" in wanted:
        assert cfg["ips"]["enabled"]
    if "dns" in wanted:
        assert cfg["dns_filter"]["enabled"]
    assert any(r.get("app") == "streamcat" and r.get("action") == "block" for r in cfg["app_control"]["rules"])
    if SHOTS:
        pg.locator(".edu-eng-panel").scroll_into_view_if_needed()
        pg.screenshot(path=os.path.join(SHOTS, "sandbox-engines.png"), full_page=False)
    # leaving the sandbox restores config + engines automatically
    pg.evaluate("location.hash = '#/easy'")
    pg.wait_for_function("() => !Object.keys(localStorage).some((k) => k.startsWith('fac.edu.snap.') || k.startsWith('fac.edu.eng.'))",
                         timeout=120000)
    after = _get(server, "/config")
    assert after == before and not _get(server, "/config/draft")["active"]
    assert not errors, errors
    ctx.close()

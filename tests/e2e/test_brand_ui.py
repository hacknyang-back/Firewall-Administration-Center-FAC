"""Brand check (docs/brand/aegis-card.webp): mascot images load, one product name, no layout shift.

Only the screens that show the mascot or the product name. Set FAC_BRAND_SHOTS=<dir> to keep screenshots.
Run: pytest -q tests/e2e/test_brand_ui.py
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
CHROME = next((p for p in (os.environ.get("FAC_CHROME"), "/usr/bin/google-chrome", shutil.which("google-chrome"),
                            shutil.which("chromium")) if p and os.path.exists(p)), None)
sync_api = pytest.importorskip("playwright.sync_api")
if not CHROME:
    pytest.skip("Chrome/Chromium not available", allow_module_level=True)
SHOTS = os.environ.get("FAC_BRAND_SHOTS")
NAME = "HackNyang FAC Aegis"


def _serve(auth_off: bool):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    data = tempfile.mkdtemp(prefix="fac-brand-")
    env = dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="off" if auth_off else "on")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--host", "127.0.0.1", "--port", str(port)],
                            cwd=ROOT / "backend", env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/api/session", timeout=1)
            break
        except Exception:
            if proc.poll() is not None:
                pytest.fail("backend did not start")
            time.sleep(0.1)
    return base, proc, data


@pytest.fixture(scope="module")
def open_app():
    base, proc, data = _serve(True)
    yield base
    proc.terminate(); proc.wait(10); shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="module")
def login_app():
    base, proc, data = _serve(False)
    yield base
    proc.terminate(); proc.wait(10); shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


def _page(browser, lang, theme, width=1360):
    ctx = browser.new_context(viewport={"width": width, "height": 860})
    ctx.add_init_script(f"localStorage.setItem('fac.lang','{lang}');localStorage.setItem('fac.theme','{theme}');")
    pg = ctx.new_page()
    errors: list[str] = []
    pg.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    pg.on("pageerror", lambda e: errors.append(str(e)))
    return ctx, pg, errors


def _shot(pg, name):
    if SHOTS:
        Path(SHOTS).mkdir(parents=True, exist_ok=True)
        pg.screenshot(path=str(Path(SHOTS) / f"{name}.png"))


def _loaded(pg, sel):
    """Every matching <img> decoded (an SVG with a broken path would have naturalWidth 0)."""
    pg.wait_for_selector(sel)
    ok = "(s) => [...document.querySelectorAll(s)].every(i => i.complete && i.naturalWidth > 0)"
    try:  # the frame inserts the image from script: give it time to decode instead of reading it at once
        pg.wait_for_function(ok, arg=sel, timeout=5000)
    except Exception:  # noqa: BLE001 - reported by the assert below
        pass
    return pg.evaluate(ok, sel)


@pytest.mark.parametrize("lang,theme", [("ko", "dark"), ("en", "light")])
def test_login_screen(login_app, browser, lang, theme):
    ctx, pg, errors = _page(browser, lang, theme)
    pg.goto(login_app + "/")
    assert _loaded(pg, ".login-art img.big-cat")
    assert pg.eval_on_selector(".login-art img.big-cat", "i => [i.naturalWidth, i.clientWidth === i.clientHeight]") == [352, True]
    assert NAME in pg.inner_text(".login-art .term")
    assert pg.title() == NAME or pg.title().startswith(NAME)
    _shot(pg, f"login-{lang}-{theme}")
    assert not errors, errors
    ctx.close()


@pytest.mark.parametrize("lang,theme", [("ko", "dark"), ("en", "light")])
def test_shell_brand_and_about(open_app, browser, lang, theme):
    ctx, pg, errors = _page(browser, lang, theme)
    pg.goto(open_app + "/#/dashboard")
    assert _loaded(pg, ".hn-brand img")
    assert pg.eval_on_selector(".hn-brand img", "i => { const c = getComputedStyle(i); return [c.borderRadius, c.boxShadow]; }") == ["50%", "none"]
    assert pg.inner_text(".hn-wordmark").replace("\n", " ").strip() == "HackNyang FAC Aegis"
    assert pg.get_attribute(".hn-brand", "title") == NAME
    assert pg.get_attribute(".hn-brand img", "alt") == NAME
    # the wordmark fits the menu: two short lines ("HackNyang" over "FAC Aegis"), nothing cut off
    box = pg.eval_on_selector(".hn-wordmark", "e => { const r = e.getBoundingClientRect(); return [r.height, e.scrollWidth, e.clientWidth, e.closest('.hn-side').getBoundingClientRect().right - r.right]; }")
    assert box[0] < 40 and box[1] <= box[2] + 1 and box[3] >= 0, box
    assert NAME in pg.title()
    _shot(pg, f"shell-{lang}-{theme}")
    pg.goto(open_app + "/#/about")
    assert _loaded(pg, ".panel img[alt='HackNyang FAC Aegis']")
    assert NAME in pg.inner_text("main") or NAME in pg.inner_text("body")
    _shot(pg, f"about-{lang}-{theme}")
    assert not errors, errors
    ctx.close()


def test_rail_and_narrow_sidebar(open_app, browser):
    ctx, pg, errors = _page(browser, "ko", "dark", width=900)
    pg.goto(open_app + "/#/dashboard")
    assert _loaded(pg, ".hn-brand img")
    _shot(pg, "narrow-ko-dark")
    ctx.close()
    ctx, pg, errors = _page(browser, "en", "dark")
    pg.add_init_script("localStorage.setItem('fac.navRail','true')")
    pg.goto(open_app + "/#/dashboard")
    pg.wait_for_selector(".hn-shell.folded")      # the old icon-rail choice became the shared folded menu
    assert pg.eval_on_selector(".hn-brand img", "i => i.getBoundingClientRect().width") > 20
    _shot(pg, "rail-en-dark")
    assert not errors, errors
    ctx.close()


@pytest.mark.parametrize("lang,theme", [("en", "dark"), ("ko", "light")])
def test_public_trust_page(open_app, browser, lang, theme):
    ctx, pg, errors = _page(browser, lang, theme)
    pg.goto(open_app + "/trust.html")
    assert _loaded(pg, ".trust-public-bar img")
    assert pg.inner_text(".trust-public-bar strong") == NAME
    assert pg.title().startswith(NAME)
    _shot(pg, f"trust-{lang}-{theme}")
    assert not errors, errors
    ctx.close()


def test_edu_mascot_moods(open_app, browser):
    """The mascot of the Easy Center is the card picture, and keeps its three moods."""
    ctx, pg, errors = _page(browser, "ko", "light")
    pg.goto(open_app + "/edu-dev.html?lang=ko#/easy")
    assert _loaded(pg, ".edu-hero-cat img.edu-cat")
    assert _loaded(pg, "header img, .edu-bar img, img[src$='aegis-176.png']")
    _shot(pg, "edu-easy-idle")
    # the other two moods, drawn by the same function
    for mood in ("happy", "sad"):
        html = pg.evaluate("""async ([mood]) => { const m = await import('/js/edu/dom.js'); const el = m.cat(mood, 140); document.body.append(el); el.style.cssText = 'position:fixed;left:20px;top:' + (mood === 'happy' ? 20 : 180) + 'px;z-index:9'; await el.decode(); return el.outerHTML; }""", [mood])
        assert "is-" + mood in html and "aegis-176.png" in html
    _shot(pg, "edu-moods")
    assert not errors, errors
    ctx.close()


def test_topology_firewall_ears_match_the_mascot(open_app, browser):
    """The ears above the firewall node of the topology are silver, not the old orange outline."""
    ctx, pg, errors = _page(browser, "ko", "dark")
    pg.goto(open_app + "/#/dashboard")
    pg.wait_for_selector(".tp-fw .tp-ear", timeout=15000)
    fill, stroke = pg.eval_on_selector(".tp-fw .tp-ear", "e => { const c = getComputedStyle(e); return [c.fill, c.stroke]; }")
    assert fill == "rgb(177, 186, 194)" and stroke == "rgb(123, 132, 140)", (fill, stroke)
    pg.locator(".tp-fw").first.scroll_into_view_if_needed()
    _shot(pg, "topology-ko-dark")
    assert not errors, errors
    ctx.close()

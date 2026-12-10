"""AI Boarding Center before a session: usable without any provider, honest about what is missing.
(Real provider sessions are exercised by hand with tests/agent/rootless_lab.py; see docs/AI_AGENT_BOARDING.md.)"""
import re

import pytest

from test_trust import CHROME, PW, server  # noqa: F401  (same login-enabled server)

sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def page(server):  # noqa: F811
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        pg = b.new_page(viewport={"width": 1280, "height": 900})
        pg.errors = []
        pg.on("pageerror", lambda e: pg.errors.append(str(e)))
        pg.goto(server + "/#/boarding")
        pg.fill("#login-pass", PW)
        pg.click("button[type=submit]")
        pg.wait_for_selector(".ab-provider")
        yield pg
        b.close()


def test_user_mode_is_default_and_start_needs_consent(page):
    assert page.locator('[data-mode="user"]').get_attribute("aria-pressed") == "true"
    assert page.locator(".ab-provider").count() == 2
    assert page.locator(".ab-provider .chip.ok").count() == 0  # nothing is called connected before it was checked
    start = page.locator(".ab-start .btn.primary")
    assert start.is_disabled()
    page.check("#ab-consent")
    assert start.is_enabled()
    assert page.locator(".ab-stops, .ab-log").count() == 0


@pytest.mark.parametrize("lang", ["en", "ko"])
def test_no_untranslated_keys(page, lang):
    page.click(f'.topbar [data-lang="{lang}"]')
    page.wait_for_selector(".ab-provider")
    text = page.inner_text("#content")
    assert not re.search(r"\bab\.[a-z]", text)
    assert bool(re.search("[가-힣]", text)) == (lang == "ko")


def test_every_string_exists_in_both_languages():
    from pathlib import Path
    src = (Path(__file__).resolve().parents[2] / "frontend/js/pages/boarding.js").read_text()
    ko, en = (set(re.findall(r"'(ab\.[\w.]+)':", part)) for part in src.split("registerStrings('")[1:3])
    assert ko == en and len(ko) > 150


def test_narrow_screen_has_no_sideways_scroll(page):
    page.set_viewport_size({"width": 390, "height": 800})
    assert page.evaluate("document.documentElement.scrollWidth") <= 390
    assert page.errors == []

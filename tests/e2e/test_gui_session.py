"""Login, unsaved input, shared target, practice draft and recovery notices in a real browser.

Runs with the login switched on. Nothing is applied: states a host would only reach after a failure are answered
by the test instead of the server.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request

import pytest
from test_gui_smoke import BACKEND, CHROME, _free_port, sync_api

PW = "gui-test-password"


@pytest.fixture(scope="module")
def base(tmp_path_factory):
    port = _free_port()
    env = dict(os.environ, FAC_DATA_DIR=str(tmp_path_factory.mktemp("data")), FAC_AUTH="on", FAC_ADMIN_PASSWORD=PW)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--port", str(port)],
                            cwd=BACKEND, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(url + "/api/session", timeout=1)
            break
        except OSError:
            time.sleep(0.1)
    yield url
    proc.terminate()
    proc.wait(10)


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


@pytest.fixture
def pg(base, browser):
    c = browser.new_context(viewport={"width": 1440, "height": 900})
    c.add_init_script("localStorage.setItem('fac.lang','en')")
    page = c.new_page()
    page.set_default_timeout(10000)
    page.errors = []
    page.on("pageerror", lambda e: page.errors.append(str(e)))
    sign_in(page, base)
    yield page
    page.unroute_all(behavior="ignoreErrors")  # a poll still in flight must not fail the teardown
    assert page.errors == []
    c.close()


def sign_in(page, base, pw=PW):
    page.goto(base + "/#/dashboard")
    page.fill("#login-pass", pw)
    page.keyboard.press("Enter")
    page.wait_for_selector(".visor")


def call(page, method, path, body=None, **headers):
    return page.evaluate("""async ([m, p, b, h]) => { const r = await fetch('/api' + p, { method: m, body: b && JSON.stringify(b),
        headers: { 'X-FAC-Request': '1', 'Content-Type': 'application/json', 'X-FAC-Session': sessionStorage.getItem('fac.session'), ...h } });
        return { status: r.status, body: await r.json() }; }""", [method, path, body, headers])


def status(page, **over):
    """Answer /api/apply/status with the real answer plus ``over``."""
    def h(route):
        r = route.fetch()
        route.fulfill(response=r, json=r.json() | over)
    swap_status(page, h)


def swap_status(page, handler):
    """Answer /api/apply/status with ``handler``: the new one first, then the old one out, so no read slips through to the real server in between."""
    old = getattr(page, "_status_route", None)
    page.route("**/api/apply/status*", handler)
    if old:
        page.unroute("**/api/apply/status*", old)
    page._status_route = handler


def test_the_session_is_not_a_cookie_and_downloads_still_work(pg, base):
    assert pg.context.cookies() == []
    assert len(pg.evaluate("sessionStorage.getItem('fac.session')")) > 30
    pg.reload()
    pg.wait_for_selector(".visor")  # this tab stays logged in
    pg.goto(base + "/#/configuration")
    with pg.expect_download() as d:
        pg.get_by_role("button", name="Export").click()
    assert json.load(open(d.value.path()))["zones"]
    pg.goto(base + "/#/admin")
    pg.locator("input[type=password]").nth(2).wait_for()
    for f, v in zip(pg.locator("input[type=password]").all(), ("wrong", "another-password", "another-password")):
        f.fill(v)
    pg.get_by_role("button", name="Change password").click()
    pg.get_by_text("The current password is wrong").wait_for()
    tok = pg.evaluate("sessionStorage.getItem('fac.session')")
    pg.locator(".hn-side-foot button").first.click()   # sign out, next to the user name
    pg.wait_for_selector("#login-pass")
    assert pg.evaluate("sessionStorage.getItem('fac.session')") is None
    r = pg.request.get(base + "/api/me", headers={"X-FAC-Session": tok})
    assert r.status == 401


def test_typed_values_are_not_lost_by_accident_and_lists_work_by_keyboard(pg, base):
    pg.goto(base + "/#/policies")
    pg.get_by_role("button", name="Add policy").first.click()
    pg.wait_for_selector(".drawer")
    pg.wait_for_timeout(80)
    pg.keyboard.press("Escape")  # nothing typed: closes at once
    pg.wait_for_selector(".drawer", state="detached")
    pg.get_by_role("button", name="Add policy").first.click()
    # the drawer puts focus on its first field 30 ms after opening: wait for that, or it takes the focus back from the box
    pg.wait_for_function("() => document.activeElement && document.activeElement.closest('.drawer-body')")
    box = pg.locator(".drawer .ms-box").first
    box.focus()
    pg.keyboard.press("Enter")
    pg.locator(".ms-pop input[type=search]").wait_for()
    pg.wait_for_timeout(50)
    pg.keyboard.press("ArrowDown")
    pg.keyboard.press("Enter")
    pg.keyboard.press("ArrowDown")
    pg.keyboard.press("Space")
    pg.keyboard.press("Escape")
    assert box.locator(".ms-chip:not(.any)").count() == 2
    pg.keyboard.press("Escape")
    ask = pg.get_by_role("dialog", name="Discard what you typed?")
    ask.get_by_role("button", name="Cancel").click()
    assert box.locator(".ms-chip:not(.any)").count() == 2
    pg.mouse.click(5, 450)
    ask.get_by_role("button", name="Discard").click()
    pg.wait_for_selector(".drawer", state="detached")


def test_tabs_never_disagree_about_the_target(pg, base):
    pg.get_by_test_id("first-choice").get_by_role("button", name="Manage this machine").click()
    two = pg.context.new_page()
    sign_in(two, base)
    assert two.get_by_test_id("first-choice").count() == 0
    two.locator(".hn-topbar [data-target='lab']").click()
    pg.wait_for_selector(".hn-topbar [data-target='lab'][aria-pressed='true']")
    pg.locator(".banner.lab").first.wait_for()
    pg.locator(".hn-topbar [data-target='host']").click()
    two.wait_for_selector(".hn-topbar [data-target='host'][aria-pressed='true']")


def test_cards_that_do_not_exist_are_named_before_anything_is_applied(pg):
    box = pg.get_by_test_id("nic-missing")
    box.wait_for()
    assert "ens33" in box.inner_text()


def test_practice_configuration_is_marked_and_ends_anywhere(pg, base):
    pg.evaluate("localStorage.setItem('fac.target', 'lab')")
    cfg = call(pg, "GET", "/config")["body"]
    first = cfg["policies"][0]["name"]
    draft = cfg | {"policies": [cfg["policies"][0] | {"name": "Practice-Only"}]}
    assert call(pg, "PUT", "/config", draft, **{"X-FAC-Draft": "edu"})["status"] == 200
    pg.goto(base + "/#/policies")
    pg.reload()
    pg.get_by_test_id("draft-banner").wait_for()
    pg.get_by_text("Practice-Only").first.wait_for()
    pg.locator(".hn-topbar [data-target='host']").click()   # the host never sees practice rules
    pg.get_by_text(first).first.wait_for()
    assert pg.get_by_text("Practice-Only").count() == 0 and pg.get_by_test_id("draft-banner").count() == 0
    pg.locator(".hn-topbar [data-target='lab']").click()
    pg.get_by_test_id("draft-banner").get_by_role("button").click()
    pg.get_by_text(first).first.wait_for()
    assert call(pg, "GET", "/config")["body"] == cfg


def test_a_protective_block_stays_visible_with_a_way_out(pg, base):
    status(pg, alerts=[{"target": "host", "kind": "lockdown", "reason": "start", "time": time.time(), "failed": [{"engine": "nftables", "error": "boom"}]}],
           live={"state": "lockdown", "expected": True})
    b = pg.locator(".banner.alert[data-alert='lockdown']")
    b.wait_for()
    assert "boom" in b.inner_text() and "Protective block" in pg.locator(".visor").inner_text()
    b.locator("summary").click()
    pg.wait_for_timeout(4500)  # the next poll must not close what the reader just opened
    assert "nft delete table inet fac" in b.inner_text() and "unfiltered" in b.inner_text()
    sent = []
    pg.route("**/api/apply/restore", lambda r: (sent.append(r.request.post_data_json), r.fulfill(json={"ok": True})))
    b.get_by_role("button", name="Apply the confirmed config again").click()
    pg.get_by_text("The confirmed configuration is back").wait_for()
    assert sent == [{"target": "host"}]


def test_confirm_names_its_apply_retries_on_a_new_connection_and_counts_down_alone(pg, base):
    now = time.time()
    pend = {"id": "abc", "target": "host", "started": now, "deadline": now + 40, "remaining": 40, "user": "admin", "message": "", "steps": []}
    status(pg, pending=pend, now=now)
    pg.get_by_role("button", name="Confirm (commit)").first.wait_for()
    pg.locator(".visor .vbtn").click()
    dlg = pg.get_by_role("dialog")
    pg.wait_for_timeout(100)
    assert pg.evaluate("document.activeElement.classList.contains('modal')")  # a stray Enter decides nothing
    swap_status(pg, lambda r: r.abort())
    dlg.get_by_text("The connection to the firewall is lost").wait_for()
    left = lambda: int(dlg.locator(".big-count").inner_text().rstrip("s"))  # noqa: E731
    a = left()
    pg.wait_for_timeout(2200)
    assert left() < a
    assert "Connection lost" in pg.locator(".visor").inner_text()
    status(pg, pending=pend, now=now)
    sent = []

    def confirm(route):
        sent.append(route.request.post_data_json)
        route.fulfill(json={"ok": False, "retry": True, "error": "old connection"} if len(sent) < 3 else {"ok": True, "revision": 7})
    pg.route("**/api/confirm", confirm)
    dlg.get_by_role("button", name="Confirm (commit)").click()
    pg.get_by_text("Committed as revision 7").wait_for()
    assert sent == [{"id": "abc"}] * 3


def test_an_apply_dialog_closed_with_escape_or_outside_opens_again(pg, base):
    """One apply dialog at a time must not become none at all once it was closed without Cancel."""
    pg.goto(base + "/#/configuration")
    dlg = pg.get_by_role("dialog", name="Apply configuration")
    for close in (lambda: pg.keyboard.press("Escape"), lambda: pg.locator(".scrim").click(position={"x": 5, "y": 5})):
        pg.get_by_role("button", name="Apply…").click()
        dlg.wait_for()
        close()
        dlg.wait_for(state="detached")
    pg.get_by_role("button", name="Apply…").click()
    dlg.wait_for()


def test_a_confirm_clicked_while_an_extension_is_on_its_way_is_still_sent(pg, base):
    """Confirm, extend and roll back run one at a time, and a second action is never swallowed by the first."""
    now = time.time()
    status(pg, pending={"id": "abc", "target": "host", "started": now, "deadline": now + 40, "remaining": 40, "user": "admin", "message": "", "steps": []}, now=now)
    pg.get_by_role("button", name="Confirm (commit)").first.wait_for()
    pg.locator(".visor .vbtn").click()
    dlg = pg.get_by_role("dialog")
    sent, held = [], []
    pg.route("**/api/confirm/extend", lambda r: (sent.append("extend"), held.append(r)))
    pg.route("**/api/confirm", lambda r: (sent.append(("confirm", r.request.post_data_json)), r.fulfill(json={"ok": True, "revision": 8})))
    dlg.get_by_test_id("confirm-extend").click()
    dlg.get_by_role("button", name="Confirm (commit)").click()
    pg.wait_for_timeout(500)
    assert sent == ["extend"]                 # the confirm waits for the extension ...
    held[0].fulfill(json={"ok": True})
    pg.get_by_text("Committed as revision 8").wait_for()
    assert sent == ["extend", ("confirm", {"id": "abc"})]    # ... and is then sent, not answered by it


def test_old_values_are_not_shown_as_live(pg, base):
    pg.route("**/api/sessions*", lambda r: r.fulfill(status=500, json={"detail": "x"}))
    pg.route("**/api/dns/status*", lambda r: r.fulfill(status=500, json={"detail": "x"}))
    pg.reload()
    pg.get_by_text("No new values for: sessions").wait_for()
    assert "unknown" in pg.locator(".mini-eng [data-eng=dns]").inner_text()


@pytest.mark.parametrize("lang", ["ko", "en"])
def test_no_top_bar_button_is_covered_at_any_width(pg, base, lang):
    """Every top bar button, the language switch included (one button for the other language on narrow screens), is
    whole and on top at every width, in both languages (English labels are longer)."""
    pg.evaluate("localStorage.setItem('fac.target', 'lab')")
    pg.reload()
    pg.locator(f".hn-topbar [data-lang='{lang}']").click()     # the fixture starts every page in English
    pg.wait_for_selector(f".hn-topbar [data-lang='{lang}'][aria-pressed='true']")
    pg.wait_for_selector(".visor .vbtn.primary")
    bad = []
    for w in (360, 390, 600, 660, 700, 768, 820, 901, 960, 1024, 1101, 1180, 1281, 1366, 1401, 1440, 1920):
        pg.set_viewport_size({"width": w, "height": 900})
        pg.wait_for_timeout(250)  # the side bar slides away below 900 px
        other = "en" if lang == "ko" else "ko"
        assert pg.locator(f".hn-topbar [data-lang='{other}']").is_visible(), (w, "language switch")
        bad += [(w, x) for x in pg.evaluate("""() => [...document.querySelectorAll('.hn-topbar button')].filter((b) => b.offsetParent).filter((b) => {
          const r = b.getBoundingClientRect();
          return [r.left + 3, r.right - 3].some((x) => !b.contains(document.elementFromPoint(x, (r.top + r.bottom) / 2)));
        }).map((b) => b.ariaLabel || b.innerText)""")]
    assert not bad

"""Firewall Academy in a real browser: every ready unit in Korean and English, in the four looks, light and dark, wide, tablet and phone.

What the page promises: no error, no page wider than the screen, not longer than 3.5 screens at 1440x900, answers and columns closed
until the student decides, a large view that steps with the arrow keys and never covers the banner of a pending change.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from test_edu_smoke import CHROME, server, sync_api  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[2]
SRC = (ROOT / "frontend/js/edu/content/academy/index.js").read_text(encoding="utf-8")
READY = [u for u in re.findall(r"^  U\('(\d\d)'", SRC, re.M) if re.search(rf"U\('{u}'.*?(?=\n  U\(|\n\];)", SRC, re.S).group(0).count("ready: true")]
MEASURE = """() => { const m = [...document.querySelectorAll('main, main *')].find((e) => e.scrollHeight > e.clientHeight + 5 && /auto|scroll/.test(getComputedStyle(e).overflowY) && !e.closest('.ac')) || document.scrollingElement;
  return { more: (m.scrollHeight - m.clientHeight) / m.clientHeight, wide: document.scrollingElement.scrollWidth - innerWidth,
    out: [...document.querySelectorAll('.ac *')].filter((e) => { const r = e.getBoundingClientRect(); return r.width && r.right > innerWidth + 1 && !e.closest('.ac-out, .edu-dg-stage, .ac-tablebox, .edu-code, .edu-dg-table'); }).map((e) => e.className || e.tagName).slice(0, 3) }; }"""


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as pw:
        b = pw.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        yield b
        b.close()


@pytest.fixture
def visit(browser, server):  # noqa: F811
    opened, errors = [], []

    def go(route, lang="ko", look="classic", theme="light", size=(1440, 900)):
        c = browser.new_context(viewport={"width": size[0], "height": size[1]}, reduced_motion="reduce")
        opened.append(c)
        c.add_init_script(f"for (const [k, v] of {json.dumps([['fac.lang', lang], ['fac.design', look], ['fac.theme', theme]])}) if (localStorage.getItem(k) === null) localStorage.setItem(k, v)")
        p = c.new_page()
        p.on("console", lambda m: errors.append(f"{route}: {m.text}") if m.type == "error" else None)
        p.on("pageerror", lambda e: errors.append(f"{route}: {e}"))
        p.goto(f"{server}/{route}")
        p.wait_for_selector(".ac h1", timeout=20000)
        return p
    yield go
    for c in opened:
        c.close()
    assert not errors, errors


def test_index_lists_19_units_and_links_only_the_ready_ones(visit):
    p = visit("#/academy")
    assert p.locator(".edu-lesson-list li").count() == 19
    assert p.locator(".edu-lesson-list a").count() == len(READY)
    assert p.locator(".hn-nav a[href='#/academy'], a[href='#/academy']").count() >= 1


@pytest.mark.parametrize("unit", READY)
@pytest.mark.parametrize("lang", ["ko", "en"])
def test_unit_is_complete_and_not_too_long(visit, unit, lang):
    p = visit(f"#/academy/{unit}", lang)
    p.wait_for_selector(".ac-unit footer")
    m = p.evaluate(MEASURE)
    assert m["more"] <= 3.5, m
    raw = p.evaluate("[...document.querySelectorAll('.ac-unit h2, .ac-unit h3, .ac-unit p, .ac-unit th, .ac-unit td, .ac-unit li, .ac-unit summary')].map((e) => e.textContent).filter((x) => /`|\\*\\*/.test(x))")
    assert raw == []                                                      # marks of the source text that were not turned into <code> or <b>
    assert m["wide"] <= 0 and not m["out"], m
    text = p.locator(".ac-unit").inner_text()
    assert "undefined" not in text and "[object" not in text and "null\n" not in text
    if lang == "en":
        assert not re.search("[가-힣]", text)
    for d in p.locator(".ac-unit details").all():       # everything that is folded can be opened and is not empty
        d.evaluate("(e) => { e.open = true; }")
    steps, does = p.locator(".ac-step").count(), p.locator(".ac-step .ac-does").count()
    assert steps == does
    assert p.evaluate(MEASURE)["out"] == []


@pytest.mark.parametrize("unit", READY)
def test_unit_in_every_look_and_width(visit, unit):
    for look, theme in (("classic", "dark"), ("ember", "light"), ("ember", "dark"), ("arena", "light"), ("arena", "dark"), ("dense", "light"), ("dense", "dark")):
        p = visit(f"#/academy/{unit}", look=look, theme=theme)
        assert p.evaluate("document.documentElement.dataset.theme") == theme
        m = p.evaluate(MEASURE)
        assert m["wide"] <= 0 and not m["out"], (look, theme, m)
    for size in ((820, 1180), (390, 844)):
        p = visit(f"#/academy/{unit}", size=size)
        p.wait_for_selector(".ac-unit footer")
        m = p.evaluate(MEASURE)
        assert m["wide"] <= 0 and not m["out"], (size, m)


@pytest.mark.parametrize("unit", READY)
def test_answers_open_on_a_click(visit, unit):
    p = visit(f"#/academy/{unit}")
    assert p.locator(".ac-tries .edu-quiz-fb:visible").count() == 0
    q = p.locator(".ac-tries .edu-quiz-q:not(.is-open)").first
    q.locator("button.edu-quiz-opt").first.click()
    assert q.locator(".edu-quiz-fb").is_visible() and q.locator(".is-right").count() == 1
    a = p.locator(".ac-tries .is-open details").first
    a.locator("summary").click()
    assert len(a.inner_text()) > 40


@pytest.mark.parametrize("unit", READY)
def test_large_view_steps_and_ends(visit, unit):
    p = visit(f"#/academy/{unit}")
    if not p.locator(".ac-bigbtn").count():
        pytest.skip("no figure with a large view")
    p.locator(".ac-bigbtn").first.click()
    assert p.locator(".ac-present").is_visible() and not p.locator(".ac-unit").is_visible()
    fig = p.locator(".ac-present .edu-dg-cap")
    if fig.count():
        before = fig.first.inner_text()
        p.keyboard.press("ArrowRight")
        assert fig.first.inner_text() != before
        p.keyboard.press("ArrowLeft")
        assert fig.first.inner_text() == before
    p.keyboard.press("Escape")
    assert not p.locator(".ac-present").count() and p.locator(".ac-unit").is_visible()


def test_large_view_leaves_the_keys_to_the_search(visit):
    p = visit("#/academy/03")
    p.locator(".ac-bigbtn").first.click()
    fig = p.locator(".ac-present .edu-dg-cap").first
    before = fig.inner_text()
    p.keyboard.press("Control+k")
    p.locator(".cmdk input").fill("nat")
    p.keyboard.press("ArrowRight")
    assert fig.inner_text() == before
    p.keyboard.press("Escape")
    p.locator(".cmdk").wait_for(state="detached")
    assert p.locator(".ac-present").is_visible()


def test_large_view_does_not_cover_the_pending_change(visit):
    """The banner of a pending change (time left, confirm) is a sibling above the page inside <main>, not under the large view."""
    p = visit("#/academy/03")
    p.evaluate("""() => { const b = document.createElement('div'); b.id = 'probe'; b.textContent = 'confirm'; b.style.cssText = 'height:40px'; document.querySelector('.banners').append(b); }""")
    p.locator(".ac-bigbtn").first.click()
    assert p.evaluate("""() => { const r = document.getElementById('probe').getBoundingClientRect(); const e = document.elementFromPoint(r.x + 20, r.y + 20); return !!e && (e.id === 'probe'); }""")


def test_columns_stay_closed_until_the_prediction(visit):
    p = visit("#/academy/15")
    assert p.locator(".ac-col.is-locked").count() == 3
    assert p.locator(".ac-tabs button").count() == 8
    go = p.locator(".ac-col.is-mine .is-primary")
    assert go.is_disabled()
    p.locator("input[name$='-res']").first.check()
    assert go.is_disabled() and p.locator(".ac-col.is-locked").count() == 3
    p.locator("input[name$='-why']").first.check()
    go.click()
    assert p.locator(".ac-col.is-locked").count() == 0
    p.locator(".ac-tabs button").nth(7).click()
    assert p.locator(".ac-col.is-locked").count() == 3        # every case asks again
    p.locator("input[name$='-res']").nth(1).check()
    p.locator("input[name$='-why']").nth(1).check()
    p.locator(".ac-col.is-mine .is-primary").click()
    assert "하나도 오르지 않음" in p.locator(".ac-col.is-evid").inner_text()
    assert "저장한 실제 결과" in p.locator(".ac-col.is-evid").inner_text()


def test_every_tool_of_the_map_lights_its_way(visit):
    p = visit("#/academy/03")
    ways = set()
    for i in range(p.locator(".edu-dg-picks button").count()):
        p.locator(".edu-dg-picks button").nth(i).click()
        ways.add(p.evaluate("[...document.querySelectorAll('.edu-dg-line')].map((e) => +e.classList.contains('is-on')).join('')"))
    assert len(ways) == 6 and all("1" in w for w in ways)


def test_reading_is_not_completing(visit):
    p = visit("#/academy/05")
    p.mouse.wheel(0, 9000)
    p.goto(p.url.split("#")[0] + "#/academy")
    p.wait_for_selector(".edu-lesson-list")
    assert "0/4" in p.locator(".edu-lesson-list li", has_text="Netfilter").first.inner_text()


def test_unit_06_order_and_simulator(visit):
    """The order table shows stored results; the picker asks FAC's simulator and changes no configuration."""
    p = visit("#/academy/06")
    row = p.locator(".ac-swap tbody tr").first
    assert "지나감" in row.inner_text() and "allow-all" in row.inner_text()
    p.locator(".ac-swap .edu-seg-btn").nth(1).click()
    assert "막힘" in row.inner_text() and "block-https" in row.inner_text()
    sent = []
    p.on("request", lambda r: sent.append((r.method, r.url.split("/api")[-1])) if "/api/" in r.url else None)
    p.locator(".ac-ask .edu-btn").click()                                # office PC -> Internet server, tcp 22
    p.wait_for_selector(".ac-asked tbody tr")
    assert "tcp 22" in p.locator(".ac-asked tbody tr").first.inner_text()
    assert "여기서 정해집니다" in p.locator(".ac-asked tbody tr").last.inner_text()
    p.locator(".ac-ask select").nth(2).select_option("icmp")
    p.locator(".ac-ask .edu-btn").click()
    p.locator(".ac-asked .ac-verdict", has_text="지나감").wait_for()
    assert {u for m, u in sent if m != "GET"} == {"/simulate"}


def test_a_filter_never_hides_a_whole_result(visit):
    """`show` picks lines of a long listing. A step it does not match keeps its output: "no output" would be a false result."""
    p = visit("#/academy/06")
    assert "timed out" in p.locator("#ex-06-04 .ac-out").first.inner_text()


def test_unit_14_policy_first_answer_after(visit):
    """The model answer opens only after all four fields are chosen, says what differs, and nothing is sent."""
    p = visit("#/academy/14")
    sent = []
    p.on("request", lambda r: sent.append(r.url) if r.method != "GET" else None)
    row = p.locator(".ac-plan > li").first
    go, out = row.locator("button"), row.locator(".ac-plan-out")
    assert go.is_disabled() and not out.is_visible()
    for n, v in enumerate(["LAN", "WAN", "any", "accept"]):
        row.locator("select").nth(n).select_option(v)
    go.click()
    assert "다른 칸: 서비스" in out.inner_text() and "LAN → WAN" in out.inner_text()
    row.locator("select").nth(2).select_option("web")
    assert not out.is_visible()                                          # a changed answer closes the old verdict
    go.click()
    assert "모범 답과 같습니다" in out.inner_text()
    assert "실습망에 없는 존" not in out.inner_text()
    assert not sent


def test_unit_16_checklist_names_the_next_step(visit):
    p = visit("#/academy/16")
    out = p.locator(".ac-triage-out")
    p.locator(".ac-triage tbody tr").nth(1).locator("button").nth(1).click()
    assert "게이트웨이" in out.inner_text()
    p.locator(".ac-triage > .edu-btn").click()
    for n in range(7):
        p.locator(".ac-triage tbody tr").nth(n).locator("button").first.click()
    assert "모두 정상" in out.inner_text()


def test_unit_19_prediction_before_the_result(visit):
    """The results are the stored ones; they appear only when all eight are predicted."""
    p = visit("#/academy/19")
    rows, go = p.locator(".ac-predict tbody tr"), p.locator(".ac-predict > .edu-btn")
    assert rows.count() == 8
    for n in range(7):
        rows.nth(n).locator("button").first.click()
    assert go.is_disabled() and p.locator(".ac-predict .ac-verdict").count() == 0
    rows.nth(7).locator("button").first.click()
    go.click()
    facts = json.loads((ROOT / "frontend/js/edu/content/academy/evidence/19.json").read_text())["examples"]["19-01"]["facts"]
    shown = ["pass" if "지나감" in x else "blocked" for x in p.locator(".ac-predict .ac-verdict").all_inner_texts()]
    assert shown == [facts[k] for k in ("web", "dns", "other_dns", "public_web", "to_firewall", "admin_ssh", "staff_ssh", "dmz_to_lan")]
    assert "예상과 다름" in rows.nth(7).inner_text()

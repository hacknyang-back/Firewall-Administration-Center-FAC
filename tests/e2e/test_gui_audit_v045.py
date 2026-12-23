"""The screens act on exactly what they show (weaknesses of the security audit of 2026-12-23, fixed in v0.4.5).

Uses the server and the login of test_gui_session.py. Nothing is applied; what only a long run or an attack would
produce (alerts, blocks, an AI proposal) is answered by the test.
"""
from __future__ import annotations

import time

from test_gui_session import base, browser, call, pg  # noqa: F401  (fixtures)

LONG, SHORT = "2001:0db8:0000:0000:0000:0000:0000:0005", "2001:db8::5"


def test_an_open_dialog_does_not_outlive_the_login(pg, base):  # noqa: F811
    """A drawer can show what the next person at this screen must not see."""
    pg.goto(base + "/#/policies")
    pg.get_by_role("button", name="Add policy").first.click()
    pg.wait_for_selector(".drawer")
    pg.route("**/api/**", lambda r: r.fulfill(status=401, json={"detail": "login required"}))   # the login ended elsewhere
    pg.wait_for_selector("#login-pass", timeout=20000)
    assert pg.locator(".drawer, .modal, .scrim").count() == 0
    pg.unroute_all(behavior="ignoreErrors")


def test_an_open_form_closes_when_the_configuration_behind_it_changes(pg, base):  # noqa: F811
    """A form filled from the administrator's configuration must not be saved into the practice draft."""
    pg.evaluate("localStorage.setItem('fac.target', 'lab')")
    pg.goto(base + "/#/policies")
    pg.reload()
    pg.get_by_role("button", name="Add policy").first.click()
    pg.wait_for_selector(".drawer")
    cfg = call(pg, "GET", "/config")["body"]
    assert call(pg, "PUT", "/config", cfg, **{"X-FAC-Draft": "edu"})["status"] == 200   # a lab starts in another tab
    pg.wait_for_function("() => !document.querySelector('.drawer')", timeout=20000)
    pg.get_by_test_id("draft-banner").get_by_role("button").click()


def test_only_the_picked_rule_of_an_application_is_removed(pg, base):  # noqa: F811
    rules = [{"app": "youtube", "action": "block", "src_zone": "LAN", "comment": "one"}, {"app": "netflix", "action": "monitor"},
             {"app": "youtube", "action": "allow", "src_zone": "DMZ", "comment": "two"}]
    assert call(pg, "PUT", "/security/apps/rules", {"enabled": True, "rules": rules})["status"] == 200
    pg.goto(base + "/#/appctrl?tab=control")
    rows = pg.locator("[aria-label='Edit'], [title='Edit']")
    rows.nth(2).wait_for()
    rows.nth(2).click()
    pg.locator(".drawer").get_by_role("button", name="Remove rule").click()
    pg.wait_for_function("() => !document.querySelector('.drawer')")
    left = call(pg, "GET", "/config")["body"]["app_control"]["rules"]
    assert [(r["app"], r["comment"]) for r in left] == [("youtube", "one"), ("netflix", "")]


def test_saving_the_dns_form_keeps_a_list_imported_meanwhile(pg, base):  # noqa: F811
    pg.goto(base + "/#/dns?tab=policy")
    save = pg.get_by_role("button", name="Save").first
    save.wait_for()
    r = call(pg, "POST", "/dns/lists", {"name": "meanwhile", "category": "ads", "content": "ads.example.org\n"})
    assert r["status"] == 200, r
    save.click()
    pg.locator(".toast").first.wait_for()
    assert call(pg, "GET", "/config")["body"]["dns_filter"]["lists"] == ["meanwhile"]


def _threats(pg, base, active, query=""):  # noqa: F811
    now = time.time()
    rows = [{"id": i + 1, "ts": now - 60 - i, "target": "host", "kind": "alert", "severity": 1 if i == 0 else 3, "src": SHORT if i == 0 else "198.51.100.9",
             "dst": "192.168.10.10", "sport": 4000, "dport": 80, "proto": "tcp", "sid": 9000001, "signature": f"alert {i}", "category": "x", "action": "allowed",
             "app": None, "data": {}} for i in range(3)]
    pg.route("**/api/security/alerts?*", lambda r: r.fulfill(json={"alerts": rows, "last_id": 3, "missed": 7000}))
    pg.route("**/api/analytics/event-buckets*", lambda r: r.fulfill(json={"buckets": [
        {"i": 3, "kind": "alert", "severity": 3, "n": 7002}, {"i": 5, "kind": "alert", "severity": 1, "n": 1}]}))
    pg.route("**/api/security/blocks?*", lambda r: r.fulfill(json={"target": "host", "active": active, "kernel_only": [], "history": [], "counters": {}}))
    pg.goto(base + "/#/threats" + query)
    pg.locator(".kpi", has_text="IDS alerts").wait_for()


def test_the_threat_centre_counts_everything_and_says_what_its_list_leaves_out(pg, base):  # noqa: F811
    _threats(pg, base, [])
    pg.wait_for_function("() => [...document.querySelectorAll('.kpi')].some((k) => k.innerText.includes('7,003'))")
    pg.get_by_text("7,000 less severe ones are left out").wait_for()


def test_an_ipv6_address_is_found_in_any_spelling(pg, base):  # noqa: F811
    _threats(pg, base, [{"ip": SHORT, "set": "fac_block6", "reason": "rule", "source": "auto", "since": time.time(), "expires": None, "in_kernel": True}], f"?ip={LONG}")
    pg.get_by_text("alert 0").first.wait_for()
    assert pg.get_by_text("alert 1").count() == 0
    pg.get_by_text("alert 0").first.click()
    pg.locator(".drawer").get_by_role("button", name=f"Unblock {SHORT}").wait_for()


def test_a_cut_pair_is_shown_as_a_pair_and_released_alone(pg, base):  # noqa: F811
    pair = {"ip": "203.0.113.66", "set": "fac_cut4", "reason": "rule-metadata", "source": "auto", "since": time.time(), "expires": None, "in_kernel": True}
    _threats(pg, base, [pair | {"client": "192.168.10.10"}, pair | {"client": "192.168.10.11"}])
    row = pg.locator(".qrow", has_text="192.168.10.11 ↔ 203.0.113.66")
    row.wait_for()
    asked = []
    pg.route("**/api/security/blocks/**", lambda r: (asked.append(r.request.url), r.fulfill(json={"ok": True, "removed": []})))
    row.locator("button").click()
    pg.locator(".toast").first.wait_for()
    assert len(asked) == 1 and "set=fac_cut4" in asked[0] and "client=192.168.10.11" in asked[0]


def test_approving_names_the_proposal_on_the_screen_and_shows_its_warnings(pg, base):  # noqa: F811
    now = time.time()
    prop = {"id": 1, "key": "abc123", "tool": "apply_policy", "state": "pending", "change": {}, "reason": "r", "evidence": [], "expected_impact": "",
            "validation": {"ok": True, "warnings": ["policy 5 opens LAN to everyone"]}, "availability": None, "response": None, "note": "", "deadline": None}
    sess = {"id": "s", "experiment": "e", "provider": "claude", "provider_version": "1", "model": "m", "status": "active", "experiment_status": "running",
            "owner": "ai", "connection": "connected", "activity": "idle", "error": None, "started": now, "ended": None,
            "budget": {"minutes": 5, "tool_calls": 5, "turns": 12}, "baseline": {"available": True}, "proposals": [prop], "rounds": [],
            "metrics": {"turns": 1, "tool_calls": 1, "refused": 0, "agent_ms": 1, "input_tokens": 1, "output_tokens": 1, "cost_usd": None}}
    pg.route("**/api/agent/state*", lambda r: r.fulfill(json={"mode": "ai", "now": now, "session": sess, "events": [], "login_required": False, "providers": [],
                                                              "recovery": {"configuration_changed": False, "open_changes": []}}))
    sent = []
    pg.route("**/api/agent/proposals/**", lambda r: (sent.append(r.request.post_data_json), r.fulfill(status=409, json={"detail": {"code": "changed"}})))
    pg.goto(base + "/#/boarding")
    pg.locator(".ab-warn", has_text="policy 5 opens LAN to everyone").wait_for()
    pg.locator(".ab-prop .btn.primary").first.click()
    for _ in range(50):
        if sent:
            break
        pg.wait_for_timeout(100)
    assert sent and sent[0]["approve"] is True and sent[0]["key"] == "abc123"

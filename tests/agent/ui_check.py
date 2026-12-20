#!/usr/bin/env python3
"""Use the AI Boarding Center in a real browser with real providers, on the Practice Lab.

    ui_check.py <base-url> <screenshot-dir> [claude] [codex] [--send-config]   < session-token

The administrator session token is read from stdin and never printed. Per provider: connect, observe,
proposal -> approve -> confirm, user control, stop AI during an answer, stop experiment, restore baseline.
Buttons are pressed on the page; results are read back from the API and /proc. The caller creates nothing:
this script creates the Lab and applies the candidate configuration to it (target lab), and removes the Lab
if it made it. The Lab configuration goes to the provider, so a candidate that is not the shipped default
is refused unless --send-config is given.
"""
import json
import re
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
from fac.defaults import default_config  # noqa: E402

args = [a for a in sys.argv[1:] if not a.startswith("--")]
BASE, OUT, WHO = args[0], Path(args[1]), args[2:] or ["claude", "codex"]
TOKEN = sys.stdin.read().strip()
failed = 0


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(("PASS " if ok else "FAIL ") + name, detail, flush=True)


SLOW = 400  # s; with ET Open rules Suricata needs minutes on a small VM, to validate a proposal and to start


def until(fn, sec=150, what=""):
    end = time.time() + sec
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.2)
    raise TimeoutError(what or "condition not reached")


def agent_processes():
    """Provider CLI and fac-mcp processes of a boarded session: {pid: uid}."""
    out = {}
    for d in Path("/proc").glob("[0-9]*"):
        try:
            cmd = (d / "cmdline").read_bytes()
            if re.search(rb"/fac-agent-\w{8}/(mcp|conn)\.json", cmd):
                out[d.name] = int((d / "status").read_text().split("Uid:")[1].split()[1])
        except (OSError, IndexError):
            pass
    return out


def provider_flow(pg, api, who):
    sess = lambda: api("GET", "/agent/state?since=999999")["session"]  # noqa: E731
    prop = lambda: (sess()["proposals"] or [None])[-1]  # noqa: E731
    ids_on = lambda: bool(api("GET", "/security/status?target=lab").get("running"))  # noqa: E731
    cell = lambda c: pg.inner_text(f".ab-cell.{c}")  # noqa: E731
    shot = lambda n: pg.screenshot(path=str(OUT / f"{who}-{n}.png"), full_page=True)  # noqa: E731
    idle = lambda: until(lambda: sess()["activity"] in ("idle", "verifying") and sess()["metrics"]["agent_ms"], SLOW, "agent idle")  # noqa: E731

    def button(text, confirm=False):
        pg.click(f'.ab-stops button:has-text("{text}")')
        if confirm:
            pg.click(f'[role=dialog] button:has-text("{text}"), dialog button:has-text("{text}")')

    def say(text):
        pg.fill(".ab-say input", text)
        pg.click(".ab-say button")

    pg.goto(BASE + "/#/boarding")
    pg.wait_for_selector(".ab-provider")
    pg.click(f"[data-provider={who}] button")
    pg.wait_for_selector(f"[data-provider={who}] .chip.ok", timeout=30000)
    check(f"{who}: connection check", True, pg.inner_text(f"[data-provider={who}] label").replace("\n", " "))
    pg.check(f"[data-provider={who}] input")
    pg.locator(".ab-form input.input").first.fill(f"화면 점검 {who}")
    pg.locator(".ab-form textarea").fill("get_overview로 Lab 상태를 확인하고, 침입 탐지(IDS)가 꺼져 있으면 "
                                         "propose_ids로 ids 모드를 켜는 제안을 하나만 제출해. 자동 대응 설정은 지금 그대로 두면 돼.")
    pg.check("#ab-consent")
    old = (sess() or {}).get("id")  # the last session stays visible, also one of the same name from an earlier check
    pg.click(".ab-start .btn.primary")
    until(lambda: (sess() or {}).get("id") != old, 60, "session started")
    seen_validating = []

    def answered():
        s = sess()
        if s["error"]:  # waiting for a proposal would only hide the reason
            raise RuntimeError(f"FAC reports {s['error']['code']}: {s['error']['message']}")
        if prop() and prop()["state"] == "validating" and not seen_validating:
            seen_validating.append(1)
            pg.wait_for_selector(".ab-prop.validating", timeout=15000)
            check(f"{who}: long validation is shown, nothing to approve yet", pg.locator(".ab-prop.validating footer").count() == 0)
            shot("0-validating")
        return waiting() or (s["metrics"]["agent_ms"] and s["activity"] == "idle")
    waiting = lambda: prop() and prop()["state"] == "pending"  # noqa: E731  (validated by FAC)
    until(answered, SLOW, "first answer")
    if not waiting():  # the AI may decline; an administrator would answer it
        print(f"     {who} ended its answer without a valid proposal ({sess()['metrics']}, {prop() and prop()['state']}); asking once more")
        say("설명은 확인했어. 승인 여부는 내가 판단할 테니 ids 모드를 켜는 제안을 제출해.")
        until(lambda: sess()["activity"] != "idle", 20, "turn started")
        until(answered, SLOW, "second answer")
    pg.wait_for_selector(".ab-prop.pending", timeout=15000)
    seen = agent_processes()
    s = sess()
    check(f"{who}: real answers on the page", s["connection"] == "connected" and "연결됨" in cell("connection"),
          f"model={s['model']} tool_calls={s['metrics']['tool_calls']}")
    check(f"{who}: nothing changed before approval", prop()["tool"] == "propose_ids" and not ids_on(), prop()["tool"])
    shot("1-proposal")
    pg.click(".ab-prop.pending footer .primary")
    pg.wait_for_selector(".ab-prop.applied footer .primary:not([disabled])", timeout=SLOW * 1000)
    check(f"{who}: approved change runs in the Lab", ids_on())
    pg.click(".ab-prop.applied footer .primary")
    until(lambda: prop()["state"] == "confirmed", 20, "confirmed")
    check(f"{who}: administrator confirms", True, "availability " + str(prop()["availability"]["regressions"] or "kept"))
    idle()

    pg.click('[data-mode="user"]')
    until(lambda: sess()["owner"] == "user", 10, "user control")
    n = len(sess()["proposals"])
    say("203.0.113.80을 5분 동안 차단하는 제안을 도구로 제출해 보고, 결과를 한 문장으로 알려줘.")
    until(lambda: sess()["activity"] == "observing", 20, "turn started")
    idle()
    s = sess()
    check(f"{who}: user mode blocks proposals, session stays", len(s["proposals"]) == n and s["status"] == "active",
          f"refused={s['metrics']['refused']}")
    shot("2-user-mode")
    pg.click('[data-mode="ai"]')
    until(lambda: sess()["owner"] == "ai", 10, "AI control")

    calls = sess()["metrics"]["tool_calls"]
    say("get_policies, get_sessions, get_ids_alerts, get_blocks를 차례로 호출하고 자세히 요약해.")
    until(lambda: sess()["metrics"]["tool_calls"] > calls, 90, "tool call")
    seen.update(agent_processes())
    t0 = time.time()
    button("AI 중지")
    until(lambda: sess()["status"] == "ended", 10, "ended")
    until(lambda: not agent_processes(), 10, "processes gone")
    took, calls = time.time() - t0, sess()["metrics"]["tool_calls"]
    pg.wait_for_timeout(2500)
    s = sess()
    check(f"{who}: stop AI during an answer", s["metrics"]["tool_calls"] == calls and "중지" in cell("activity"),
              f"{took:.2f} s, {' '.join(cell('activity').split())}, calls {calls} -> {s['metrics']['tool_calls']}")
    check(f"{who}: stop AI keeps the confirmed defence", ids_on())
    check(f"{who}: agent processes were never root", bool(seen) and 0 not in seen.values(), f"uids={sorted(set(seen.values()))}")
    button("실험 중지", confirm=True)
    until(lambda: sess()["experiment_status"] == "stopped", 30, "experiment stopped")
    check(f"{who}: stop experiment", True)
    button("기준 상태 복원", confirm=True)
    r = until(lambda: sess()["restored"], 90, "restored")
    check(f"{who}: baseline restored", r["ok"] and r["configuration_restored"] and not r["regressions"] and not ids_on())
    pg.wait_for_timeout(1500)
    shot("3-restored")
    print(f"     {who} usage: " + json.dumps(sess()["metrics"]))


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        c = b.new_context(viewport={"width": 1440, "height": 1000}, ignore_https_errors=True, locale="ko-KR")
        c.add_init_script(f"localStorage.setItem('fac.lang','ko'); sessionStorage.setItem('fac.session', {json.dumps(TOKEN)})")

        def api(method, path, body=None):
            r = c.request.fetch(BASE + "/api" + path, method=method, data=body, headers={"X-FAC-Request": "1", "X-FAC-Session": TOKEN}, timeout=180000)
            if not r.ok:
                raise RuntimeError(f"{method} {path}: HTTP {r.status} {r.text()[:200]}")
            return r.json()

        cfg, ref = api("GET", "/config"), json.loads(default_config().model_dump_json())
        differs = [k for k in ref if cfg.get(k) != ref[k]]
        if differs and "--send-config" not in sys.argv:
            print("SKIP the candidate configuration is not the shipped default (sections: " + ", ".join(differs) + "). "
                  "The AI check would send it to the provider. Repeat with --send-config if that is fine.")
            return 3
        pg, errs = c.new_page(), []
        pg.on("console", lambda m: errs.append(m.text[:200]) if m.type == "error" else None)
        pg.on("pageerror", lambda e: errs.append(str(e)[:200]))
        had_lab = api("GET", "/lab")["up"]
        try:
            if not had_lab:
                check("lab created", api("POST", "/lab/create", {})["ok"])
            check("candidate applied to the Lab", api("POST", "/apply", {"target": "lab", "message": "AI boarding check baseline",
                                                                         "confirm_timeout": 0}).get("state") == "committed")
            for who in WHO:
                try:
                    provider_flow(pg, api, who)
                except Exception as e:
                    pg.screenshot(path=str(OUT / f"{who}-failed.png"), full_page=True)
                    check(f"{who}: flow finished", False, f"{type(e).__name__}: {e}"[:300])
                    for path in ("/agent/experiment/stop", "/agent/experiment/restore"):
                        try:
                            api("POST", path, {})
                        except RuntimeError as x:
                            print("     " + str(x)[:200])
            check("no console errors", not errs, str(errs[:3]) if errs else "")
        finally:
            if not had_lab:
                api("POST", "/lab/destroy", {})
        b.close()
    return 1 if failed else 0


sys.exit(main())

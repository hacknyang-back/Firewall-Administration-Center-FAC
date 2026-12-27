"""docs/RULES.md, the short form for every run of the tests: stories that once broke a rule, made-up stories (the same ones every
time), and safeguards taken out one by one to see whether the player notices.

The long form before a release: FAC_RUN=tests/rule_model.py tests/agent/run_rootless.sh --minutes 50 --out broken"""
from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import rule_model  # noqa: E402
from rule_model import machine, replay, settings_for, shorten  # noqa: E402

from fac.engine import ids, live  # noqa: E402
from fac.engine.apply import ApplyManager, NftApplier  # noqa: E402

pytestmark = pytest.mark.skipif(not rule_model.isolated(), reason="only in an isolated namespace (tests/agent/run_rootless.sh)")
STORIES = sorted((Path(rule_model.__file__).parent / "stories").glob("*.json"))


@pytest.fixture(autouse=True)
def quiet():
    logging.disable(logging.CRITICAL)
    yield
    logging.disable(logging.NOTSET)


@pytest.fixture(scope="module", autouse=True)
def machine_goes_away():
    yield
    if m := rule_model.Machine.one:         # the tests after this one build their own ens33
        m.away()


@pytest.mark.parametrize("file", STORIES, ids=lambda f: f.stem)
def test_a_story_that_broke_a_rule_once_does_not_any_more(file):
    assert replay(json.loads(file.read_text())["story"]) == ""


def test_made_up_stories():
    """The same ones on every run. FAC_MODEL_EXAMPLES: how many."""
    from hypothesis import Phase, seed
    from hypothesis.stateful import run_state_machine_as_test
    rule_model.COUNTS.clear()
    run_state_machine_as_test(seed(4)(machine()), settings=settings_for(int(os.environ.get("FAC_MODEL_EXAMPLES", 12)), 10, phases=[Phase.generate], print_blob=False))
    went = rule_model.COUNTS            # they get somewhere
    assert all(went.get(k) for k in ("apply ok", "apply failed", "died", "restart", "blocked by an alert", "kernel other")), went


CONFIRMED = [["edit", 0], ["apply", False, []]]


# ---- with a safeguard taken out the player finds the story
def test_without_the_comparison_with_the_kernel(monkeypatch):
    monkeypatch.setattr(live, "shape", lambda text: "")
    assert "the screen says" in replay([*CONFIRMED, ["world", "rule"]])


def test_without_the_marker_on_the_disk(monkeypatch):
    monkeypatch.setattr(ApplyManager, "_write_marker", lambda *a: None)
    monkeypatch.setattr(live, "shape", lambda text: "")          # the start would notice the difference by itself, too,
    monkeypatch.setattr(rule_model.Aux, "drifted", lambda *a: False)     # and so it would by the other engine
    assert replay([*CONFIRMED, ["edit", 1], ["apply", True, []], ["restart", []]]) != ""


def test_without_the_lockdown(monkeypatch):
    monkeypatch.setattr(ApplyManager, "lockdown", lambda *a: {"ok": True, "error": None})
    monkeypatch.setattr(NftApplier, "restore", lambda *a: {"ok": False, "error": "injected"})
    assert "stopped the traffic" in replay([*CONFIRMED, ["edit", 1], ["apply", True, []], ["rollback", []]])


def test_without_the_rollback_of_a_failed_apply(monkeypatch):
    monkeypatch.setattr(ApplyManager, "_restore_all", lambda *a: [])
    broke = [replay([*CONFIRMED, ["edit", 1], ["apply", True, [[n, "fail"]]]]) for n in range(12, 30)]
    assert any("nothing is said" in b for b in broke)


def test_without_the_armed_timer(monkeypatch):
    monkeypatch.setattr(ApplyManager, "_arm", lambda self, p, s: setattr(p, "timer", rule_model.Timer(s, None)))
    assert "no rollback is armed" in replay([*CONFIRMED, ["edit", 1], ["apply", True, []]])


def test_without_the_check_before_a_confirm(monkeypatch):
    real = ApplyManager.live
    monkeypatch.setattr(ApplyManager, "live", lambda self, t: {"state": "loaded", "error": None} if sys._getframe(1).f_code.co_name == "confirm" else real(self, t))
    assert "while the kernel held other" in replay([*CONFIRMED, ["edit", 1], ["apply", True, []], ["world", "rule"], ["confirm", []]])


def test_without_the_blocks_in_the_transaction(monkeypatch):
    monkeypatch.setattr(ids.EveMonitor, "block_script", lambda *a: "")
    assert "right after a ruleset was loaded" in replay([*CONFIRMED, ["block", 0, []], ["edit", 1], ["apply", False, []]])


def test_without_evidence(monkeypatch):
    monkeypatch.setattr(ids, "decide_block", lambda alert, *a, **k: {"ip": alert["src"], "set": "fac_block4", "conn": None, "reason": "x", "timeout": 60, "app": None})
    assert "never saw a connection" in replay([*CONFIRMED, ["alert", 0, False, []]])
    assert "must never be blocked" in replay([*CONFIRMED, ["alert", 6, True, []]])


def test_a_long_story_is_shortened_to_what_breaks_the_rule(monkeypatch):
    monkeypatch.setattr(live, "shape", lambda text: "")
    story, broke = shorten([["block", 1, []], *CONFIRMED, ["restart", [[40, "clock+"]]], ["world", "rule"], ["unblock", 1, []]])
    assert "the screen says" in broke and len(story) == 3

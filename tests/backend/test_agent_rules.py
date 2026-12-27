"""docs/RULES.md, the rules about the AI on board, tried in made-up orders: it changes nothing outside of the Lab, nothing without an
approval, nothing but what was approved, and nothing after a stop. The kernel is replaced by a recorder; sessions, proposals,
approvals, stops and the apply manager are the real ones."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
from pathlib import Path

import pytest
from hypothesis import HealthCheck, Phase, seed, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, precondition, rule, run_state_machine_as_test

from fac.agent import session, tools
from fac.agent.providers import AgentError, AgentUser
from fac.app import create_app
from fac.engine import ids, runner
from fac.models import FacConfig

WHY = {"reason": "a reason that is long enough", "evidence": ["seen"], "expected_impact": "one client"}
CALLS = {
    "block": ("propose_block_address", lambda n: {**WHY, "ip": f"203.0.113.{80 + n}", "minutes": 5}),
    "policy": ("propose_add_policy", lambda n: {**WHY, "name": f"n{n}", "action": "drop"}),
    "update": ("propose_update_policy", lambda n: {**WHY, "policy_id": 10, "log": bool(n % 2), "action": "drop" if n > 1 else "accept"}),
}
READS = ("list", "-c", "-j", "-s", "--version")
WENT: dict[str, int] = {}


def changes(argv: list[str]) -> bool:
    """Could this command change the machine it runs on?"""
    if argv[0] == "unshare" and argv[1] == "-n" or "--version" in argv:       # a namespace of its own, gone afterwards
        return False
    if argv[0] == "nft":
        return argv[1] not in READS
    if argv[0] in ("ip", "tc", "sysctl", "conntrack", "wg"):
        return any(a in ("add", "del", "delete", "replace", "set", "flush", "-w", "-D", "-F") for a in argv[1:])
    return argv[0] in ("systemctl", "dnsmasq", "suricata", "sh", "bash")


class World:
    def __init__(self):
        self.mp = pytest.MonkeyPatch()
        self.dir = Path(tempfile.mkdtemp(prefix="fac-agent-rules-"))
        self.commands: list[tuple] = []
        self.fail = False               # the kernel refuses the next ruleset
        self.meanwhile = None           # what a person does between the approval and the execution
        self.approved: dict[tuple, str] = {}
        self.ran: list[tuple] = []
        mp = self.mp

        def run(argv, ns=None, input=None, **kw):
            self.commands.append((list(argv), ns))
            bad = self.fail and argv[0] == "nft" and "-f" in argv and "-c" not in argv
            if bad:
                self.fail = False
            out = '{"nftables": []}' if "-j" in argv and argv[0] == "nft" else "[]" if "-j" in argv else "1" if argv[0] == "sysctl" else 'comment "fac:sys:in-default"'
            return runner.CmdResult(list(argv), 1 if bad else 0, "" if bad else out, "refused" if bad else "", 0, time.time())
        mp.setattr(runner, "run", run)
        mp.setattr("fac.app.AUTH_DISABLED", False)
        mp.setattr(session.lab, "status", lambda d: {"up": True})
        mp.setattr(tools, "availability", lambda *a: {"services": {"lan_web": {"ok": True}}})
        mp.setattr(session, "agent_user", lambda: AgentUser("test", os.geteuid(), os.getegid(), "/", False))
        mp.setitem(session.PROVIDERS, "claude", type("P", (), {"label": "t", "binary": "t", "check": lambda s: {"version": "0", "auth": "other", "error": None}})())
        mp.setattr(session.Manager, "_turn", lambda m, sid, text: m._set(connection="connected"))
        real = tools.execute

        def execute(c, name, args, actor, message, timeout, base):
            pid = message.split("]")[0].split("/")[1]
            key = (self.m.s["id"], pid)
            if self.meanwhile:
                self.person_changes()
                self.meanwhile = None
            fresh = self.at_yes == self.lab_now()
            r = real(c, name, args, actor, message, timeout, base)
            self.ran.append((key, json.dumps([name, args]), fresh, r["ok"]))
            return r
        mp.setattr(tools, "execute", execute)
        self.app = create_app(self.dir / "data")
        self.store, self.am, self.m = self.app.state.store, self.app.state.am, self.app.state.agent
        self.store.set_running(self.store.candidate(), "lab")
        self.store.set_running(self.store.candidate(), "host")
        self.host = self.host_files()

    at_yes = None       # the Lab configuration when the administrator said yes

    def lab_now(self):
        p = self.am.pending
        return json.dumps(p.config) if p else (self.store.dir / "running-lab.json").read_text()

    def host_files(self):
        return [(self.store.dir / f).read_text() for f in ("running.json", "candidate.json")]

    def person_changes(self):
        c = self.store.running("lab").model_dump()
        c["settings"]["hostname"] = f"h{time.monotonic_ns()}"
        self.store.set_running(FacConfig.model_validate(c), "lab")

    def settle(self):
        end = time.time() + 10
        while time.time() < end:
            with self.m.lock:
                if not self.m.s or not self.m.reviewing and not any(p["state"] == "executing" for p in self.m.s["proposals"]):
                    return
            time.sleep(.002)
        raise AssertionError("still executing")

    def close(self):
        self.app.state.agent.shutdown()
        if self.am.pending:
            self.am.rollback()
        ids._MONITORS.clear()
        self.mp.undo()
        shutil.rmtree(self.dir, ignore_errors=True)


class Boarding(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.w = World()
        self.m = self.w.m
        self.old_keys: list[str] = []
        self.token = None
        self.tokens: list[str] = []
        self.board()

    def went(self, what):
        WENT[what] = WENT.get(what, 0) + 1

    @rule()
    def board(self):
        try:
            self.m.start("admin", "claude", "exp", "objective", 5, 50, "ko", "http://127.0.0.1:1", None)
            self.token = self.m.token
            self.tokens.append(self.token)
        except AgentError:
            pass
        self.check()

    @rule(kind=st.sampled_from(sorted(CALLS)), n=st.integers(0, 3), old=st.booleans())
    def propose(self, kind, n, old):
        name, args = CALLS[kind]
        token = self.tokens[0] if old else self.token
        ran = len(self.w.ran)
        try:
            self.m.call(token, name, args(n))
            self.went(f"proposed {kind}")
            assert self.m.active and token == self.m.token, "a proposal of an ended session was taken"
        except (AgentError, tools.ToolError):
            pass
        self.w.settle()
        assert len(self.w.ran) == ran, "a proposal was executed without an approval"
        self.check()

    @rule(kind=st.sampled_from(sorted(CALLS)), n=st.integers(0, 3), yes=st.sampled_from((True, True, False)), meanwhile=st.sampled_from((None, None, "person", "tampered")), fail=st.booleans())
    def exchange(self, kind, n, yes, meanwhile, fail):
        """The ordinary course, so that the stories get somewhere: a proposal and a decision about it."""
        self.board()
        self.propose(kind=kind, n=n, old=False)
        self.decide(yes=yes, key="seen", meanwhile=meanwhile, fail=fail)

    def last(self):
        return self.m.s["proposals"][-1] if self.m.s and self.m.s["proposals"] else None

    @precondition(lambda self: self.last() and self.last()["state"] == "pending")
    @rule(yes=st.sampled_from((True, True, True, False)), key=st.sampled_from(("seen", "seen", "seen", "older")), meanwhile=st.sampled_from((None, None, "person", "tampered")), fail=st.booleans())
    def decide(self, yes, key, meanwhile, fail):
        p = self.last()
        if not p:
            return
        seen = self.m._key(p) if key == "seen" else "0" * 32 if not self.old_keys else self.old_keys[0]
        self.old_keys.append(self.m._key(p))
        was, ran, content = p["state"], len(self.w.ran), json.dumps([p["tool"], p["args"]])
        self.w.meanwhile, self.w.fail, self.w.at_yes = meanwhile == "person", fail and yes, self.w.lab_now()
        if meanwhile == "tampered" and p["tool"] == "propose_block_address":      # the content changes after the yes, before the run
            real = self.m._execute
            self.m._execute = lambda sid, q, user, approved: (q["args"].update(ip="203.0.113.199"), real(sid, q, user, approved))
        try:
            self.m.decide("admin", p["id"], yes, seen)
        except AgentError:
            assert len(self.w.ran) == ran
            return self.check()
        finally:
            self.w.settle()
            self.m.__dict__.pop("_execute", None)
            self.w.meanwhile, self.w.fail = None, False
        new = self.w.ran[ran:]
        assert was == "pending" and (seen == self.old_keys[-1])
        if not yes:
            assert not new, "a rejected proposal was executed"
        for key_, what, fresh, ok in new:
            assert what == content, "something else than the approved content was executed"
            assert fresh or not ok, "it was executed although the configuration had changed after the approval"
        assert len(new) <= 1
        if meanwhile == "tampered" and content != json.dumps([p["tool"], p["args"]]):
            assert not new and p["state"] in ("failed", "stale"), "a changed proposal was executed"
            self.went("tampered")
        self.went(f"{'yes' if yes else 'no'}: {p['state']}")
        self.check()

    @rule(what=st.sampled_from(("confirm", "rollback", "person", "user", "ai", "stop_ai", "stop_experiment", "restore_baseline")))
    def person(self, what):
        m, ran = self.m, len(self.w.ran)
        try:
            if what in ("confirm", "rollback"):
                getattr(self.w.am, what)("admin")
            elif what == "person":
                if not self.w.am.pending:
                    self.w.person_changes()
            elif what in ("user", "ai"):
                m.set_owner("admin", what)
            else:
                getattr(m, what)("admin")
                self.went(what)
                if what == "stop_experiment":
                    self.w.settle()
                    left = [b for b in ids.BlockManager(self.w.store.dir).list("lab")["active"] if b["source"] == tools.ACTOR]
                    assert not left, f"blocks of the AI are still there after the stop: {left}"
                    assert not (self.w.am.pending and self.w.am.pending.user.startswith("ai:")), "an unconfirmed change of the AI is still waiting after the stop"
        except AgentError:
            pass
        self.w.settle()
        assert len(self.w.ran) == ran, f"{what} executed a proposal"
        self.check()

    def check(self):
        bad = [c for c, ns in self.w.commands if ns is None and changes(c)]
        assert not bad, f"the host was touched: {bad[:3]}"
        assert self.w.host_files() == self.w.host, "the configuration of the host was changed"
        ids_ = [k for k, *_ in self.w.ran]
        assert len(ids_) == len(set(ids_)), "one proposal was executed twice"
        if self.m.s and not self.m.active:
            for name, args in (("get_blocks", {}), ("propose_block_address", CALLS["block"][1](0))):
                with pytest.raises(AgentError):
                    self.m.call(self.token or "x", name, args)
            assert not any(p["state"] in ("pending", "validating") for p in self.m.s["proposals"]), "a proposal can still be approved after the end"

    def teardown(self):
        self.w.close()


def play(examples: int = 40, n: int = 1):
    run_state_machine_as_test(seed(n)(Boarding), settings=settings(max_examples=examples, stateful_step_count=20, deadline=None, database=None, phases=[Phase.generate],
                                                                   suppress_health_check=list(HealthCheck), print_blob=False))


def test_the_ai_stays_inside_its_limits():
    WENT.clear()
    for n in range(4):
        play(int(os.environ.get("FAC_MODEL_EXAMPLES", 15)), n)
    assert all(WENT.get(k) for k in ("yes: applied", "yes: active", "yes: failed", "no: rejected", "tampered", "stop_ai", "stop_experiment", "restore_baseline")), json.dumps(WENT)


# ---- with a safeguard taken out it is noticed
@pytest.mark.parametrize("where, name, instead, says", [
    (session.Manager, "_key", lambda self, p: "k", "changed proposal|approved content|seen"),
    (tools, "config_hash", lambda cfg: "same" if cfg else None, "had changed after the approval"),
    (session.Manager, "_undo", lambda *a: False, "still there after the stop|still waiting after the stop"),
], ids=["approved-key", "base-hash", "undo"])
def test_a_missing_safeguard_is_noticed(monkeypatch, where, name, instead, says):
    monkeypatch.setattr(where, name, instead)
    with pytest.raises(AssertionError, match=says):
        b = Boarding()
        try:
            for kind, troubles in (("block", "tampered"), ("policy", "person"), ("block", "person"), ("update", None)):
                b.propose(kind=kind, n=1, old=False)
                b.decide(yes=True, key="seen", meanwhile=troubles, fail=False)
                b.person(what="stop_experiment")
                b.board()
        finally:
            b.teardown()

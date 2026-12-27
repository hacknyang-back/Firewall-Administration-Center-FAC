"""STEP 09-A: security and race regressions of AI Agent Boarding (findings SA-14 ...). The provider is the
fake CLI of test_agent.py: these tests check FAC's own boundary, not a provider."""
import json
import os
import re
import subprocess
import sys
import threading
import time

import pytest
from fastapi.testclient import TestClient

from fac.agent import providers, session, tools
from fac.agent.providers import AgentError
from fac.app import create_app
from conftest import needs_root
from test_agent import BLOCK, H, P, app, client, fake, labdir, real, start, until  # noqa: F401

REVIEW = tools.review
PUBLIC = {("post", "/api/login"), ("post", "/api/logout"), ("get", "/api/session")}
SLEEP = "import time; time.sleep(60)"


def ops(c):
    for path, o in c.get("/api/openapi.json").json()["paths"].items():
        for m in o:
            yield m, path, re.sub(r"\{[^}]+\}", "x", path)


# ------------------------------------------------------------------ scope of the session token

def test_agent_token_is_refused_by_every_other_route(app, client):  # noqa: F811
    """Enumerated from the OpenAPI schema: a new router cannot open itself to the agent."""
    m = start(app)
    agent = TestClient(app, headers=H | {"Authorization": f"Bearer {m.token}"})
    opened = [(me, p) for me, p, url in ops(client) if agent.request(me.upper(), url, json={}).status_code != 401]
    assert {x for x in opened if x not in PUBLIC} == {("get", "/api/agent/tools"), ("post", "/api/agent/tools/{name}")}
    assert m.active


def test_token_is_not_accepted_as_session_query_or_after_the_deadline(app):  # noqa: F811
    m = start(app, minutes=1)
    tok = m.token
    c = TestClient(app, headers=H)
    c.headers["X-FAC-Session"] = tok
    assert c.get("/api/agent/tools").status_code == 401 and c.get("/api/config").status_code == 401
    assert TestClient(app).get(f"/api/agent/tools?token={tok}").status_code == 401
    m.s["started"] -= 61  # enforced on the request itself, not only by the background timer
    with pytest.raises(AgentError):
        m.authorize(tok)


@pytest.mark.parametrize("bad", ["", "x" * 43, "é"])
def test_wrong_tokens(app, bad):  # noqa: F811
    m = start(app)
    with pytest.raises(AgentError):
        m.authorize(bad)


# ------------------------------------------------------------------ what leaves for the provider

def test_observations_carry_no_secrets_notes_or_names_of_people(app, client, monkeypatch):  # noqa: F811
    """Canaries in every free-text and secret field of the Lab configuration and in the block list."""
    c = app.state.agent.c
    cfg = c.store.candidate().model_dump()

    def mark(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in ("description", "comment") or re.search(r"key|secret|password|token|psk", k):
                    if isinstance(v, str):
                        x[k] = "CANARY-" + k
                mark(v)
        elif isinstance(x, list):
            for v in x:
                mark(v)
    mark(cfg)
    from fac.models import FacConfig
    run = FacConfig.model_construct(**cfg)
    real = FacConfig.model_validate({k: v for k, v in cfg.items() if k not in ("vpn", "wireguard")})
    assert "CANARY" in json.dumps(run.model_dump(warnings=False), default=str)
    c.store.set_running(real, "lab")
    (c.store.dir / "blocks-lab.json").write_text("{}")
    entry = {"ip": "203.0.113.9", "set": "fac_block4", "reason": "r", "source": "manual", "since": 1, "expires": None,
             "timeout": 0, "app": None, "user": "CANARY-admin-name", "in_kernel": True, "remaining": None}
    monkeypatch.setattr(tools.ids.BlockManager, "list", lambda *a, **k: {"active": [entry], "kernel_only": [], "history": [entry | {"event": "block", "time": 1}]})
    for name in ("get_overview", "get_interfaces", "get_policies", "get_sessions", "get_ids_alerts", "get_network_events", "get_blocks"):
        t = tools.TOOLS[name]
        out = json.dumps(t.fn(c, t.args()), default=str)
        assert "CANARY" not in out, (name, re.findall(r"CANARY-[\w-]+", out))


def test_oversized_arguments_are_refused_and_not_stored(app):  # noqa: F811
    m = start(app)
    before = sum(f.stat().st_size for f in m.dir.iterdir())
    with pytest.raises(tools.ToolError):
        m.call(m.token, "get_blocks", {"x" * 100_000: "y" * 5_000_000})
    assert sum(f.stat().st_size for f in m.dir.iterdir()) - before < 20_000


@pytest.mark.parametrize("thread", ["--dangerously-skip-permissions", "-c", "a b", "x" * 200])
def test_provider_thread_id_cannot_become_an_option(app, fake, thread):  # noqa: F811
    fake.script = ("import json,sys; sys.stdin.read()\nprint(json.dumps({'type':'system','subtype':'init','session_id':%r,'tools':[]}))\n"
                   "print(json.dumps({'type':'result','is_error':False,'result':''}))" % (thread,))
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.s["metrics"]["turns"] == 1 and not m.turning)
    assert m.s["thread"] is None


def test_consent_is_recorded(app, client):  # noqa: F811
    m = start(app)
    rec = [a for a in app.state.store.audit_tail(50) if a["action"] == "agent-session-start"][0]
    assert rec["meta"]["consent"] is True and m.view()["session"]["consent"]["by"] == "admin"


def test_malformed_tool_calls_are_refused_without_a_server_error(app, monkeypatch):  # noqa: F811
    """Seeded fuzzing of all tools through HTTP: wrong types, huge numbers, control characters, shell and nft text."""
    import random
    rnd = random.Random(9)
    monkeypatch.setattr(tools, "review", REVIEW)  # the real one
    values = [None, True, -1, 0, 2**63, 1e308, "", "x" * 3000, "; reboot", "$(id)", '"; flush ruleset; #', "../../etc/passwd", "\x00\n\r", "\ud800",
              "any", "lan", 10, [], {}, ["any"], ["\x00"], [[[]]], {"a": {"b": []}}, "203.0.113.80", "::", "0.0.0.0/0", "accept", "drop"]
    m = start(app, calls=200)
    m.s["budget"]["tool_calls"] = 10**6
    agent = TestClient(app, headers={"Authorization": f"Bearer {m.token}"}, raise_server_exceptions=False)
    bad = []
    for name, t in tools.TOOLS.items():
        keys = list(t.args.model_fields) + ["target", "ns", "__class__"]
        for _ in range(60):
            args = {k: rnd.choice(values) for k in rnd.sample(keys, rnd.randint(0, len(keys)))}
            if t.kind == "propose" and rnd.random() < 0.7:
                args = {**P, **{k: v for k, v in args.items() if k not in P}}
            body = json.dumps(args).encode()
            r = agent.post(f"/api/agent/tools/{name}", content=body, headers={"Content-Type": "application/json"})
            if r.status_code not in (200, 400, 422):
                bad.append((name, r.status_code, body[:200], r.text[:200]))
            with m.lock:
                m._cancel_pending("fuzz")
    assert bad == [] and m.active


# ------------------------------------------------------------------ races

def test_parallel_proposals_leave_one(app, monkeypatch):  # noqa: F811
    slow = tools.review
    monkeypatch.setattr(tools, "review", lambda *a: time.sleep(0.2) or slow(*a))
    m = start(app)
    res = []

    def go():
        try:
            res.append(m.call(m.token, "propose_block_address", BLOCK))
        except tools.ToolError as e:
            res.append(e)
    ts = [threading.Thread(target=go) for _ in range(5)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert len(m.s["proposals"]) == 1 and sum(isinstance(r, dict) for r in res) == 1


def test_parallel_decisions_run_once(app, monkeypatch):  # noqa: F811
    ran = []
    monkeypatch.setattr(tools, "execute", lambda *a: ran.append(1) or {"ok": True, "error": None, "response": {}})
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    errs = []

    def go():
        try:
            m.decide("admin", "p1", True)
        except AgentError:
            errs.append(1)
    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts], [t.join() for t in ts]
    until(lambda: m.view()["session"]["proposals"][0]["state"] == "active")
    assert ran == [1] and len(errs) == 7


def test_old_turn_does_not_disturb_the_next_session(app, fake):  # noqa: F811
    """A CLI that ignores SIGTERM ends 2 s after Stop AI. The next session must still answer, one process at a time."""
    good = fake.script
    fake.script = "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('{}', flush=True); time.sleep(60)"
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.proc)
    time.sleep(0.5)
    m.stop_experiment("admin")
    fake.script = good
    m.start("admin", "claude", "exp2", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.s["connection"] == "connected" and m.s["activity"] == "idle", 8)


@pytest.mark.parametrize("then", ["start", "restore"])
def test_running_change_blocks_a_new_session_and_a_restore(app, monkeypatch, then):  # noqa: F811
    """Otherwise the approved change would land after the restore, or inside the next experiment."""
    go = threading.Event()
    monkeypatch.setattr(tools, "execute", lambda *a: go.wait(10) and {"ok": True, "error": None, "response": {}})
    undone = []
    monkeypatch.setattr(session.ids.BlockManager, "remove", lambda self, t, ip, **k: undone.append(ip) or {"ok": True})
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    m.decide("admin", "p1", True)
    m.stop_experiment("admin")
    try:
        with pytest.raises(AgentError) as e:
            m.start("admin", "claude", "e2", "objective", 5, 20, "ko", "x", None) if then == "start" else m.restore_baseline("admin")
        assert e.value.code == "executing"
    finally:
        go.set()
    until(lambda: m.s["proposals"][0]["state"] == "rolled_back")
    assert undone == ["203.0.113.80"]


# ------------------------------------------------------------------ abnormal end

def test_crash_leaves_no_process_directory_or_open_change(app, data_dir, fake, monkeypatch):  # noqa: F811
    """FAC killed without shutdown: the next start ends what was left behind."""
    fake.command = lambda t: ["python", "-c", SLEEP, str(t.workdir / "mcp.json")]
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.proc)
    p, d = m.proc, m.workdir
    time.sleep(0.3)
    monkeypatch.setattr(m, "_save", lambda: None)  # a killed process writes nothing any more
    monkeypatch.setattr(m, "_fail", lambda *a: None)
    again = create_app(data_dir).state.agent
    until(lambda: p.poll() is not None, 5)
    assert not d.exists() and again.s["status"] == "ended"
    assert str(d) not in json.dumps(again.view()) and str(d) not in json.dumps(again.record(m.s["id"]))


def test_restart_after_stop_ai_closes_the_unconfirmed_change(app, data_dir):  # noqa: F811
    """ApplyManager rolls an unconfirmed apply back at start; the record must not keep offering to confirm it."""
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    with m.lock:
        m.s["proposals"][0]["state"] = "applied"
    m.stop_ai("admin")
    again = create_app(data_dir).state.agent
    assert again.s["proposals"][0]["state"] == "rolled_back" and not again.view()["recovery"]["open_changes"]


def test_expired_block_is_closed_after_a_restart(app, data_dir):  # noqa: F811
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    with m.lock:
        m.s["proposals"][0].update(state="active", until=time.time() - 1)
    m.stop_ai("admin")
    again = create_app(data_dir).state.agent
    assert again.view()["session"]["proposals"][0]["state"] == "expired"


def test_killed_cli_is_an_error_not_a_connection(app, fake):  # noqa: F811
    fake.script = SLEEP
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.proc)
    m.proc.kill()
    until(lambda: m.s["error"] and not m.turning)
    assert m.s["connection"] == "error" and m.active


def test_failed_start_leaves_no_session(app, monkeypatch):  # noqa: F811
    monkeypatch.setattr(session.shutil, "copyfile", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    m = app.state.agent
    with pytest.raises(OSError):
        m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "x", "/cert")
    assert not m.active and m.token is None


# ------------------------------------------------------------------ the agent process

def test_agent_process_cannot_gain_privileges():
    """no_new_privs: sudo and other setuid programs have no effect below the provider CLI."""
    u = providers.AgentUser("test", os.getuid(), os.getgid(), "/", False)
    out = subprocess.run(providers.spawn_argv([sys.executable, "-c", "print(open('/proc/self/status').read())"]),
                         capture_output=True, text=True, **providers.spawn_args(u)).stdout
    assert re.search(r"NoNewPrivs:\s+1", out)


def test_stop_works_when_records_cannot_be_written(app, fake, monkeypatch):  # noqa: F811
    """Disk full: Stop AI must still end the process and the token."""
    fake.script = SLEEP
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.proc)
    p, d = m.proc, m.workdir
    monkeypatch.setattr(m, "_save", lambda: (_ for _ in ()).throw(OSError("No space left on device")))
    with pytest.raises(OSError):
        m.stop_ai("admin")
    until(lambda: p.poll() is not None and not d.exists(), 5)
    assert not m.active and m.token is None


# ------------------------------------------------------------------ host and Lab stay apart (real Lab)

@needs_root
def test_approved_changes_never_reach_the_host(real):  # noqa: F811
    """Every kind of proposal, approved and confirmed: the host ruleset, configuration and blocks do not change."""
    st = real.state.store
    host = lambda: (subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True).stdout,  # noqa: E731
                    subprocess.run(["ip", "-br", "addr"], capture_output=True, text=True).stdout,
                    st.candidate().model_dump(), st.running("host"), session.ids.BlockManager(st.dir).list("host")["active"])
    before = host()
    m = start(real)
    for i, (name, args) in enumerate((("propose_update_policy", {**P, "policy_id": 10, "log": True}),
                                      ("propose_add_policy", {**P, "name": "ai rule", "action": "accept", "src_zone": "LAN", "dst_zone": "WAN"}),
                                      ("propose_block_address", BLOCK)), 1):
        m.call(m.token, name, args)
        m.decide("admin", f"p{i}", True)
        until(lambda: m.s["proposals"][-1]["availability"], 60)
        if name != "propose_block_address":
            assert real.state.am.pending.target == "lab"
            assert real.state.am.confirm("admin")["ok"]
        until(lambda: m.view()["session"]["proposals"][-1]["state"] in ("confirmed", "active"))
    assert host() == before
    assert m.stop_experiment("admin")["undone"] == ["p3"] and m.restore_baseline("admin")["ok"]
    assert host() == before


def test_call_that_meets_stop_cannot_revive_the_session(app, monkeypatch):  # noqa: F811
    """Stop AI lands between the token check and the start of the tool: the ended session keeps its final state."""
    m = start(app)
    real_auth, stops = m.authorize, []

    def authorize(token):
        real_auth(token)
        if not stops:
            stops.append(threading.Thread(target=m.stop_ai, args=("admin",)))
            stops[0].start()
            stops[0].join(0.5)
    monkeypatch.setattr(m, "authorize", authorize)
    with pytest.raises(AgentError):
        m.call(m.token, "get_policies", {})
    stops[0].join(5)
    assert m.s["status"] == "ended" and m.s["activity"] == "stopped"
    assert m.view()["events"][-1]["kind"] != "tool_call"


# ------------------------------------------------------------------ the agent account must be able to run the adapter

def test_install_is_readable_whatever_the_source_folder_allows(tmp_path):
    """The copy used to take over the mode of the source folder: from a private one (mktemp, umask 077) nobody but
    root could enter /opt/fac, so the AI account could not start fac-mcp."""
    src, dst = tmp_path / "src", tmp_path / "opt"
    (src / "backend").mkdir(parents=True)
    for f in ("run.sh", "install.sh", "backend/mcp_server.py"):
        (src / f).write_text("x")
        (src / f).chmod(0o600)
    (src / "backend").chmod(0o700)
    src.chmod(0o700)
    text = (session.ADAPTER.parents[3] / "install.sh").read_text()
    part = text[text.index('say "Copying FAC'):text.index('say "Creating Python')]
    shipped = text[text.index('SHIPPED="'):text.index("# ------", text.index('SHIPPED="'))]
    subprocess.run(["bash", "-euc", "umask 022; say() { :; }; chown() { :; }\n" + shipped + part], check=True,
                   env={"PATH": os.environ["PATH"], "SRC": str(src), "PREFIX": str(dst)})
    modes = {p.relative_to(dst).as_posix(): p.stat().st_mode & 0o777 for p in (dst, *dst.rglob("*"))}
    assert modes == {".": 0o755, "backend": 0o755, "run.sh": 0o755, "install.sh": 0o755, "backend/mcp_server.py": 0o644}


def test_adapter_the_account_cannot_run_is_named_before_the_start(monkeypatch, tmp_path):
    p = providers.Claude()
    monkeypatch.setattr(p, "path", lambda u: "/bin/true")
    monkeypatch.setattr(p, "_auth", lambda u: (True, "other"))
    me = providers.AgentUser("test", os.geteuid(), os.getegid(), "/", False)  # uid 0 in run_rootless.sh
    monkeypatch.setattr(providers, "agent_user", lambda: me)
    assert p.check()["error"] is None
    denied = tmp_path / "python"
    denied.write_text("#!/bin/sh\n")  # not executable
    monkeypatch.setattr(providers.sys, "executable", str(denied))
    e = p.check()["error"]
    assert e["code"] == "mcp" and "chmod" in e["message"]


def test_answer_without_tools_is_stopped(app, fake):  # noqa: F811
    """Claude Code goes on without a failed MCP server and then makes up tool calls."""
    fake.script = fake.script.replace('"connected"}', '"failed"}')
    m = start(app)
    until(lambda: m.s["error"] and not m.turning)
    assert m.s["error"]["code"] == "mcp" and m.s["connection"] == "error"
    assert not [e for e in m.view()["events"] if e["kind"] == "message" and e["actor"] == "agent"]


def test_codex_adapter_failure_is_classified():
    assert providers.classify("Failed to create session: required MCP servers failed to initialize: fac: Permission denied (os error 13)") == "mcp"


def slow_review(monkeypatch, error=None):
    """suricata -T with a large rule set: validation goes on long after the tool has answered."""
    import threading
    go, calls = threading.Event(), []

    def review(c, name, a):
        calls.append(name)
        go.wait(10)
        if error:
            raise tools.ToolError(error)
        return {"change": {"ip": "203.0.113.80"}, "before": {}, "rollback": "unblock", "validation": None}
    monkeypatch.setattr(tools, "review", review)
    monkeypatch.setattr(session, "REVIEW_WAIT", 0.1)
    return go, calls


def test_long_validation_does_not_hold_the_tool_call(app, monkeypatch):  # noqa: F811
    assert session.REVIEW_WAIT < 30  # Codex goes on without the result after 30 s
    go, calls = slow_review(monkeypatch)
    m = start(app)
    r = m.call(m.token, "propose_block_address", BLOCK)["observed_data"]
    assert "still validating" in r["state"] and m.s["proposals"][0]["state"] == "validating"
    with pytest.raises(AgentError):
        m.decide("admin", "p1", True)  # nothing to approve yet
    with pytest.raises(tools.ToolError, match="still being validated"):
        m.call(m.token, "propose_block_address", BLOCK)
    go.set()
    until(lambda: m.s["proposals"][0]["state"] == "pending")
    assert len(calls) == 1 and len(m.s["proposals"]) == 1 and m.reviewing is None and m.s["activity"] == "awaiting_approval"


def test_late_validation_failure_is_told_to_the_ai(app, monkeypatch):  # noqa: F811
    go, _ = slow_review(monkeypatch, "validation failed: bad rule")
    m = start(app)
    turns = m.s["metrics"]["turns"]
    m.call(m.token, "propose_block_address", BLOCK)
    go.set()
    until(lambda: m.s["metrics"]["turns"] > turns)
    assert m.s["proposals"][0]["state"] == "invalid" and "bad rule" in m.s["proposals"][0]["response"]["error"]


def test_stop_during_validation_leaves_nothing_to_approve(app, monkeypatch):  # noqa: F811
    go, _ = slow_review(monkeypatch)
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    m.stop_ai("admin")
    go.set()
    until(lambda: m.reviewing is None)
    assert m.s["proposals"][0]["state"] == "cancelled"


# ------------------------------------------------------------------ review of the first backup push

def test_root_does_not_enter_the_folder_of_the_agent_account(app, monkeypatch):  # noqa: F811
    seen = []
    real = session.subprocess.Popen
    monkeypatch.setattr(session.subprocess, "Popen", lambda argv, **k: (seen.append((argv, k.get("cwd"))), real(argv, **k))[1])
    m = start(app)
    argv, cwd = next(x for x in seen if "/usr/bin/env" in x[0])
    i = argv.index("/usr/bin/env")
    assert cwd == "/" and argv[i + 1:i + 3] == ["-C", str(m.workdir / "cwd")] and argv.index("/usr/bin/setpriv") < i


def test_change_is_not_applied_over_a_newer_configuration(app, monkeypatch):  # noqa: F811
    c = app.state.agent.c
    monkeypatch.setattr(c.am, "apply_config", lambda *a, **k: pytest.fail("applied"))
    args = {"enabled": True, "mode": "ids", "reason": "switch detection on", "evidence": ["off"], "expected_impact": "alerts"}
    base = tools.config_hash(tools.lab_config(c))
    newer = c.store.candidate()
    newer.policies[0].log = not newer.policies[0].log
    c.store.set_running(newer, "lab")
    r = tools.execute(c, "propose_ids", args, "ai:claude", "m", 60, base)
    assert not r["ok"] and "nothing was applied" in r["error"]


def test_never_block_list_is_respected_at_proposal_and_approval(app, monkeypatch):  # noqa: F811
    monkeypatch.setattr(tools, "review", REVIEW)
    c = app.state.agent.c
    monkeypatch.setattr(tools.ids.BlockManager, "add", lambda *a, **k: pytest.fail("blocked"))
    cfg = c.store.candidate()
    cfg.ips.active_response.never_block = ["203.0.113.0/24"]
    c.store.set_running(cfg, "lab")
    a = tools.TOOLS["propose_block_address"].args.model_validate(BLOCK)
    for ip in (a.ip, "169.254.1.1", "fe80::1"):
        with pytest.raises(tools.ToolError, match="protected address"):
            tools.review(c, "propose_block_address", a.model_copy(update={"ip": ip}))
    with pytest.raises(tools.ToolError, match="protected address"):
        tools.execute(c, "propose_block_address", BLOCK, "ai:claude", "m", 60, None)


def test_a_clock_that_jumps_does_not_hide_a_block_of_the_ai(app, monkeypatch):  # noqa: F811
    """Up to the review of 0.6.0 the card said "expired" after a jump, and Stop experiment left the block in force."""
    monkeypatch.setattr(session.ids.BlockManager, "_nft", staticmethod(lambda ns, changes: [None] * len(changes)))
    monkeypatch.setattr(tools, "_blockable", lambda *a: None)
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    m.decide("admin", "p1", True)
    until(lambda: m.view()["session"]["proposals"][0]["state"] == "active")
    b, real = session.ids.BlockManager(m.c.data_dir), time.time
    monkeypatch.setattr(time, "time", lambda: real() + 7200)
    assert m.view()["session"]["proposals"][0]["state"] == "active" and len(b.active("lab")) == 1
    m.stop_experiment("admin")
    assert m.view()["session"]["proposals"][0]["state"] == "rolled_back" and b.active("lab") == []

"""AI Agent Boarding. The provider here is a small script that prints Claude-style JSONL: these tests check
FAC's own logic (boundaries, decisions, stop, recovery), they are not evidence of a real provider connection.
Lab tests need root + netns (sudo, or rootless: ``unshare -Urmn``, see docs/AI_AGENT_BOARDING.md)."""
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import login, needs_root
from fac.agent import providers, session, tools
from fac.agent.providers import PROVIDERS, AgentError, AgentUser, Claude, Codex, Turn, classify
from fac.app import create_app
from fac.engine import ids, lab, runner, system
from fac.engine.apply import ApplyManager, live_config

H = {"X-FAC-Request": "1"}
UP = {"services": {"web": {"ok": True}, "dns": {"ok": True}}}
P = {"reason": "reason long enough", "evidence": ["alert 1"], "expected_impact": "only this host"}
BLOCK = {**P, "ip": "203.0.113.80", "minutes": 5}


class Fake(Claude):
    """Runs a python one-liner in place of the CLI."""
    script = """
import json, sys
sys.stdin.read()
def out(**d): print(json.dumps(d), flush=True)
out(type="system", subtype="init", session_id="t1", model="fake-model", tools=["mcp__fac__get_overview"], mcp_servers=[{"name": "fac", "status": "connected"}])
out(type="assistant", message={"content": [{"type": "thinking", "thinking": "SECRET-REASONING"}, {"type": "text", "text": "hello"}]})
out(type="result", subtype="success", is_error=False, result="hello", usage={"input_tokens": 5, "output_tokens": 2}, total_cost_usd=0.01)
"""

    def check(self):
        return {"id": "claude", "label": "Fake", "installed": True, "version": "0.0.0", "logged_in": True, "auth": "other", "error": None}

    def path(self, user):
        return sys.executable

    def command(self, t):
        return ["python", "-c", self.script]


def until(fn, sec=15):
    t = time.time()
    while time.time() - t < sec:
        if fn():
            return
        time.sleep(0.05)
    raise AssertionError("timeout")


@pytest.fixture
def fake(monkeypatch):
    f = Fake()
    monkeypatch.setitem(PROVIDERS, "claude", f)
    me = AgentUser("test", os.geteuid(), os.getegid(), "/", False)
    monkeypatch.setattr(session, "agent_user", lambda: me)
    return f


@pytest.fixture
def app(data_dir, monkeypatch, fake):
    """No Lab needed: the kernel side is replaced, the decision logic is real."""
    monkeypatch.setattr("fac.app.AUTH_DISABLED", False)
    monkeypatch.setattr(session.lab, "status", lambda d: {"up": True})
    monkeypatch.setattr(tools, "availability", lambda *a: UP)
    monkeypatch.setattr(tools, "review", lambda c, n, a: {"change": {"ip": "203.0.113.80"}, "before": {}, "rollback": "unblock", "validation": None})
    a = create_app(data_dir)
    a.state.store.set_running(a.state.store.candidate(), "lab")
    yield a
    a.state.agent.shutdown()


@pytest.fixture
def client(app):
    c = TestClient(app, headers=H)
    assert login(c).status_code == 200
    c.app.state.agent._api = "http://127.0.0.1:1"
    return c


def start(app, **kw):
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", kw.get("minutes", 5), kw.get("calls", 20), "ko", "http://127.0.0.1:1", None)
    until(lambda: m.s["activity"] == "idle" and m.s["metrics"]["turns"] == 1 and not m.turning)
    return m


# ------------------------------------------------------------------ provider boundary

def turn(tmp_path, thread=None):
    return Turn("/py", "/adapter.py", tmp_path, "SYS \"q\"\nline", thread)


def test_claude_gets_no_builtin_tools_and_no_settings(tmp_path):
    a = Claude().command(turn(tmp_path))
    assert a[a.index("--tools") + 1] == "" and a[a.index("--setting-sources") + 1] == ""
    assert "--strict-mcp-config" in a and a[a.index("--permission-mode") + 1] == "dontAsk"
    assert "--resume" not in a and Claude().command(turn(tmp_path, "t1"))[-2:] == ["--resume", "t1"]
    assert Claude().parse({"type": "system", "subtype": "init", "tools": ["mcp__fac__get_overview", "Bash"]})[0]["t"] == "violation"


def test_codex_is_read_only_and_shell_free(tmp_path):
    a = Codex().command(turn(tmp_path, "t1"))
    off = {a[i + 1] for i, x in enumerate(a) if x == "--disable"}
    assert {"shell_tool", "unified_exec", "multi_agent_v2", "browser_use", "computer_use", "hooks", "plugins"} <= off
    assert {'sandbox_mode="read-only"', 'approval_policy="never"', 'web_search="disabled"', "agents.enabled=false"} <= set(a)
    assert "--ignore-user-config" in a and a[1:3] == ["exec", "resume"] and a[-2:] == ["t1", "-"]
    for kind in ("command_execution", "file_change", "web_search", "collab_tool_call"):
        assert Codex().parse({"type": "item.started", "item": {"type": kind}})[0]["t"] == "violation"
    assert Codex().parse({"type": "item.completed", "item": {"type": "reasoning", "text": "x"}}) == []


def test_agent_environment_is_minimal(monkeypatch):
    monkeypatch.setenv("CLAUDE_CODE_SOMETHING", "1")
    monkeypatch.setenv("FAC_ADMIN_PASSWORD", "x")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    env = providers.spawn_args(AgentUser("u", 1000, 1000, "/home/u", False))["env"]
    assert set(env) <= {"HOME", "USER", "LOGNAME", "LANG", "PATH", "HTTPS_PROXY", "NO_PROXY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"}


def test_root_needs_a_separate_account(monkeypatch, tmp_path):
    monkeypatch.setattr(providers.os, "geteuid", lambda: 0)
    monkeypatch.delenv("FAC_AGENT_USER", raising=False)
    code = lambda: pytest.raises(AgentError, providers.agent_user).value.code
    assert code() == "agent_user_unset"
    monkeypatch.setenv("FAC_AGENT_USER", "root")
    assert code() == "agent_user_root"
    monkeypatch.setenv("FAC_AGENT_USER", "nobody")
    monkeypatch.setattr(providers, "_writable_program_path", lambda *a: None)
    u = providers.agent_user()
    assert u.switch and providers.spawn_args(u)["user"] == u.uid != 0 and providers.spawn_args(u)["extra_groups"] == []
    monkeypatch.setattr(providers, "_writable_program_path", lambda *a: "/opt/fac/run.sh")
    assert code() == "agent_user_owns_product"


def test_can_write(tmp_path):
    uid, gid = tmp_path.stat().st_uid, tmp_path.stat().st_gid
    tmp_path.chmod(0o755)
    assert providers._can_write(tmp_path, uid, []) and not providers._can_write(tmp_path, uid + 1, [gid])
    tmp_path.chmod(0o775)
    assert providers._can_write(tmp_path, uid + 1, [gid])


def test_any_writable_program_file_or_parent_is_found(tmp_path, monkeypatch):
    top = tmp_path / "opt" / "fac"
    (top / "backend" / "fac").mkdir(parents=True)
    f = top / "backend" / "fac" / "app.py"
    f.write_text("x")
    for x in (tmp_path / "opt", top, top / "backend", top / "backend" / "fac"):
        x.chmod(0o755)
    f.chmod(0o644)
    monkeypatch.setattr(providers, "PRODUCT_DIR", top)
    monkeypatch.setattr(providers.sys, "prefix", str(top))
    other, gid = os.getuid() + 1, f.stat().st_gid
    assert providers._writable_program_path(other, [gid]) is None
    f.chmod(0o664)
    assert providers._writable_program_path(other, [gid]) == f
    f.chmod(0o644)
    js = tmp_path / "www" / "app.js"  # console files elsewhere: FAC_FRONTEND
    js.parent.mkdir(mode=0o755)
    js.write_text("x")
    js.chmod(0o664)
    monkeypatch.setenv("FAC_FRONTEND", str(js.parent))
    assert providers._writable_program_path(other, [gid]) == js
    monkeypatch.delenv("FAC_FRONTEND")
    (tmp_path / "opt").chmod(0o775)
    assert providers._writable_program_path(other, [gid]) == tmp_path / "opt"


@pytest.mark.parametrize("text,code", [("You've hit your usage limit", "usage_limit"), ("429 Too Many Requests", "usage_limit"),
                                       ("Not logged in · Please run /login", "auth"), ("stream disconnected", "network"),
                                       ("API Error: Couldn't connect through your proxy (ERR_PROXY_TUNNEL)", "network"),
                                       ("workspace routing discovery failed", "network"), ("boom", "provider_error")])
def test_classify(text, code):
    assert classify(text) == code


def test_no_tool_selects_a_target():
    """Lab only: no tool argument can name the host, a path or a command."""
    for t in tools.catalog():
        names = set(t["schema"].get("properties", {}))
        assert not names & {"target", "ns", "host", "path", "command", "cmd", "interface"}, t["name"]
        assert t["schema"]["additionalProperties"] is False
    assert {t["name"] for t in tools.catalog() if t["kind"] == "propose"} == {n for n in tools.TOOLS if n.startswith("propose_")}


# ------------------------------------------------------------------ session and authority

def test_session_reports_real_output_only(app):
    m = start(app)
    v = m.view()
    assert v["mode"] == "ai" and v["session"]["connection"] == "connected" and v["session"]["model"] == "fake-model"
    dump = json.dumps(v)
    assert "hello" in dump and "SECRET-REASONING" not in dump and m.token not in dump and "_baseline" not in dump
    assert m.token not in "".join(f.read_text() for f in m.dir.iterdir())
    assert stat.S_IMODE((m.workdir / "conn.json").stat().st_mode) == 0o600


def test_token_opens_the_tools_and_nothing_else(app, client):
    m = start(app)
    agent = TestClient(app, headers={"Authorization": f"Bearer {m.token}"})
    assert agent.get("/api/agent/tools").status_code == 200
    for method, path in (("GET", "/api/config"), ("POST", "/api/apply"), ("POST", "/api/confirm"), ("POST", "/api/agent/session/stop"),
                         ("POST", "/api/agent/proposals/p1"), ("GET", "/api/agent/state"), ("GET", "/api/logs/audit")):
        assert agent.request(method, path, json={"approve": True}).status_code == 401, path
    assert client.get("/api/agent/tools").status_code == 403  # an administrator is not the agent
    assert agent.post("/api/agent/tools/run_shell", json={}).status_code == 400
    assert agent.post("/api/agent/tools/get_blocks", json={"target": "host"}).status_code == 400
    client.post("/api/agent/session/stop")
    assert agent.get("/api/agent/tools").status_code == 401


def test_agent_never_sees_the_shared_draft(app):
    """The candidate is shared with the host: without a Lab configuration the agent gets nothing."""
    c = app.state.agent.c
    cfg = c.store.candidate()
    cfg.addresses[0].description = "REAL-OFFICE-NET"
    c.store.save_candidate(cfg)
    assert "REAL-OFFICE-NET" not in json.dumps(tools.policies(c, tools.NoArgs()))
    (c.store.dir / "running-lab.json").unlink()
    assert tools.policies(c, tools.NoArgs()) == {"confirmed_configuration": False, "policies": []}


def test_start_needs_consent_and_login(app, client):
    body = {"provider": "claude", "experiment": "e", "objective": "obj"}
    assert client.post("/api/agent/session", json=body).status_code == 422
    app.state.auth_disabled = True
    r = client.post("/api/agent/session", json=body | {"consent": True})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "login_disabled"


def test_nothing_runs_without_approval(app, monkeypatch):
    ran = []
    monkeypatch.setattr(tools, "execute", lambda *a: ran.append(a) or {"ok": True, "error": None, "response": {}})
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    assert m.view()["session"]["proposals"][0]["state"] == "pending" and not ran
    with pytest.raises(tools.ToolError):
        m.call(m.token, "propose_block_address", BLOCK)  # one decision at a time
    m.decide("admin", "p1", False)
    assert m.s["proposals"][0]["state"] == "rejected" and not ran
    with pytest.raises(AgentError):
        m.decide("admin", "p1", True)
    m.call(m.token, "propose_block_address", BLOCK)
    m.decide("admin", "p2", True)
    until(lambda: m.view()["session"]["proposals"][1]["state"] == "active")  # view() takes the lock
    assert len(ran) == 1
    rec = [a for a in app.state.store.audit_tail(50) if a["action"] == "agent-execute"][0]
    assert rec["user"] == "ai:claude" and rec["meta"]["approval"] == "approved by admin" and rec["meta"]["actor"] == "agent"
    assert rec["meta"]["session"] == m.s["id"] and rec["meta"]["experiment"] == m.s["experiment_id"]


def test_user_takes_control(app):
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    m.set_owner("admin", "user")
    assert m.view()["mode"] == "user" and m.active and m.s["proposals"][0]["state"] == "cancelled"
    with pytest.raises(tools.ToolError):
        m.call(m.token, "propose_block_address", BLOCK)


def test_human_change_wins_over_a_proposal(app, monkeypatch):
    monkeypatch.setattr(tools, "execute", lambda *a: pytest.fail("must not run"))
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    cfg = app.state.store.candidate()
    cfg.settings.hostname = "changed-by-admin"
    app.state.store.set_running(cfg, "lab")
    m.decide("admin", "p1", True)
    assert m.s["proposals"][0]["state"] == "stale"


def test_a_decision_is_for_the_proposal_on_the_screen(app, client, monkeypatch):
    """p1 exists in every session: an old page must not approve the p1 of the next one."""
    monkeypatch.setattr(tools, "execute", lambda *a: pytest.fail("must not run"))
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    old = client.get("/api/agent/state").json()["session"]["proposals"][0]["key"]
    m.stop_ai("admin")
    m.stop_experiment("admin")
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    new = client.get("/api/agent/state").json()["session"]["proposals"][0]["key"]
    assert old != new
    assert client.post("/api/agent/proposals/p1", json={"approve": True}).status_code == 422
    r = client.post("/api/agent/proposals/p1", json={"approve": True, "key": old})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "changed"
    assert m.s["proposals"][0]["state"] == "pending"
    assert client.post("/api/agent/proposals/p1", json={"approve": False, "key": new}).status_code == 200


def test_broken_text_of_the_agent_does_not_break_the_page(app, client):
    m = start(app)
    m.call(m.token, "propose_block_address", {**BLOCK, "reason": "half a pair \ud83d in the text", "evidence": ["\udc00 x"]})
    r = client.get("/api/agent/state")
    assert r.status_code == 200 and "\ufffd" in r.json()["session"]["proposals"][0]["reason"]


def test_full_disk_does_not_keep_a_stop_from_undoing(app, monkeypatch):
    undone = []
    monkeypatch.setattr(tools, "execute", lambda *a: {"ok": True, "error": None, "response": {}})
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    m.decide("admin", "p1", True)
    until(lambda: m.view()["session"]["proposals"][0]["state"] == "active")
    ok = [False]

    def remove(self, target, ip, *a, **k):
        if not ok[0]:
            raise OSError(28, "No space left on device")
        undone.append(ip)
        return {"ok": True, "error": None}
    monkeypatch.setattr(ids.BlockManager, "remove", remove)
    real = Path.write_text
    monkeypatch.setattr(Path, "write_text", lambda self, *a, **k: (_ for _ in ()).throw(OSError(28, "No space left on device"))
                        if self.parent.name == "agent" else real(self, *a, **k))
    m.stop_experiment("admin")
    assert m.s["experiment_status"] == "stopped" and not undone  # still blocked, and FAC knows it
    ok[0] = True
    m.stop_experiment("admin")  # the button works a second time
    assert undone == [BLOCK["ip"]]


def test_tool_budget_ends_the_session(app, monkeypatch):
    m = start(app, calls=2)
    monkeypatch.setitem(tools.TOOLS, "get_blocks", tools.ToolDef("observe", tools.NoArgs, "", lambda c, a: {}))
    tok = m.token
    m.call(tok, "get_blocks", {})
    m.call(tok, "get_blocks", {})
    with pytest.raises(AgentError):
        m.call(tok, "get_blocks", {})
    assert m.s["end_reason"] == "budget_tool_calls" and m.token is None


def test_stop_does_not_wait_for_the_agent(app, fake):
    fake.script = "import time; time.sleep(60)"
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.proc)
    p, d, t0 = m.proc, m.workdir, time.time()
    m.stop_ai("admin")
    assert time.time() - t0 < 1 and m.s["status"] == "ended"
    until(lambda: p.poll() is not None and not d.exists(), 5)


def test_result_of_a_running_tool_is_dropped_after_stop(app, monkeypatch):
    m = start(app)
    tok = m.token
    monkeypatch.setitem(tools.TOOLS, "get_blocks", tools.ToolDef("observe", tools.NoArgs, "", lambda c, a: m.stop_ai("admin") or {"x": 1}))
    with pytest.raises(AgentError):
        m.call(tok, "get_blocks", {})


@pytest.mark.parametrize("script,code", [
    ("import sys; sys.stderr.write('Not logged in. Please run /login'); sys.exit(1)", "auth"),
    ("import json; print(json.dumps({'type':'result','subtype':'success','is_error':True,'result':'usage limit reached','api_error_status':429}))", "usage_limit"),
    ("print('{}')", "provider_error")])
def test_provider_failure_is_shown_and_retry_works(app, fake, script, code):
    good, fake.script = fake.script, script
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: m.s["error"] and not m.turning)
    assert m.s["connection"] == "error" and m.s["error"]["code"] == code and m.active
    fake.script = good
    m.message("admin", "again")
    until(lambda: m.s["connection"] == "connected" and not m.turning)
    assert m.s["error"] is None


def test_violation_stops_the_session(app, fake):
    fake.script = "import json,time; print(json.dumps({'type':'system','subtype':'init','tools':['Bash']}), flush=True); time.sleep(30)"
    m = app.state.agent
    m.start("admin", "claude", "exp", "objective", 5, 20, "ko", "http://127.0.0.1:1", None)
    until(lambda: not m.active)
    assert m.s["end_reason"] == "violation"


def test_restart_ends_the_session_and_keeps_the_record(app, data_dir):
    m = start(app)
    m.call(m.token, "propose_block_address", BLOCK)
    again = create_app(data_dir).state.agent  # a new process reads the same data directory
    assert again.s["id"] == m.s["id"] and again.s["end_reason"] == "server_restart" and again.token is None
    assert again.s["proposals"][0]["state"] == "cancelled" and again.view()["recovery"]["baseline_available"]
    assert again.record(m.s["id"])["format"] == "hacknyang-experiment/1"


def test_an_unreadable_ai_record_does_not_stop_fac(app, data_dir, monkeypatch):
    start(app)
    monkeypatch.setattr(ids.BlockManager, "list", lambda *a, **k: 1 / 0)
    again = create_app(data_dir)
    assert again.state.agent.s is None and TestClient(again).get("/api/me").status_code in (200, 401)


def test_proposal_text_is_validated():
    for bad in ({"ip": "203.0.113.80; reboot"}, {"minutes": 600}, {"evidence": []}, {"target": "host"}):
        with pytest.raises(Exception):
            a = tools.BlockAddress.model_validate(BLOCK | bad)
            assert re.fullmatch(r"[0-9a-f.:]+", a.ip)
    with pytest.raises(ValueError):
        tools.AddPolicy.model_validate({**P, "name": 'x"; flush ruleset', "action": "drop"})


# ------------------------------------------------------------------ fac-mcp adapter over HTTPS (as installed)

@pytest.mark.parametrize("trusted", [True, False])
def test_adapter_speaks_mcp_and_pins_the_certificate(app, monkeypatch, tmp_path, trusted):
    """The real adapter process, the official MCP client, a self-signed FAC certificate."""
    import socket
    import subprocess
    import threading

    import anyio
    import uvicorn
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    def cert(name):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=fac", "-keyout",
                        str(tmp_path / f"{name}.key"), "-out", str(tmp_path / f"{name}.pem")], check=True, capture_output=True)
        return str(tmp_path / f"{name}.pem")

    served, other = cert("served"), cert("other")
    monkeypatch.setitem(tools.TOOLS, "get_blocks", tools.ToolDef("observe", tools.NoArgs, "d", lambda c, a: {"active": ["nyang"]}))
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", lifespan="off",
                                        ssl_certfile=served, ssl_keyfile=served[:-3] + "key"))
    threading.Thread(target=srv.run, daemon=True).start()
    until(lambda: srv.started)
    m = start(app)
    conn = tmp_path / "conn.json"
    conn.write_text(json.dumps({"url": f"https://127.0.0.1:{port}", "token": m.token, "cafile": served if trusted else other}))

    async def talk():
        async with stdio_client(StdioServerParameters(command=sys.executable, args=["-I", str(session.ADAPTER), str(conn)])) as (r, w):
            async with ClientSession(r, w) as c:
                await c.initialize()
                res = await c.call_tool("get_blocks", {})
                bad = await c.call_tool("get_blocks", {"target": "host"})
                names = {t.name for t in (await c.list_tools()).tools} if trusted else set()
                return res, bad, names

    res, bad, names = anyio.run(talk)
    srv.should_exit = True
    assert bad.is_error
    if trusted:
        assert names == set(tools.TOOLS) and not res.is_error and "nyang" in res.content[0].text
    else:
        assert res.is_error and "not reachable" in res.content[0].text and m.s["metrics"]["tool_calls"] == 0


# ------------------------------------------------------------------ the real Lab

@pytest.fixture(scope="module")
def labdir(tmp_path_factory):
    d = tmp_path_factory.mktemp("ab")
    assert lab.create(d)["ok"]
    yield d
    lab.destroy(d)


@pytest.fixture
def real(labdir, fake, monkeypatch):
    monkeypatch.setattr("fac.app.AUTH_DISABLED", False)
    a = create_app(labdir)
    am: ApplyManager = a.state.am
    if am.pending:
        am.rollback()
    from fac.defaults import default_config
    assert am.apply_config(default_config(), "admin", "base", "lab", 0)["ok"]
    if a.state.agent.s and a.state.agent.s["experiment_status"] == "running":
        a.state.agent.stop_experiment("admin")
    yield a
    if a.state.agent.s["experiment_status"] == "running":
        a.state.agent.stop_experiment("admin")
    a.state.agent.shutdown()


DROP_ALL = {**P, "name": "block everything", "action": "drop"}


@needs_root
def test_lab_blocking_everything_is_rolled_back(real):
    m = start(real)
    before = tools.config_hash(live_config(real.state.store, "lab"))
    cand = real.state.store.candidate().model_dump()
    m.call(m.token, "propose_add_policy", DROP_ALL)
    m.decide("admin", "p1", True)
    until(lambda: m.s["proposals"][0]["state"] == "rolled_back", 60)
    assert "lan_web" in m.s["proposals"][0]["availability"]["regressions"]
    assert tools.config_hash(live_config(real.state.store, "lab")) == before and real.state.am.pending is None
    assert tools.availability()["services"]["lan_web"]["ok"]
    assert real.state.store.candidate().model_dump() == cand  # the administrator's draft is never touched


@needs_root
def test_lab_confirm_then_restore_baseline(real):
    m = start(real)
    base = m.s["baseline"]["hash"]
    m.call(m.token, "propose_update_policy", {**P, "policy_id": 10, "log": True})
    m.decide("admin", "p1", True)
    until(lambda: m.s["proposals"][0]["state"] == "applied" and m.s["proposals"][0]["availability"], 60)
    assert real.state.am.confirm("admin")["ok"]
    until(lambda: m.s["proposals"][0]["state"] == "confirmed")
    r = m.stop_experiment("admin")
    assert r["kept"] == ["p1"] and m.view()["recovery"]["configuration_changed"]
    assert m.restore_baseline("admin")["ok"] and not m.view()["recovery"]["configuration_changed"]
    assert tools.config_hash(live_config(real.state.store, "lab")) == base


@needs_root
def test_lab_stop_experiment_undoes_unconfirmed_apply(real):
    m = start(real)
    m.call(m.token, "propose_update_policy", {**P, "policy_id": 10, "log": True})
    m.decide("admin", "p1", True)
    until(lambda: m.s["proposals"][0]["state"] == "applied" and m.s["proposals"][0]["availability"], 60)
    m.stop_ai("admin")
    assert real.state.am.pending  # Stop AI leaves the change and its rollback timer alone
    assert m.stop_experiment("admin")["undone"] == ["p1"] and real.state.am.pending is None


@needs_root
def test_lab_block_protects_the_firewall_and_is_undone(real):
    m = start(real)
    for ip in ("192.168.10.1", "203.0.113.1", "127.0.0.1"):
        with pytest.raises(tools.ToolError):
            m.call(m.token, "propose_block_address", BLOCK | {"ip": ip})
    m.call(m.token, "propose_block_address", BLOCK)
    m.decide("admin", "p1", True)
    until(lambda: m.s["proposals"][0]["availability"], 60)
    b = ids.BlockManager(m.c.data_dir)
    assert [x["in_kernel"] for x in b.list("lab")["active"]] == [True]
    assert m.stop_experiment("admin")["undone"] == ["p1"] and not b.list("lab")["active"]


@needs_root
def test_lab_unconfirmed_change_times_out(real, monkeypatch):
    monkeypatch.setattr(session, "CONFIRM_SEC", 4)
    m = start(real)
    m.call(m.token, "propose_update_policy", {**P, "policy_id": 10, "log": True})
    m.decide("admin", "p1", True)
    until(lambda: m.s["proposals"][0]["state"] == "rolled_back", 40)
    assert tools.config_hash(live_config(real.state.store, "lab")) == m.s["baseline"]["hash"]


@needs_root
def test_lab_failed_rollback_stays_open_until_the_kernel_is_restored(real, monkeypatch):
    m, am = start(real), real.state.am
    m.call(m.token, "propose_update_policy", {**P, "policy_id": 10, "enabled": False})
    assert m.s["proposals"][0]["before"] == {"policy": "LAN-to-Internet-Web", "enabled": True}
    m.decide("admin", "p1", True)
    until(lambda: m.s["proposals"][0]["state"] == "applied", 60)
    real_rollback = am.rollback
    monkeypatch.setattr(am, "rollback", lambda *a, **k: {"ok": False, "error": "nft failed"})
    until(lambda: m.s["proposals"][0]["state"] == "rollback_failed", 60)  # it blocked normal services, so FAC undoes it
    assert m.view()["recovery"]["open_changes"] == ["p1"]
    with pytest.raises(tools.ToolError):
        m.call(m.token, "propose_block_address", BLOCK)
    monkeypatch.setattr(am, "rollback", real_rollback)
    real_rollback("admin")
    runner.run(["nft", "flush", "chain", "inet", "fac", "forward"], ns="fac-fw")  # saved files equal, kernel not
    m.stop_ai("admin")
    r = m.restore_baseline("admin")
    assert r["ok"] and not m.view()["recovery"]["open_changes"]
    assert "fac:pol:10" in system.get_ruleset("fac-fw")["text"] and tools.availability()["services"]["lan_web"]["ok"]


@needs_root
def test_lab_the_block_of_a_person_survives_the_ai(real):
    m, b = start(real), ids.BlockManager(real.state.agent.c.data_dir)
    b.add("lab", BLOCK["ip"], timeout=0, user="admin")
    with pytest.raises(tools.ToolError, match="already blocked"):
        m.call(m.token, "propose_block_address", BLOCK)
    b.remove("lab", BLOCK["ip"])
    m.call(m.token, "propose_block_address", BLOCK)
    m.decide("admin", "p1", True)
    until(lambda: m.s["proposals"][0]["availability"], 60)
    b.add("lab", BLOCK["ip"], timeout=0, user="admin")  # a person makes it permanent
    assert m.stop_experiment("admin")["undone"] == ["p1"]
    assert [(x["source"], x["in_kernel"]) for x in b.list("lab")["active"]] == [("manual", True)]
    b.remove("lab", BLOCK["ip"])

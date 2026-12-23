"""Provider adapters: how to find, run and read Claude Code and Codex CLI.

FAC does not hold provider credentials. A CLI is run as a non-root OS account in
which the operator has already logged in. The agent process gets the ``fac-mcp``
tools and nothing else: no shell, no file tools, no user or project settings,
a minimal environment and an empty working directory.
"""
from __future__ import annotations

import json
import os
import pwd
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from ..engine.runner import SAFE_PATH

PRODUCT_DIR = Path(__file__).resolve().parents[3]
ADAPTER = Path(__file__).with_name("mcp_server.py")
MCP_OK = (None, "connected", "pending")  # states Claude Code reports at the start of a turn
TOOL_PREFIX = "mcp__fac__"


class AgentError(Exception):
    """``code`` is stable (the GUI translates it), ``message`` is for people."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


# ------------------------------------------------------------------ the OS account of the agent

@dataclass(frozen=True)
class AgentUser:
    name: str
    uid: int
    gid: int
    home: str
    switch: bool  # FAC runs as root and must drop to this account


def _can_write(path: Path, uid: int, gids: list[int]) -> bool:
    st = path.stat()
    return bool(st.st_uid == uid or (st.st_gid in gids and st.st_mode & stat.S_IWGRP) or st.st_mode & stat.S_IWOTH)


def _writable_program_path(uid: int, gids: list[int]) -> Path | None:
    """First program path the agent account could change or replace: code root runs, or the console
    files the administrator's browser runs (enough to approve its own proposals)."""
    tops = {PRODUCT_DIR, Path(sys.prefix), Path(os.environ.get("FAC_FRONTEND") or PRODUCT_DIR).resolve()}
    for d in {d for top in tops for d in (top, *top.parents)}:  # a writable parent can replace what is below it
        if _can_write(d, uid, gids) and not (d.stat().st_mode & stat.S_ISVTX and d.stat().st_uid != uid):
            return d
    files = (Path(d, n) for top in tops for d, _, names in os.walk(top) for n in (".", *names))
    return next((p for p in (*files, Path(sys.executable).resolve()) if p.exists() and _can_write(p, uid, gids)), None)


def agent_user() -> AgentUser:
    """Root never runs a provider CLI: the operator names the account (FAC_AGENT_USER)."""
    if os.geteuid() != 0:
        p = pwd.getpwuid(os.geteuid())
        return AgentUser(p.pw_name, p.pw_uid, p.pw_gid, p.pw_dir, False)
    name = os.environ.get("FAC_AGENT_USER", "")
    if not name:
        raise AgentError("agent_user_unset", "set FAC_AGENT_USER to the OS account in which the provider CLI is logged in")
    try:
        p = pwd.getpwnam(name)
    except KeyError:
        raise AgentError("agent_user_unknown", f"FAC_AGENT_USER: no such account: {name}")
    if p.pw_uid == 0:
        raise AgentError("agent_user_root", "FAC_AGENT_USER must not be root")
    gids = os.getgrouplist(p.pw_name, p.pw_gid)
    bad = _writable_program_path(p.pw_uid, gids)
    if bad:
        raise AgentError("agent_user_owns_product", f"account {name} can modify {bad}; the FAC program must belong to root "
                                                    f"(sudo chown -R root:root {PRODUCT_DIR}; sudo chmod -R go-w {PRODUCT_DIR})")
    return AgentUser(p.pw_name, p.pw_uid, p.pw_gid, p.pw_dir, True)


def spawn_args(user: AgentUser) -> dict:
    """Popen arguments: drop privileges and pass a minimal environment (no CLAUDE_CODE_*, FAC_*, keys)."""
    env = {"HOME": user.home, "USER": user.name, "LOGNAME": user.name, "LANG": "C.UTF-8",
           "PATH": f"{user.home}/.local/bin:{SAFE_PATH}",
           "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"}  # no telemetry, only the model API
    for k in ("HTTPS_PROXY", "NO_PROXY"):
        if os.environ.get(k):
            env[k] = os.environ[k]
    kw: dict = {"env": env}
    if user.switch:
        kw |= {"user": user.uid, "group": user.gid, "extra_groups": []}
    return kw


def _adapter_runs(user: AgentUser) -> None:
    """The CLI starts fac-mcp as the agent account: can that account run it?"""
    r = subprocess.run(spawn_argv([sys.executable, "-I", "-c", "import sys, mcp; open(sys.argv[1]).close()", str(ADAPTER)]),
                       capture_output=True, text=True, timeout=20, cwd="/", stdin=subprocess.DEVNULL, **spawn_args(user))
    if "No module named 'mcp'" in r.stderr:
        raise AgentError("mcp", "the fac-mcp adapter is not installed (sudo ./install.sh --with-agent)")
    if r.returncode:
        raise AgentError("mcp", f"account {user.name} cannot run the fac-mcp adapter ({''.join(r.stderr.strip().splitlines()[-1:])[:200]}); "
                                f"it must be able to read the program (sudo chmod a+rx {PRODUCT_DIR}; "
                                f"sudo chmod -R a+rX {PRODUCT_DIR}/backend {PRODUCT_DIR}/.venv)")


def spawn_argv(argv: list[str]) -> list[str]:
    """no_new_privs: sudo and other setuid programs stay without effect for everything the CLI starts."""
    return ["/usr/bin/setpriv", "--no-new-privs", "--", *argv]


# ------------------------------------------------------------------ errors

_ERRORS = (  # first match wins; text reported by the CLIs
    ("mcp", r"required MCP servers? failed"),
    ("usage_limit", r"usage limit|rate.?limit|quota|too many requests|\b429\b|limit reached|insufficient credits"),
    ("auth", r"not logged in|please run /login|log ?in again|unauthorized|\b401\b|authentication|invalid api key|token.*expired"),
    ("network", r"network|connection (refused|error|reset|closed)|could ?n.t connect|failed to connect|could not resolve|dns|timed? ?out|"
                r"unreachable|stream disconnected|proxy|tunnel|ECONN|ENOTFOUND|error sending request|routing discovery failed"),
    ("overloaded", r"overloaded|\b529\b|\b503\b|at capacity"),
)


def classify(text: str) -> str:
    return next((code for code, rx in _ERRORS if re.search(rx, text or "", re.I)), "provider_error")


# ------------------------------------------------------------------ adapters

@dataclass
class Turn:
    """Everything a provider needs to start one turn."""
    python: str
    adapter: str          # path of mcp_server.py
    workdir: Path         # owned by the agent account; holds the adapter configuration
    system: str
    thread_id: str | None  # provider conversation to resume


class Provider:
    """``parse`` maps one JSONL line to common events:
    {"t": "ready", "thread", "model", "mcp"} | {"t": "text", "text"} | {"t": "tool", "name"} |
    {"t": "usage", ...} | {"t": "error", "code", "message"} | {"t": "violation", "what"} | {"t": "done"}.
    Model reasoning is never forwarded."""
    id = ""
    label = ""
    binary = ""

    def path(self, user: AgentUser) -> str | None:
        for d in (f"{user.home}/.local/bin", "/usr/local/bin", "/usr/bin"):
            p = f"{d}/{self.binary}"
            if os.access(p, os.X_OK):
                return p
        return None

    def _run(self, user: AgentUser, args: list[str]) -> subprocess.CompletedProcess:
        return subprocess.run(spawn_argv([self.path(user), *args]), capture_output=True, text=True, timeout=20, cwd="/",
                              stdin=subprocess.DEVNULL, **spawn_args(user))

    def check(self) -> dict:
        """Installed? version? logged in? Account names and e-mail addresses are dropped here."""
        out = {"id": self.id, "label": self.label, "installed": False, "version": None, "logged_in": False,
               "auth": None, "error": None, "account": None}
        try:
            user = agent_user()
            out["account"] = user.name
            if not self.path(user):
                return out | {"error": {"code": "not_installed", "message": f"{self.binary} not found for account {user.name}"}}
            out["installed"] = True
            m = re.search(r"\d+\.\d+\.\d+", self._run(user, ["--version"]).stdout)
            out["version"] = m.group(0) if m else None
            out["logged_in"], out["auth"] = self._auth(user)
            if not out["logged_in"]:
                out["error"] = {"code": "auth", "message": f"{self.binary} is not logged in for account {user.name}"}
            else:
                _adapter_runs(user)
        except AgentError as e:
            out["error"] = {"code": e.code, "message": e.message}
        except (OSError, subprocess.SubprocessError) as e:
            out["error"] = {"code": "provider_error", "message": type(e).__name__}
        return out

    def _auth(self, user: AgentUser) -> tuple[bool, str | None]:
        raise NotImplementedError

    def command(self, t: Turn) -> list[str]:
        raise NotImplementedError

    def parse(self, d: dict) -> list[dict]:
        raise NotImplementedError


class Claude(Provider):
    # https://code.claude.com/docs/en/headless
    id, label, binary = "claude", "Claude Code", "claude"

    def _auth(self, user):
        try:
            d = json.loads(self._run(user, ["auth", "status"]).stdout)
        except ValueError:
            return False, None
        kind = {"claude.ai": "subscription", "api_key": "api_key"}.get(d.get("authMethod"), "other")
        return bool(d.get("loggedIn")), kind if d.get("loggedIn") else None

    def command(self, t):
        cfg = t.workdir / "mcp.json"
        args = [self.binary, "-p", "--output-format", "stream-json", "--verbose", "--mcp-config", str(cfg),
                "--strict-mcp-config", "--tools", "", "--allowedTools", "mcp__fac", "--permission-mode", "dontAsk",
                "--setting-sources", "", "--disable-slash-commands", "--system-prompt", t.system]
        return args + (["--resume", t.thread_id] if t.thread_id else [])

    def parse(self, d):
        kind = d.get("type")
        if kind == "system" and d.get("subtype") == "init":
            extra = [x for x in d.get("tools", []) if not x.startswith(TOOL_PREFIX)]
            if extra:
                return [{"t": "violation", "what": f"built-in tools are active: {', '.join(extra)[:200]}"}]
            mcp = next((s.get("status") for s in d.get("mcp_servers", []) if s.get("name") == "fac"), None)
            return [{"t": "ready", "thread": d.get("session_id"), "model": d.get("model"), "mcp": mcp}]
        if kind == "assistant" and not d.get("error"):
            out = []
            for b in d.get("message", {}).get("content", []):
                if b.get("type") == "text" and b.get("text", "").strip():
                    out.append({"t": "text", "text": b["text"].strip()})
                elif b.get("type") == "tool_use":
                    out.append({"t": "tool", "name": b.get("name", "").removeprefix(TOOL_PREFIX)})
            return out
        if kind == "rate_limit_event" and d.get("rate_limit_info", {}).get("status") == "rejected":
            return [{"t": "error", "code": "usage_limit", "message": "provider usage limit reached"}]
        if kind == "result":
            u = d.get("usage") or {}
            out = [{"t": "usage", "input": sum(u.get(k) or 0 for k in ("input_tokens", "cache_creation_input_tokens",
                                                                       "cache_read_input_tokens")),
                    "output": u.get("output_tokens") or 0, "cost_usd": d.get("total_cost_usd")}]
            if d.get("is_error"):
                msg = str(d.get("result") or "; ".join(d.get("errors") or []) or d.get("subtype"))
                out.append({"t": "error", "code": classify(f"{d.get('api_error_status') or ''} {msg}"), "message": msg[:300]})
            return out + [{"t": "done"}]
        return []


class Codex(Provider):
    # https://developers.openai.com/codex/noninteractive
    id, label, binary = "codex", "Codex CLI", "codex"

    def _auth(self, user):
        r = self._run(user, ["login", "status"])
        text = r.stdout + r.stderr
        if r.returncode or not re.search(r"logged in using", text, re.I):
            return False, None
        return True, "subscription" if "chatgpt" in text.lower() else "api_key"

    # Everything the CLI offers besides MCP is switched off. What remains (measured on 0.174.0 by reading the
    # request it sends): a V8 isolate without file system or network that calls the MCP tools, a clock, and
    # apply_patch, which the read-only sandbox refuses and ``parse`` treats as a violation.
    OFF = ("shell_tool", "unified_exec", "apps", "plugins", "multi_agent", "multi_agent_v2", "browser_use", "computer_use",
           "image_generation", "view_image", "in_app_browser", "hooks", "goals", "sleep_tool", "tool_suggest", "worktrees",
           "skill_mcp_dependency_install")
    SET = ('sandbox_mode="read-only"', 'approval_policy="never"', 'web_search="disabled"', "agents.enabled=false",
           "skills.include_instructions=false", "tools.experimental_request_user_input.enabled=false",
           "analytics.enabled=false", "mcp_servers.fac.required=true", 'mcp_servers.fac.default_tools_approval_mode="approve"',
           "mcp_servers.fac.tool_timeout_sec=100")
    FORBIDDEN = ("command_execution", "file_change", "web_search", "collab_tool_call")

    def command(self, t):
        q = json.dumps  # JSON strings and string arrays are valid TOML
        settings = [*self.SET, f"mcp_servers.fac.command={q(t.python)}", f"developer_instructions={q(t.system, ensure_ascii=False)}",
                    f"mcp_servers.fac.args={q(['-I', t.adapter, str(t.workdir / 'conn.json')])}"]
        opts = ["--json", "--ignore-user-config", "--ignore-rules", "--skip-git-repo-check",
                *(x for f in self.OFF for x in ("--disable", f)), *(x for c in settings for x in ("-c", c))]
        return [self.binary, "exec", *(["resume", *opts, t.thread_id] if t.thread_id else opts), "-"]

    def parse(self, d):
        kind, item = d.get("type"), d.get("item") or {}
        if kind == "thread.started":
            return [{"t": "ready", "thread": d.get("thread_id")}]
        if item.get("type") in self.FORBIDDEN:
            return [{"t": "violation", "what": f"{item['type']} outside fac-mcp"}]
        if kind == "item.started" and item.get("type") == "mcp_tool_call":
            return [{"t": "tool", "name": item.get("tool", "")}]
        if kind == "item.completed" and item.get("type") == "agent_message" and item.get("text", "").strip():
            return [{"t": "text", "text": item["text"].strip()}]
        if kind == "turn.completed":
            u = d.get("usage") or {}
            return [{"t": "usage", "input": u.get("input_tokens"), "output": u.get("output_tokens"), "cost_usd": None}, {"t": "done"}]
        if kind == "turn.failed":
            msg = str((d.get("error") or {}).get("message") or "turn failed")
            return [{"t": "error", "code": classify(msg), "message": msg[:300]}]
        return []


PROVIDERS: dict[str, Provider] = {p.id: p for p in (Claude(), Codex())}

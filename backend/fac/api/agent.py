"""AI Agent Boarding API. Two callers, never mixed:

* administrators (login cookie + CSRF header): sessions, decisions, stop, recovery;
* the ``fac-mcp`` adapter (bearer token of the running session): ``/tools`` only.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from ..agent import tools
from ..agent.providers import PROVIDERS, AgentError
from ..agent.session import Manager
from ..deps import Ctx, current_user

router = APIRouter(prefix="/api/agent", tags=["agent"])


def setup(app) -> None:
    st = app.state
    st.agent = Manager(Ctx(st.store, st.am, Path(st.data_dir)))
    st.agent_providers = {}
    app.router.on_shutdown.append(st.agent.shutdown)


def manager(request: Request) -> Manager:
    return request.app.state.agent


def agent_token(request: Request, m: Manager = Depends(manager)) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        current_user(request)  # 401 without login, 403 without the CSRF header
        raise HTTPException(403, "only the boarded agent may use this")
    try:
        m.authorize(token)
    except AgentError as e:
        raise HTTPException(401, e.message)
    return token


def _do(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except AgentError as e:
        raise HTTPException(409, {"code": e.code, "message": e.message})


class StartReq(BaseModel):
    provider: Literal["claude", "codex"]
    experiment: str = Field(min_length=1, max_length=80)
    objective: str = Field(min_length=3, max_length=2000)
    minutes: int = Field(default=15, ge=1, le=60)
    max_tool_calls: int = Field(default=60, ge=1, le=200)
    lang: Literal["ko", "en"] = "ko"
    consent: Literal[True]  # Lab observations are sent to the provider, using the operator's own CLI login


class ProviderReq(BaseModel):
    provider: Literal["claude", "codex"]


class MessageReq(BaseModel):
    text: str = Field(min_length=1, max_length=2000)


class OwnerReq(BaseModel):
    owner: Literal["user", "ai"]


class DecisionReq(BaseModel):
    approve: bool
    key: str  # of the proposal on the screen (state -> session.proposals[].key)


# ------------------------------------------------------------------ administrators

@router.get("/state")
def state(request: Request, since: int = 0, m: Manager = Depends(manager), u: str = Depends(current_user)):
    return m.view(since) | {"providers": [request.app.state.agent_providers.get(p.id) or {"id": p.id, "label": p.label, "checked": False}
                                          for p in PROVIDERS.values()],
                            "login_required": request.app.state.auth_disabled}


@router.post("/providers/check")
def provider_check(body: ProviderReq, request: Request, u: str = Depends(current_user)):
    r = PROVIDERS[body.provider].check() | {"checked": True}
    request.app.state.agent_providers[body.provider] = r
    return r


@router.post("/session")
def session_start(body: StartReq, request: Request, m: Manager = Depends(manager), u: str = Depends(current_user)):
    if request.app.state.auth_disabled:  # the tool boundary relies on the administrator API being closed
        raise HTTPException(409, {"code": "login_disabled", "message": "AI mode needs FAC login (FAC_AUTH=on)"})
    host, port = request.scope["server"]
    if not port:
        raise HTTPException(409, {"code": "no_tcp", "message": "FAC must listen on TCP for fac-mcp"})
    tls = os.environ.get("FAC_TLS") == "1"
    url = f"{'https' if tls else 'http'}://{'[' + host + ']' if ':' in host else host}:{port}"
    _do(m.start, u, body.provider, body.experiment, body.objective, body.minutes, body.max_tool_calls, body.lang, url,
        os.environ.get("FAC_TLS_CERT") if tls else None)
    return m.view()


@router.post("/session/message")
def session_message(body: MessageReq, m: Manager = Depends(manager), u: str = Depends(current_user)):
    _do(m.message, u, body.text)
    return {"ok": True}


@router.post("/session/owner")
def session_owner(body: OwnerReq, m: Manager = Depends(manager), u: str = Depends(current_user)):
    _do(m.set_owner, u, body.owner)
    return m.view()


@router.post("/session/stop")
def session_stop(m: Manager = Depends(manager), u: str = Depends(current_user)):
    m.stop_ai(u)
    return m.view()


@router.post("/experiment/stop")
def experiment_stop(m: Manager = Depends(manager), u: str = Depends(current_user)):
    return _do(m.stop_experiment, u)


@router.post("/experiment/restore")
def experiment_restore(m: Manager = Depends(manager), u: str = Depends(current_user)):
    return _do(m.restore_baseline, u)


@router.post("/proposals/{pid}")
def proposal_decide(pid: str, body: DecisionReq, m: Manager = Depends(manager), u: str = Depends(current_user)):
    return _do(m.decide, u, pid, body.approve, body.key)


@router.post("/mission/start")
def mission_start(m: Manager = Depends(manager), u: str = Depends(current_user)):
    _do(m.mission_start, u)
    return {"ok": True}


@router.post("/mission/verify")
def mission_verify(m: Manager = Depends(manager), u: str = Depends(current_user)):
    return _do(m.mission_verify, u)


@router.get("/experiments")
def experiments(m: Manager = Depends(manager), u: str = Depends(current_user)):
    return {"experiments": m.experiments()}


@router.get("/experiments/{sid}")
def experiment_record(sid: str, m: Manager = Depends(manager), u: str = Depends(current_user)):
    import re
    if not re.fullmatch(r"s-\d{8}-\d{6}-[0-9a-f]{4}", sid):
        raise HTTPException(404, "no such record")
    try:
        return m.record(sid)
    except AgentError as e:
        raise HTTPException(404, e.message)


# ------------------------------------------------------------------ the boarded agent

@router.get("/tools")
def tool_list(token: str = Depends(agent_token)):
    return {"tools": tools.catalog()}


@router.post("/tools/{name}")
def tool_call(name: str, args: dict, m: Manager = Depends(manager), token: str = Depends(agent_token)):
    try:
        return m.call(token, name, args)
    except AgentError as e:
        raise HTTPException(401, e.message)
    except tools.ToolError as e:
        raise HTTPException(400, str(e))

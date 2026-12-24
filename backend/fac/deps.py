"""Shared FastAPI dependencies for feature routers (``fac/api/*.py``)."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import HTTPException, Request

Target = Literal["host", "lab"]
SESSION_HEADER = "x-fac-session"


def _public_name(host: str) -> bool:
    """True for a DNS name with a dot. Without a login, only addresses and local names may be used:
    a web page could otherwise point its own domain at 127.0.0.1 and use this API (DNS rebinding)."""
    name = urlsplit("//" + host).hostname or ""
    try:
        ipaddress.ip_address(name)
        return False
    except ValueError:
        return "." in name


def current_user(request: Request) -> str:
    """Authenticated user; mutating requests must carry ``X-FAC-Request: 1`` (CSRF)."""
    st = request.app.state
    if st.auth_disabled:
        if _public_name(request.headers.get("host", "")):
            raise HTTPException(403, "login is off: open FAC by address or as localhost")
        u = "admin"
    else:
        u = st.auth.check(request.headers.get(SESSION_HEADER))
        if not u:
            raise HTTPException(401, "login required")
    if request.method not in ("GET", "HEAD") and request.headers.get("x-fac-request") != "1":
        raise HTTPException(403, "missing X-FAC-Request header")
    if request.client:
        from .engine import network
        network.note_mgmt_client(request.client.host)
        network.note_mgmt_ip((request.scope.get("server") or (None,))[0])  # the local address the GUI is used through
    return u


@dataclass
class Ctx:
    store: object       # fac.store.Store
    am: object          # fac.engine.apply.ApplyManager
    data_dir: Path


def ctx(request: Request) -> Ctx:
    st = request.app.state
    return Ctx(st.store, st.am, st.data_dir)

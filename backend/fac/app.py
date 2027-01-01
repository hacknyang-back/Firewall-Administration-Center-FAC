"""HackNyang FAC - REST API + static GUI server (FastAPI)."""
from __future__ import annotations

import os
import shlex
import time
from collections import OrderedDict
from pathlib import Path
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware
from pydantic import BaseModel, Field, ValidationError, field_validator

from . import __version__
from .auth import Auth
from .deps import SESSION_HEADER, current_user
from .compiler import services as svc
from .compiler.nft import CompileError, compile_config, for_target
from .engine import capture as cap
from .engine import ids, lab, network, runner, system
from .engine.apply import ApplyManager, target_ns
from .engine.simulator import Packet, not_evaluated, simulate
from .models import HOST_RE, IP_TEXT_RE, FacConfig, _ip
from .store import DRAFT, Store

DATA_DIR = Path(os.environ.get("FAC_DATA_DIR", "/var/lib/fac"))
FRONTEND = Path(os.environ.get("FAC_FRONTEND", Path(__file__).resolve().parents[2] / "frontend"))
AUTH_DISABLED = os.environ.get("FAC_AUTH", "on") == "off"

Target = Literal["host", "lab"]

SECTIONS = {  # section -> key attribute
    "zones": "name", "addresses": "name", "services": "name", "policies": "id", "nat": "id",
    "interfaces": "name", "routes": "destination",
}
SINGLETONS = {"settings", "qos", "dns_filter", "wireguard", "ips", "app_control", "analytics"}


# Largest request FAC reads. The biggest legitimate one is a pasted block list (5 MB of text, dnsfilter.MAX_IMPORT_BYTES).
MAX_BODY = 16 * 1024 * 1024
MAX_BODY_ANONYMOUS = 64 * 1024
MAX_CONNECTIONS_TRACKED = 4096


class BodyLimit:
    """Refuse a request body that is too large before it is read into memory (ASGI middleware, outermost)."""

    def __init__(self, app, known):
        self.app, self.known = app, known  # known(session token) -> is somebody logged in?

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        head = dict(scope["headers"])
        limit = MAX_BODY if self.known(head.get(SESSION_HEADER.encode(), b"").decode("latin-1")) else MAX_BODY_ANONYMOUS
        refuse = JSONResponse({"detail": f"request body larger than {limit} bytes"}, status_code=413)
        size = head.get(b"content-length", b"0")
        if not size.isdigit() or int(size) > limit:
            return await refuse(scope, receive, send)
        seen = 0

        async def counted():  # a chunked body has no length in advance
            nonlocal seen
            m = await receive()
            seen += len(m.get("body", b""))
            return m if seen <= limit else {"type": "http.disconnect"}  # nobody gets to use half a body

        async def answer(m):
            if seen <= limit:
                await send(m)
            elif m["type"] == "http.response.start":
                await refuse(scope, receive, send)

        await self.app(scope, counted, answer)


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=1024)


class PwChange(BaseModel):
    current: str = Field(default="", max_length=1024)
    password: str = Field(max_length=1024)


class Move(BaseModel):
    id: int
    to_index: int


class ApplyReq(BaseModel):
    target: Target = "host"
    message: str = ""
    confirm_timeout: Optional[int] = Field(default=None, ge=0, le=3600)


class PendingReq(BaseModel):
    id: Optional[str] = None  # the apply this answer is about (apply/status -> pending.id)


class TargetReq(BaseModel):
    target: Target = "host"


class KillReq(BaseModel):
    target: Target = "host"
    proto: str = Field(pattern=r"^[A-Za-z0-9-]{1,12}$")
    src: str
    dst: str
    sport: Optional[str] = Field(default=None, pattern=r"^[0-9]{0,5}$")
    dport: Optional[str] = Field(default=None, pattern=r"^[0-9]{0,5}$")

    _a = field_validator("src", "dst")(lambda cls, v: _ip(v))


class SimReq(BaseModel):
    src: str
    dst: str
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    sport: int = 40000
    dport: Optional[int] = 80
    in_if: str
    target: Target = "host"
    use_running: bool = False

    _a = field_validator("src", "dst")(lambda cls, v: _ip(v))


class CapReq(BaseModel):
    iface: str = "any"
    filter: str = ""
    count: int = 50
    seconds: int = 10
    target: Target = "host"


class ProbeReq(BaseModel):
    src: Literal["fac-lan", "fac-wan", "fac-dmz"]
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    dst: str
    port: Optional[int] = None
    timeout: float = 2.0

    @field_validator("dst")
    @classmethod
    def _dst(cls, v: str) -> str:
        if not (IP_TEXT_RE.match(v) or HOST_RE.match(v)):
            raise ValueError("dst must be an address or a host name")
        return v


class ExtendReq(PendingReq):
    seconds: int = 60


REDACTED = "********"

# Inline styles stay allowed (the GUI sets element styles); scripts, frames,
# fetches and fonts only from FAC itself. Reports are framed by the GUI (same origin).
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
       "font-src 'self'; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'self'; "
       "form-action 'self'; frame-ancestors 'self'")
SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
    "Referrer-Policy": "no-referrer",
}


def redact(d: dict) -> dict:
    """Never hand secrets to the browser: the deprecated inline WireGuard
    private key (v0.1) is replaced by a marker (the key file stays 0600)."""
    w = d.get("wireguard") or {}
    if w.get("private_key"):
        w["private_key"] = REDACTED
    return d


def unredact(body: dict, current: FacConfig) -> dict:
    """A config sent back with the marker keeps the stored secret."""
    w = body.get("wireguard") if isinstance(body, dict) else None
    if isinstance(w, dict) and w.get("private_key") == REDACTED:
        w["private_key"] = current.wireguard.private_key
    return body


def create_app(data_dir: Path | None = None) -> FastAPI:
    data_dir = Path(data_dir or DATA_DIR)
    store = Store(data_dir)
    am = ApplyManager(store)
    auth = Auth(data_dir)
    # Swagger UI pulls its scripts from a CDN into the FAC origin: opt-in only (FAC_API_DOCS=1)
    docs = "/api/docs" if os.environ.get("FAC_API_DOCS") == "1" else None
    app = FastAPI(title="HackNyang FAC", version=__version__, docs_url=docs, redoc_url=None,
                  openapi_url="/api/openapi.json")
    app.state.store, app.state.am, app.state.auth = store, am, auth
    app.state.data_dir = data_dir
    app.state.auth_disabled = AUTH_DISABLED

    # ------------------------------------------------------------ auth
    user = current_user

    # client (address, port) -> [first request, last request] of its TCP connection. The server drops idle
    # connections after seconds, so an entry that was quiet for a minute belongs to a new connection.
    conns: OrderedDict[tuple, list[float]] = OrderedDict()  # quiet for longest first

    def _track_connection(client) -> None:
        now = time.time()
        old = conns.pop(client, None)
        conns[client] = [old[0] if old and now - old[1] < 60 else now, now]
        while len(conns) > MAX_CONNECTIONS_TRACKED or now - next(iter(conns.values()))[1] >= 60:
            conns.popitem(last=False)

    @app.middleware("http")
    async def _headers(request: Request, call_next):
        """API answers are live state: browsers must never reuse them from cache.
        Every answer carries the browser security headers (CSP: scripts only from FAC itself)."""
        if request.client:
            _track_connection(tuple(request.client))
        DRAFT.set(request.headers.get("x-fac-draft") == "edu")
        resp = await call_next(request)
        if am.pending and am.pending.target == "host":
            # established connections are accepted before any rule: make every request of the confirm
            # window open a new one, so that "the page still works" means "new access still works"
            resp.headers["Connection"] = "close"
        if "cache-control" not in resp.headers:
            # GUI files: ask every time (304 when unchanged), or a browser mixes old and new modules after an upgrade
            resp.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
        for k, v in SECURITY_HEADERS.items():
            if request.url.path != docs or k != "Content-Security-Policy":
                resp.headers.setdefault(k, v)
        if request.url.path.startswith("/api/"):  # the GUI edits the draft while it exists and the Lab is the target
            resp.headers["X-FAC-Draft"] = "open" if store.draft.exists() else "none"
        return resp

    @app.exception_handler(ValidationError)
    async def _ve(_req, exc: ValidationError):
        return JSONResponse({"detail": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]}, status_code=422)

    @app.exception_handler(ids.ListDamaged)
    async def _ld(_req, exc: ids.ListDamaged):
        return JSONResponse({"detail": str(exc)}, status_code=503)

    @app.exception_handler(ValueError)
    async def _vale(_req, exc: ValueError):
        return JSONResponse({"detail": str(exc)}, status_code=400)


    @app.post("/api/login")
    def login(body: Login, request: Request, response: Response):
        client = request.client.host if request.client else "?"
        _attempt(client, body.username, "login")
        tok = auth.login(body.username, body.password)
        if not tok:
            store.audit(body.username, "login", "failed", ok=False)
            raise HTTPException(401, "invalid credentials")
        auth.forgive(client)
        store.audit(body.username, "login")
        response.delete_cookie("fac_session")  # left by releases that used a cookie
        return {"ok": True, "user": body.username, "token": tok}

    def _attempt(client: str, who: str, action: str) -> None:
        wait, refused = auth.attempt(client), auth.refused.get(client, 0)
        # one audit line when it starts and one with the number when it is over, not one per attempt
        if refused and not wait:
            auth.refused.pop(client, None)
            store.audit("system", action, f"{refused} attempt(s) from {client} were refused while throttled", ok=False)
        if wait:
            if refused == 1:
                store.audit(who, action, f"throttled: too many failed attempts from {client}", ok=False)
            raise HTTPException(429, "too many failed attempts, try again later", headers={"Retry-After": str(wait)})

    @app.post("/api/logout")
    def logout(request: Request):
        if request.headers.get("x-fac-request") != "1":
            raise HTTPException(403, "missing X-FAC-Request header")
        auth.logout(request.headers.get(SESSION_HEADER))
        return {"ok": True}

    @app.get("/api/session")
    def session(request: Request):
        """Unauthenticated probe so the GUI can decide to show the login page without a 401."""
        u = "admin" if AUTH_DISABLED else auth.check(request.headers.get(SESSION_HEADER))
        return {"authenticated": bool(u), "user": u, "auth": not AUTH_DISABLED, "version": __version__}

    @app.get("/api/me")
    def me(u: str = Depends(user)):
        return {"user": u, "version": __version__, "auth": not AUTH_DISABLED,
                **({"classroom": True} if hasattr(app.state, "classroom") else {})}


    @app.post("/api/password")
    def password(body: PwChange, request: Request, u: str = Depends(user)):
        client = request.client.host if request.client else "?"
        _attempt(client, u, "password")
        if not auth.change_password(u, body.current, body.password, request.headers.get(SESSION_HEADER)):
            store.audit(u, "password", "wrong current password", ok=False)
            raise HTTPException(403, "the current password is wrong")
        auth.forgive(client)
        store.audit(u, "password")
        return {"ok": True}

    # ------------------------------------------------------------ config CRUD
    @app.get("/api/config")
    def get_config(u: str = Depends(user)):
        return redact(store.candidate().model_dump())

    @app.put("/api/config")
    def put_config(body: dict, u: str = Depends(user)):
        with store.lock:
            cfg = FacConfig.model_validate(unredact(body, store.candidate()))
            store.save_candidate(cfg)
        store.audit(u, "config.replace")
        return {"ok": True}

    @app.get("/api/config/running")
    def get_running(target: Target = "host", u: str = Depends(user)):
        r = store.running(target)
        return redact(r.model_dump()) if r else None

    @app.post("/api/config/discard")
    def discard(target: Target = "host", u: str = Depends(user)):
        r = store.running(target)
        if not r:
            # nothing was ever applied to this target: there is no state to go back to
            raise HTTPException(409, f"nothing has been applied to {target} yet, so there is no running configuration to discard to")
        store.save_candidate(r)
        store.audit(u, "config.discard")
        return {"ok": True}

    @app.get("/api/config/draft")
    def draft_state(u: str = Depends(user)):
        return {"active": store.draft.exists()}

    @app.delete("/api/config/draft")
    def draft_drop(u: str = Depends(user)):
        """End of a practice lab: forget its configuration. The administrator's candidate was never touched."""
        store.draft.unlink(missing_ok=True)
        store.audit(u, "config.draft", "practice draft removed")
        return {"ok": True}

    def _mutate(u: str, action: str, fn) -> dict:
        cfg = store.edit(fn)
        store.audit(u, action)
        return {"ok": True, "config": redact(cfg.model_dump())}

    def _key_eq(item: dict, section: str, key: str) -> bool:
        return str(item.get(SECTIONS[section])) == str(key)

    @app.post("/api/config/{section}")
    def add_item(section: str, body: dict, u: str = Depends(user)):
        if section not in SECTIONS:
            raise HTTPException(404, "unknown section")

        def f(d):
            k = SECTIONS[section]
            if any(str(x.get(k)) == str(body.get(k)) for x in d[section]):
                raise ValueError(f"{section} '{body.get(k)}' already exists")
            if section == "policies" and body.get("position") is not None:
                pos = int(body.pop("position"))
                d[section].insert(pos, body)
            else:
                body.pop("position", None)
                d[section].append(body)
        return _mutate(u, f"{section}.add", f)

    @app.put("/api/config/{section}/{key:path}")
    def update_item(section: str, key: str, body: dict, u: str = Depends(user)):
        if section not in SECTIONS:
            raise HTTPException(404, "unknown section")

        def f(d):
            for i, x in enumerate(d[section]):
                if _key_eq(x, section, key):
                    d[section][i] = body
                    return
            raise HTTPException(404, "not found")
        return _mutate(u, f"{section}.update {key}", f)

    @app.delete("/api/config/{section}/{key:path}")
    def delete_item(section: str, key: str, u: str = Depends(user)):
        if section not in SECTIONS:
            raise HTTPException(404, "unknown section")

        def f(d):
            n = len(d[section])
            d[section] = [x for x in d[section] if not _key_eq(x, section, key)]
            if len(d[section]) == n:
                raise HTTPException(404, "not found")
        return _mutate(u, f"{section}.delete {key}", f)


    @app.post("/api/policies/move")
    def move_policy(body: Move, u: str = Depends(user)):
        def f(d):
            pols = d["policies"]
            idx = next((i for i, p in enumerate(pols) if p["id"] == body.id), None)
            if idx is None:
                raise HTTPException(404, "policy not found")
            p = pols.pop(idx)
            pols.insert(max(0, min(body.to_index, len(pols))), p)
        return _mutate(u, f"policies.move {body.id}->{body.to_index}", f)

    @app.put("/api/settings/{name}")
    def put_singleton(name: str, body: dict, u: str = Depends(user)):
        if name not in SINGLETONS:
            raise HTTPException(404, "unknown settings block")

        def f(d):
            d[name] = unredact({name: body}, store.candidate())[name]
        return _mutate(u, f"{name}.update", f)

    # ------------------------------------------------------------ compile / apply
    @app.get("/api/compile")
    def compile_(target: Target = "host", u: str = Depends(user)):
        cfg = store.candidate()
        try:
            r = compile_config(cfg)
        except CompileError as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "script": for_target(r.script, target), "warnings": r.warnings,
                "rules": [{"kind": x.kind, "ref": x.ref, "chain": x.chain, "text": x.text} for x in r.rules]}

    @app.get("/api/compile/services")
    def compile_services(u: str = Depends(user)):
        cfg = store.candidate()
        return {
            "tc": [shlex.join(c) for c in svc.tc_commands(cfg)],
            "dnsmasq": svc.dnsmasq_conf(cfg),
            "wireguard": svc.wireguard_conf(cfg, "<server private key: never shown>"),
            "suricata": svc.suricata_nfq_snippet(cfg),
            "network": [shlex.join(c) for c in network.plan(cfg)],
        }


    @app.post("/api/validate")
    def validate(body: ApplyReq, u: str = Depends(user)):
        return am.validate(target=body.target, confirm_timeout=body.confirm_timeout)

    @app.post("/api/apply")
    def apply(body: ApplyReq, u: str = Depends(user)):
        return am.apply(user=u, message=body.message, target=body.target, confirm_timeout=body.confirm_timeout)

    @app.post("/api/confirm")
    def confirm(request: Request, body: PendingReq = PendingReq(), u: str = Depends(user)):
        p = am.pending
        if p and p.target == "host" and request.client and conns[tuple(request.client)][0] <= p.started:
            return {"ok": False, "retry": True, "error": "this connection is older than the apply, so it does not prove "
                                                         "that new connections work; try again"}
        return am.confirm(u, apply_id=body.id)

    @app.post("/api/confirm/extend")
    def extend(body: ExtendReq, u: str = Depends(user)):
        return am.extend(body.seconds, u, body.id)

    @app.post("/api/rollback")
    def rollback(body: PendingReq = PendingReq(), u: str = Depends(user)):
        return am.rollback(u, apply_id=body.id)

    @app.post("/api/apply/restore")
    def restore_confirmed(body: TargetReq, u: str = Depends(user)):
        """Try again to load the last confirmed configuration (after a failed restore)."""
        return am.restore_confirmed(u, body.target, "requested by the administrator")

    @app.get("/api/apply/status")
    def apply_status(target: Target = "host", u: str = Depends(user)):
        return am.status(target)

    @app.get("/api/revisions")
    def revisions(u: str = Depends(user)):
        return store.revisions()

    @app.get("/api/revisions/{rev}")
    def revision(rev: int, u: str = Depends(user)):
        _rev_exists(rev)
        return redact(store.revision(rev).model_dump())

    @app.post("/api/revisions/{rev}/restore")
    def restore(rev: int, u: str = Depends(user)):
        _rev_exists(rev)
        return am.restore_revision(rev, u)

    def _rev_exists(rev: int) -> None:
        if rev < 0 or not (store.rev_dir / f"{rev:06d}.json").exists():
            raise HTTPException(404, f"revision {rev} not found")


    @app.post("/api/disable")
    def disable(body: TargetReq, u: str = Depends(user)):
        return am.disable(u, body.target)

    # ------------------------------------------------------------ monitoring
    @app.get("/api/system")
    def sysinfo(u: str = Depends(user)):
        return system.system_info()

    @app.get("/api/engines")
    def engines(u: str = Depends(user)):
        return system.get_engines()

    @app.get("/api/cli/history")
    def cli_history(limit: int = 100, u: str = Depends(user)):
        return runner.history(limit)

    @app.get("/api/interfaces")
    def interfaces(target: Target = "host", u: str = Depends(user)):
        return system.get_links(target_ns(target))

    @app.get("/api/routes")
    def routes(target: Target = "host", u: str = Depends(user)):
        return system.get_routes(target_ns(target))

    @app.get("/api/throughput")
    def throughput(target: Target = "host", u: str = Depends(user)):
        return system.get_throughput(target_ns(target))

    @app.get("/api/sessions")
    def sessions(target: Target = "host", limit: int = 2000, u: str = Depends(user)):
        return system.get_sessions(target_ns(target), limit)


    @app.post("/api/sessions/kill")
    def kill(body: KillReq, u: str = Depends(user)):
        store.audit(u, "session.kill", f"{body.proto} {body.src}->{body.dst}")
        return system.kill_session(body.proto, body.src, body.dst, body.sport, body.dport, target_ns(body.target))

    @app.get("/api/counters")
    def counters(target: Target = "host", u: str = Depends(user)):
        return system.get_counters(target_ns(target))

    @app.get("/api/ruleset")
    def ruleset(target: Target = "host", u: str = Depends(user)):
        return system.get_ruleset(target_ns(target))

    @app.get("/api/logs/firewall")
    def fwlog(limit: int = 300, target: Optional[Target] = None, u: str = Depends(user)):
        """``target``: only what the firewall of this target logged (the Lab shares the kernel log of the machine)."""
        return system.get_fw_log(limit, target)

    @app.get("/api/logs/audit")
    def audit(limit: int = 200, u: str = Depends(user)):
        return store.audit_tail(limit)

    @app.get("/api/dashboard")
    def dashboard(target: Target = "host", u: str = Depends(user)):
        ns = target_ns(target)
        cfg = store.candidate()
        ctr = system.get_counters(ns)
        sess = system.get_sessions(ns, 5000)
        pol_hits = []
        for p in cfg.policies:
            c = ctr["counters"].get(f"fac:pol:{p.id}", {"packets": 0, "bytes": 0})
            pol_hits.append({"id": p.id, "name": p.name, "action": p.action, **{k: c[k] for k in ("packets", "bytes")}})
        by_proto: dict[str, int] = {}
        nat_count = 0
        for s in sess["sessions"]:
            by_proto[s["proto"]] = by_proto.get(s["proto"], 0) + 1
            nat_count += 1 if (s["snat"] or s["dnat"]) else 0
        drops = ctr["counters"].get("fac:sys:fwd-default", {}).get("packets", 0)
        return {
            "system": system.system_info(), "target": target, "ruleset_loaded": ctr["loaded"],
            "apply": am.status(target), "policy_hits": pol_hits, "default_drops": drops,
            "sessions": {"total": sess["count"], "by_proto": by_proto, "nat": nat_count},
            "objects": {k: len(getattr(cfg, k)) for k in ("zones", "addresses", "services", "policies", "nat", "routes")},
            "throughput": system.get_throughput(ns),
            "ids": ids.status(),
        }

    # ------------------------------------------------------------ tools

    @app.post("/api/simulate")
    def simulate_(body: SimReq, u: str = Depends(user)):
        cfg = (store.running(body.target) if body.use_running else None) or store.candidate()
        return predict(body, cfg)

    def predict(body, cfg):
        ns = target_ns(body.target)
        links = system.get_links(ns)
        addrs_of = {l["name"]: [a.split("/")[0] for a in l["addresses"]] for l in links}
        addr_of = {n: next((a for a in v if ":" not in a), None) for n, v in addrs_of.items()}
        cfg_if = {i.name: i.addresses for i in cfg.interfaces}
        if body.target == "lab" and not links:
            # lab not running: predict on the fixed topology lab.create builds, not on an empty routing table
            cfg_if = {h["fw_if"]: [h["fw_ip"]] for h in lab.HOSTS.values()} | cfg_if

        def iface_addr(name):
            if addr_of.get(name):
                return addr_of[name]
            a = cfg_if.get(name)
            return a[0].split("/")[0] if a else None

        def route_lookup(dst):
            r = system.route_get(dst, ns)
            if r and r.get("dev") and r.get("dev") != "lo":
                return r["dev"]
            if r and r.get("dev") == "lo":
                for n, v in addrs_of.items():
                    if dst in v:
                        return n
            import ipaddress as ipa
            for name, addrs in cfg_if.items():
                for a in addrs:
                    if ipa.ip_address(dst) in ipa.ip_interface(a).network:
                        return name
            return None

        sets = ids.kernel_set_elements(ns) if links else {}

        def blocked(src, dst):
            v = 6 if ":" in src else 4
            q, cut = sets.get(f"fac_block{v}", ()), sets.get(f"fac_cut{v}", ())
            return "fac:ips:block-src" if src in q else "fac:ips:block-dst" if dst in q else \
                "fac:ips:cut" if f"{src} . {dst}" in cut or f"{dst} . {src}" in cut else None

        own = {a for v in addrs_of.values() for a in v} | {a.split("/")[0] for v in cfg_if.values() for a in v}
        pkt = Packet(body.src, body.dst, body.proto, body.sport, body.dport if body.proto != "icmp" else None, body.in_if)
        return simulate(cfg, pkt, route_lookup, iface_addr, own, blocked) | {"not_evaluated": not_evaluated(cfg)}


    @app.post("/api/capture")
    def capture(body: CapReq, u: str = Depends(user)):
        store.audit(u, "capture", f"{body.iface} {body.filter}")
        return cap.capture(data_dir, body.iface, body.filter, body.count, body.seconds, target_ns(body.target))

    @app.get("/api/captures/{name}")
    def get_capture(name: str, u: str = Depends(user)):
        try:  # an over-long or odd name is "not found", not a 500 (OSError ENAMETOOLONG)
            p = (data_dir / "captures" / name).resolve()
            found = p.parent == (data_dir / "captures").resolve() and p.is_file()
        except OSError:
            found = False
        if not found:
            raise HTTPException(404)
        return FileResponse(p, media_type="application/vnd.tcpdump.pcap", filename=name)

    @app.get("/api/ids/status")
    def ids_status(u: str = Depends(user)):
        return ids.status()

    @app.get("/api/ids/alerts")
    def ids_alerts(limit: int = 300, u: str = Depends(user)):
        return ids.alerts(limit)

    # ------------------------------------------------------------ lab
    # Only the private classroom launcher attaches a terminal. No shell or control API.
    @app.get("/api/lab/classroom")
    def lesson(since: str = "", u: str = Depends(user)):
        room = getattr(app.state, "classroom", None)
        if not room:
            return {"active": False}
        snapshot = room.snapshot()
        # Immutable, newest first. Never reuse across a reset or different classroom.
        records = snapshot["records"]
        if records and since == snapshot["session"] + "." + records[0]["id"]:
            snapshot.pop("records")
        return snapshot

    app.state.predict = predict

    @app.get("/api/lab")
    def lab_status(u: str = Depends(user)):
        return lab.status(data_dir)

    @app.post("/api/lab/create")
    def lab_create(u: str = Depends(user)):
        store.audit(u, "lab.create")
        return lab.create(data_dir)

    @app.post("/api/lab/destroy")
    def lab_destroy(u: str = Depends(user)):
        store.audit(u, "lab.destroy")
        return lab.destroy(data_dir)


    @app.post("/api/lab/probe")
    def lab_probe(body: ProbeReq, u: str = Depends(user)):
        return lab.probe(body.src, body.proto, body.dst, body.port, min(body.timeout, 5))

    # ------------------------------------------------------------ feature routers (fac/api/*.py)
    import importlib
    import pkgutil

    from . import api as api_pkg
    for m in sorted(pkgutil.iter_modules(api_pkg.__path__), key=lambda m: m.name):
        if not m.name.startswith("_"):
            mod = importlib.import_module(f"fac.api.{m.name}")
            if hasattr(mod, "router"):
                app.include_router(mod.router)
            if hasattr(mod, "setup"):  # optional: background samplers etc.
                mod.setup(app)

    # ------------------------------------------------------------ start-up safety
    def _on_start():
        """1) roll back an apply that was never confirmed before FAC stopped
        (crash / restart during the confirm window); 2) with
        FAC_RESTORE_ON_START=1 (set by install.sh) re-apply the confirmed host
        configuration when the kernel lost it (reboot) or an engine is not live."""
        import logging
        log = logging.getLogger("fac")
        try:
            r = am.recover()
            if r:
                log.warning("FAC recovered an unconfirmed apply: %s", {k: r.get(k) for k in ("ok", "target", "action")})
        except Exception as e:  # never prevent the GUI from starting
            log.error("pending-apply recovery failed: %s", e)
        try:
            cfg = store.running("host")
            if cfg is not None:  # also creates the file on the first start after an upgrade
                am.save_fallback(cfg)
        except Exception as e:  # unreadable: the previous fallback.nft stays
            log.error("fallback.nft was not updated: %s", e)
        if os.environ.get("FAC_RESTORE_ON_START") == "1":
            try:
                r = am.ensure_running("host")
                if r and r.get("action") != "none":  # failures also stay visible as am.alerts
                    log.warning("FAC restored the running host configuration: ok=%s drifted=%s",
                                r.get("ok"), r.get("drifted"))
            except Exception as e:
                log.error("boot restore failed: %s", e)

    app.router.on_startup.append(_on_start)

    app.add_middleware(BodyLimit, known=lambda tok: AUTH_DISABLED or auth.known(tok))  # added last = runs first

    # ------------------------------------------------------------ static GUI
    if FRONTEND.exists():
        # GUI files only (JS/CSS/HTML about 68 % smaller on the wire, measured 2026-12-22; fonts and images are already compressed and are left alone).
        # Never the API: its answers carry the session token and secrets, and compression would leak them (BREACH).
        app.mount("/", GZipMiddleware(StaticFiles(directory=FRONTEND, html=True), minimum_size=1024), name="gui")
    return app


# run with: uvicorn --factory fac.app:create_app

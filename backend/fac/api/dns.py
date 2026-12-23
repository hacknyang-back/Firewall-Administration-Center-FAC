"""DNS filter (SEC-05/06): resolver status, statistics, query log, live test
resolution, domain check, categories and blocklist import."""
from __future__ import annotations

import http.client

from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from ..deps import Target, ctx, current_user
from ..engine import dnsfilter, lab
from ..models import FacConfig, _ip
from ..store import DRAFT

router = APIRouter(prefix="/api/dns", tags=["dns"])
HOST_RE = r"^[A-Za-z0-9.\-_]{1,253}$"


class TestReq(BaseModel):
    target: Target = "lab"
    name: str = Field(pattern=HOST_RE)
    src: Literal["fac-lan", "fac-dmz", "fac-road"] = "fac-lan"
    server: Optional[str] = None   # lab: default = the client's gateway (the firewall)


class CheckReq(BaseModel):
    name: str = Field(pattern=HOST_RE)


class ImportReq(BaseModel):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    category: str = Field(default="custom", pattern=r"^[a-z0-9][a-z0-9_-]{0,31}$")
    url: Optional[str] = None
    path: Optional[str] = None
    content: Optional[str] = Field(default=None, max_length=5 * 1024 * 1024)
    max_bytes: int = Field(default=dnsfilter.MAX_IMPORT_BYTES, ge=1024, le=dnsfilter.MAX_IMPORT_BYTES)
    enable: bool = True   # also add the list to dns_filter.lists in the candidate


def setup(app) -> None:
    dnsfilter.set_data_dir(app.state.data_dir)


@router.get("/status")
def status(target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    return dnsfilter.status(c.store.candidate(), target, c.data_dir)


@router.get("/stats")
def stats(target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    return dnsfilter.stats(target, c.data_dir)


@router.get("/queries")
def queries(target: Target = "lab", limit: int = 200, q: Optional[str] = None,
            status: Optional[Literal["blocked", "allowed", "forwarded", "cached", "pending", "local", "nxdomain"]] = None,
            u: str = Depends(current_user), c=Depends(ctx)):
    return dnsfilter.queries(target, limit, q, status, c.data_dir)


@router.post("/test")
def test(body: TestReq, u: str = Depends(current_user), c=Depends(ctx)):
    """Real resolution through the FAC resolver: lab = from a lab client
    (default server = its gateway, i.e. the firewall); host = 127.0.0.1."""
    verdict = dnsfilter.classify(body.name, dnsfilter.build_blocklist(c.store.candidate(), c.data_dir)[0],
                                 c.store.candidate().dns_filter.allowed_domains)
    if body.target == "lab":
        if not lab.status(c.data_dir)["up"]:
            raise HTTPException(409, "practice lab is not running")
        server = _ip(body.server) if body.server else None
        return {"expected": verdict, **lab.dns_probe(body.src, body.name, server)}
    res = dnsfilter.resolve_a("127.0.0.1", body.name)
    return {"expected": verdict, "result": res, "command": f"dig @127.0.0.1 {body.name} A", "rule_hits": []}


@router.post("/check")
def check(body: CheckReq, u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    idx, _ = dnsfilter.build_blocklist(cfg, c.data_dir)
    return dnsfilter.classify(body.name, idx, cfg.dns_filter.allowed_domains)


@router.get("/categories")
def categories(u: str = Depends(current_user)):
    return dnsfilter.categories()


@router.get("/categories/{cat}")
def category(cat: str, u: str = Depends(current_user)):
    doms = dnsfilter.category_domains(cat)
    if not doms:
        raise HTTPException(404, "unknown category")
    return {"id": cat, "domains": doms}


@router.get("/lists")
def lists(u: str = Depends(current_user), c=Depends(ctx)):
    return dnsfilter.imported_lists(c.data_dir)


def _used_by(c, name: str) -> str | None:
    """Who else needs this list? The files are shared: by both targets, by the practice draft and by the
    configuration FAC loads after a restart."""
    p = c.am.pending
    applied = [("the applied configuration (host)", c.store.running_or_none("host")),
               ("the applied configuration (Lab)", c.store.running_or_none("lab") if lab.status(c.data_dir)["up"] else None),
               ("the change that waits for Confirm", FacConfig.model_validate(p.config) if p else None)]
    if DRAFT.get():  # a lab must not touch what the administrator is preparing
        applied.append(("the administrator's configuration", c.store.admin_candidate()))
    return next((who for who, cfg in applied if cfg and name in cfg.dns_filter.lists), None)


@router.post("/lists")
def import_list(body: ImportReq, u: str = Depends(current_user), c=Depends(ctx)):
    if DRAFT.get() and (who := _used_by(c, body.name)):
        raise HTTPException(409, f"list {body.name} is used by {who}; choose another name")
    try:
        meta = dnsfilter.import_list(body.name, category=body.category, url=body.url, path=body.path,
                                     content=body.content, max_bytes=body.max_bytes, base=c.data_dir)
    except (OSError, http.client.HTTPException) as e:
        raise HTTPException(400, f"import failed: {e}")
    if body.enable:
        cfg = c.store.candidate()
        if body.name not in cfg.dns_filter.lists:
            d = cfg.model_dump()
            d["dns_filter"]["lists"].append(body.name)
            c.store.save_candidate(type(cfg).model_validate(d))
    c.store.audit(u, "dns.list.import", f"{body.name} ({meta['count']} domains) from {meta['source']}")
    return {"ok": True, **meta}


@router.delete("/lists/{name}")
def delete_list(name: str, u: str = Depends(current_user), c=Depends(ctx)):
    if who := _used_by(c, name):
        raise HTTPException(409, f"list {name} is used by {who}; switch it off in the DNS filter and apply first")
    if not dnsfilter.delete_list(name, c.data_dir):
        raise HTTPException(404, "not found")
    cfg = c.store.candidate()
    if name in cfg.dns_filter.lists:
        d = cfg.model_dump()
        d["dns_filter"]["lists"].remove(name)
        c.store.save_candidate(type(cfg).model_validate(d))
    c.store.audit(u, "dns.list.delete", name)
    return {"ok": True}


@router.get("/preview")
def preview(target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    """The dnsmasq configuration FAC would write (blocklist summarised)."""
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as t:
        f = dnsfilter.render(c.store.candidate(), target, c.data_dir, out_dir=Path(t))
    block = f["blocklist"].splitlines()
    return {"conf": f["conf"].replace(t, str(dnsfilter.target_dir(target, c.data_dir, create=False))),
            "blocklist_head": block[:40], "blocked_entries": len(f["index"]), "warnings": f["warnings"]}

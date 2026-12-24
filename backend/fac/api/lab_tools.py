"""Practice Lab traffic generators beyond plain probes: HTTP (Host/UA), DNS,
TLS (SNI) and bulk download. Each returns the real result plus the FAC rule
counters that moved and the matching conntrack entries."""
from __future__ import annotations

from typing import Literal, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from ..deps import current_user
from ..engine import lab
from ..models import _ip

router = APIRouter(prefix="/api/lab", tags=["lab"])
Src = Literal["fac-lan", "fac-wan", "fac-dmz"]
HOST_RE = r"^[A-Za-z0-9.\-]{1,253}$"


class HttpReq(BaseModel):
    src: Src = "fac-lan"
    ip: str
    port: int = Field(default=80, ge=1, le=65535)
    host: Optional[str] = Field(default=None, pattern=HOST_RE)
    path: str = Field(default="/", pattern=r"^/[A-Za-z0-9._~/?=&%\-]{0,200}$")
    user_agent: str = Field(default="FAC-Lab/1.0", pattern=r"^[A-Za-z0-9 ._/();:\-]{1,120}$")


class DnsReq(BaseModel):
    src: Src = "fac-lan"
    name: str = Field(pattern=HOST_RE)
    server: Optional[str] = None


class TlsReq(BaseModel):
    src: Src = "fac-lan"
    ip: str
    sni: str = Field(pattern=HOST_RE)
    port: int = Field(default=443, ge=1, le=65535)


class BulkReq(BaseModel):
    src: Src = "fac-lan"
    ip: str = "203.0.113.60"
    port: int = Field(default=80, ge=1, le=65535)
    seconds: float = Field(default=3, ge=1, le=15)


@router.post("/http")
def http(body: HttpReq, u: str = Depends(current_user)):
    return lab.http_probe(body.src, _ip(body.ip), body.port, body.host, body.path, body.user_agent)


@router.post("/dns")
def dns(body: DnsReq, u: str = Depends(current_user)):
    return lab.dns_probe(body.src, body.name, _ip(body.server) if body.server else None)


@router.post("/tls")
def tls(body: TlsReq, u: str = Depends(current_user)):
    return lab.tls_probe(body.src, _ip(body.ip), body.sni, body.port)


@router.post("/bulk")
def bulk(body: BulkReq, u: str = Depends(current_user)):
    return lab.bulk_probe(body.src, _ip(body.ip), body.port, body.seconds)


@router.get("/sites")
def sites(u: str = Depends(current_user)):
    return {"dns": lab.LAB_DNS, "sites": [{"ip": ip, **v} for ip, v in lab.SITES.items()]}

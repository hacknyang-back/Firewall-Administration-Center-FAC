"""WireGuard VPN (VPN-01/02): status, server key, peers with generated client
configs, VPN zone helper and the Practice Lab road-warrior client (fac-road).

Private keys: the server key is never returned. A peer key generated here is
returned exactly once (``client_config`` in the POST /peers response)."""
from __future__ import annotations

import functools
import ipaddress
from pathlib import Path
from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from ..compiler import services as svc
from ..deps import Target, ctx, current_user
from ..engine import lab, network, vpn
from ..engine.apply import target_ns
from ..models import FacConfig, _ip

router = APIRouter(prefix="/api/vpn", tags=["vpn"])
LAB_PEER = "lab-road"
NAME_RE = r"^[A-Za-z][A-Za-z0-9_\-]{0,30}$"


class PeerReq(BaseModel):
    name: str = Field(pattern=NAME_RE)
    public_key: Optional[str] = None       # omit -> FAC generates a key pair
    address: Optional[str] = None          # tunnel address, default: next free /32
    extra_allowed_ips: list[str] = Field(default_factory=list)  # site-to-site networks behind the peer
    keepalive: Optional[int] = Field(default=None, ge=0, le=65535)
    endpoint: Optional[str] = None
    description: str = ""
    target: Target = "lab"                 # whose server key goes into the client config


class PeerUpdate(BaseModel):
    allowed_ips: Optional[list[str]] = None
    keepalive: Optional[int] = Field(default=None, ge=0, le=65535)
    endpoint: Optional[str] = None
    enabled: Optional[bool] = None
    description: Optional[str] = None


class TargetBody(BaseModel):
    target: Target = "lab"


class RoadProbe(BaseModel):
    proto: Literal["tcp", "udp", "icmp"] = "tcp"
    dst: str = "192.168.10.10"
    port: Optional[int] = Field(default=22, ge=1, le=65535)


def _one_at_a_time(f):
    """These read the configuration, change it and save it: nobody else saves in between."""
    @functools.wraps(f)
    def run(*a, c, **kw):
        with c.store.lock:
            return f(*a, c=c, **kw)
    return run


def _save(c, cfg: FacConfig, u: str, action: str) -> FacConfig:
    cfg = FacConfig.model_validate(cfg.model_dump())
    c.store.save_candidate(cfg)
    c.store.audit(u, action)
    return cfg


def _lan_networks(cfg: FacConfig, target: str) -> list[str]:
    """Live subnets of the lan/dmz zones (sent to clients as AllowedIPs)."""
    st = network.read_state(target_ns(target))
    out = []
    for z in cfg.zones:
        if z.role in ("lan", "dmz"):
            for i in z.interfaces:
                for a in (st["links"].get(i) or {}).get("addresses", []):
                    out.append(str(ipaddress.ip_interface(a).network))
    return out


def _endpoint(cfg: FacConfig, target: str) -> str | None:
    w = cfg.wireguard
    if w.endpoint_host:
        return f"{w.endpoint_host}:{w.listen_port}"
    if target == "lab":
        return f"203.0.113.1:{w.listen_port}"
    return None


def ensure_zone(cfg: FacConfig) -> tuple[FacConfig, str]:
    d = cfg.model_dump()
    iface = cfg.wireguard.interface
    for z in d["zones"]:
        if iface in z["interfaces"]:
            return cfg, z["name"]
    vz = next((z for z in d["zones"] if z["role"] == "vpn"), None)
    if vz is None:
        vz = {"name": "VPN", "role": "vpn", "interfaces": [], "description": "WireGuard road-warrior clients"}
        d["zones"].append(vz)
    vz["interfaces"].append(iface)
    return FacConfig.model_validate(d), vz["name"]


@router.get("/status")
def status(target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    return vpn.status(c.store.candidate(), c.data_dir, target, target_ns(target))


@router.get("/pubkey")
def pubkey(target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    _, pub = vpn.server_key(cfg, c.data_dir, target)
    return {"interface": cfg.wireguard.interface, "public_key": pub, "listen_port": cfg.wireguard.listen_port}


@router.post("/keys/rotate")
@_one_at_a_time
def rotate(body: TargetBody, u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    pub = vpn.rotate_server_key(cfg, c.data_dir, body.target)
    if cfg.wireguard.private_key:  # a key kept in the configuration (v0.1) would go on being used
        d = cfg.model_dump()
        d["wireguard"]["private_key"] = None
        c.store.save_candidate(FacConfig.model_validate(d))
    c.store.audit(u, "vpn.key.rotate", body.target)
    return {"ok": True, "public_key": pub,
            "note": "apply to activate; every client config must be updated with the new public key"}


@router.post("/zone")
@_one_at_a_time
def zone(u: str = Depends(current_user), c=Depends(ctx)):
    cfg, name = ensure_zone(c.store.candidate())
    _save(c, cfg, u, f"vpn.zone {name}")
    return {"ok": True, "zone": name}


@router.post("/peers")
@_one_at_a_time
def add_peer(body: PeerReq, u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    if any(p.name == body.name for p in cfg.wireguard.peers):
        raise HTTPException(400, f"peer {body.name} already exists")
    priv = None
    pub = body.public_key
    if not pub:
        priv, pub = vpn.genkey()
    addr = body.address or vpn.next_free_ip(cfg)
    d = cfg.model_dump()
    d["wireguard"]["peers"].append({"name": body.name, "public_key": pub,
                                    "allowed_ips": [addr, *body.extra_allowed_ips], "keepalive": body.keepalive,
                                    "endpoint": body.endpoint, "description": body.description})
    cfg = _save(c, FacConfig.model_validate(d), u, f"vpn.peer.add {body.name}")
    _, spub = vpn.server_key(cfg, c.data_dir, body.target)
    conf = svc.wireguard_client_conf(cfg, body.name, spub, priv, _endpoint(cfg, body.target),
                                     _lan_networks(cfg, body.target))
    return {"ok": True, "peer": next(p for p in cfg.wireguard.peers if p.name == body.name).model_dump(),
            "client_config": conf, "private_key_included": priv is not None,
            "note": "the client private key is shown only once; FAC does not store it"}


@router.put("/peers/{name}")
@_one_at_a_time
def update_peer(name: str, body: PeerUpdate, u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    d = cfg.model_dump()
    p = next((x for x in d["wireguard"]["peers"] if x["name"] == name), None)
    if p is None:
        raise HTTPException(404, "peer not found")
    for k, v in body.model_dump(exclude_unset=True).items():
        p[k] = v
    cfg = _save(c, FacConfig.model_validate(d), u, f"vpn.peer.update {name}")
    return {"ok": True, "peer": next(x for x in cfg.wireguard.peers if x.name == name).model_dump()}


@router.delete("/peers/{name}")
@_one_at_a_time
def delete_peer(name: str, u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    d = cfg.model_dump()
    n = len(d["wireguard"]["peers"])
    d["wireguard"]["peers"] = [x for x in d["wireguard"]["peers"] if x["name"] != name]
    if len(d["wireguard"]["peers"]) == n:
        raise HTTPException(404, "peer not found")
    _save(c, FacConfig.model_validate(d), u, f"vpn.peer.delete {name}")
    if name == LAB_PEER:
        (Path(c.data_dir) / "vpn" / "lab" / "peers" / f"{LAB_PEER}.key").unlink(missing_ok=True)
    return {"ok": True}


@router.get("/peers/{name}/config", response_class=PlainTextResponse)
def peer_config(name: str, target: Target = "lab", u: str = Depends(current_user), c=Depends(ctx)):
    cfg = c.store.candidate()
    if not any(p.name == name for p in cfg.wireguard.peers):
        raise HTTPException(404, "peer not found")
    spub = vpn.server_public_key(cfg, c.data_dir, target) or vpn.server_key(cfg, c.data_dir, target)[1]
    return svc.wireguard_client_conf(cfg, name, spub, None, _endpoint(cfg, target), _lan_networks(cfg, target))


# ------------------------------------------------------------------ Practice Lab road warrior

def _road_key_path(c) -> Path:
    p = Path(c.data_dir) / "vpn" / "lab" / "peers"
    p.mkdir(parents=True, exist_ok=True)
    return p / f"{LAB_PEER}.key"


@router.post("/lab/road/setup")
@_one_at_a_time
def road_setup(u: str = Depends(current_user), c=Depends(ctx)):
    """Prepare the candidate for the road-warrior exercise: enable WireGuard,
    put wg0 in a VPN zone and (re)create peer ``lab-road`` whose key FAC keeps
    so it can drive the lab client. Apply to the lab afterwards."""
    cfg = c.store.candidate()
    priv, pub = vpn.genkey()
    d = cfg.model_dump()
    d["wireguard"]["enabled"] = True
    d["wireguard"]["peers"] = [p for p in d["wireguard"]["peers"] if p["name"] != LAB_PEER]
    cfg2 = FacConfig.model_validate(d)
    addr = vpn.next_free_ip(cfg2)
    d["wireguard"]["peers"].append({"name": LAB_PEER, "public_key": pub, "allowed_ips": [addr],
                                    "description": "Practice Lab remote user (fac-road)"})
    cfg2, zone_name = ensure_zone(FacConfig.model_validate(d))
    cfg2 = _save(c, cfg2, u, "vpn.lab.setup")
    vpn._write_secret(_road_key_path(c), priv + "\n")
    has_policy = any(p.enabled and p.src_zone == zone_name for p in cfg2.policies)
    return {"ok": True, "peer": LAB_PEER, "address": addr, "zone": zone_name,
            "next": "apply to target lab, then POST /api/vpn/lab/road/connect",
            "warnings": [] if has_policy else [f"no policy from zone {zone_name} yet: add e.g. {zone_name} -> LAN "
                                               "SSH/PING accept, otherwise tunnel traffic hits the default drop"]}


@router.post("/lab/road/connect")
def road_connect(u: str = Depends(current_user), c=Depends(ctx)):
    pend = getattr(c.am, "pending", None)
    if pend is not None and pend.target == "lab":  # applied, waiting for Confirm: that config is live
        cfg = FacConfig.model_validate(pend.config)
    else:
        cfg = c.store.running("lab") or c.store.candidate()
    kp = _road_key_path(c)
    if not kp.exists() or not any(p.name == LAB_PEER for p in cfg.wireguard.peers):
        raise HTTPException(409, "run /api/vpn/lab/road/setup and apply to the lab first")
    if not cfg.wireguard.enabled:
        raise HTTPException(409, "WireGuard is not enabled in the lab running configuration")
    spub = vpn.live_public_key(cfg.wireguard.interface, target_ns("lab"))
    if not spub:
        raise HTTPException(409, "the lab WireGuard server has no key yet; apply to the lab first")
    conf = svc.wireguard_client_conf(cfg, LAB_PEER, spub, kp.read_text().strip(), _endpoint(cfg, "lab"),
                                     _lan_networks(cfg, "lab"))
    r = lab.road_vpn_up(c.data_dir, conf)
    c.store.audit(u, "vpn.lab.connect", "ok" if r.get("ok") else str(r.get("error")), ok=bool(r.get("ok")))
    r.pop("conf", None)
    return r


@router.post("/lab/road/disconnect")
def road_disconnect(u: str = Depends(current_user), c=Depends(ctx)):
    return lab.road_vpn_down(c.data_dir)


@router.get("/lab/road/status")
def road_status(u: str = Depends(current_user), c=Depends(ctx)):
    return lab.road_vpn_status(c.data_dir)


@router.post("/lab/road/probe")
def road_probe(body: RoadProbe, u: str = Depends(current_user)):
    dst = _ip(body.dst)
    return lab.probe(lab.ROAD, body.proto, dst, body.port if body.proto != "icmp" else None, 2.0)

"""FAC configuration data model.

The whole firewall configuration is a single, versioned document (``FacConfig``).
Every change edits the *candidate* configuration; ``validate`` compiles it and
asks the kernel (``nft -c``) whether it is acceptable; ``apply`` loads it
atomically and arms an auto-rollback timer until the operator confirms.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_\-]{0,30}\Z")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.\-@]{1,15}\Z")


def _check_name(v: str) -> str:
    if not NAME_RE.match(v):
        raise ValueError("name must start with a letter and contain only letters, digits, _ or - (max 31)")
    return v


# Every IP/CIDR string that reaches a generated file (nft script, dnsmasq.conf,
# suricata.yaml, wg configs) must be *only* an address: Python's ipaddress
# accepts IPv6 scope ids ("fe80::1%<anything>", incl. newlines and quotes), so
# the text is checked against this charset before parsing.
IP_TEXT_RE = re.compile(r"^[0-9A-Fa-f:.]{2,45}(/[0-9.]{1,15})?\Z")


def _ip_text(v: str) -> str:
    if not isinstance(v, str) or not IP_TEXT_RE.match(v.strip()):
        raise ValueError(f"invalid IP address/network: {str(v)[:60]!r}")
    return v.strip()


def _ip(v: str) -> str:
    return str(ipaddress.ip_address(_ip_text(v)))


def _net(v: str) -> str:
    return str(ipaddress.ip_network(_ip_text(v), strict=False))


def _iface_addr(v: str) -> str:
    ipaddress.ip_interface(_ip_text(v))
    return v.strip()


# hostnames written into client configs (wg-quick Endpoint/DNS)
HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\.?\Z")
# free text that is rendered inside quoted rule/config text (Suricata msg:"...")
SAFE_TEXT_RE = re.compile(r"^[^\x00-\x1f\x7f\"\\;|]{0,64}\Z")


class Zone(BaseModel):
    """A security zone groups one or more interfaces (WAN, LAN, DMZ, ...)."""

    name: str
    role: Literal["wan", "lan", "dmz", "guest", "mgmt", "vpn", "custom"] = "custom"
    interfaces: list[str] = Field(default_factory=list)
    description: str = ""

    _n = field_validator("name")(lambda cls, v: _check_name(v))

    @field_validator("interfaces")
    @classmethod
    def _ifnames(cls, v: list[str]) -> list[str]:
        for i in v:
            if not IFNAME_RE.match(i):
                raise ValueError(f"invalid interface name: {i}")
        return v


class InterfaceConfig(BaseModel):
    """Managed L3 settings for an interface (applied with iproute2)."""

    name: str
    description: str = ""
    addresses: list[str] = Field(default_factory=list)  # CIDR, e.g. 192.168.10.1/24
    vlan_parent: Optional[str] = None
    vlan_id: Optional[int] = Field(default=None, ge=1, le=4094)
    mtu: Optional[int] = Field(default=None, ge=576, le=9216)
    enabled: bool = True

    @field_validator("name")
    @classmethod
    def _ifn(cls, v: str) -> str:
        if not IFNAME_RE.match(v):
            raise ValueError("invalid interface name")
        return v

    @field_validator("addresses")
    @classmethod
    def _addrs(cls, v: list[str]) -> list[str]:
        return [_iface_addr(a) for a in v]

    @model_validator(mode="after")
    def _vlan(self):
        if (self.vlan_parent is None) != (self.vlan_id is None):
            raise ValueError("vlan_parent and vlan_id must be set together")
        return self


class AddressObject(BaseModel):
    name: str
    type: Literal["host", "network", "range", "group"] = "network"
    value: list[str] = Field(default_factory=list)  # IPs/CIDRs/ranges or member names for group
    description: str = ""

    _n = field_validator("name")(lambda cls, v: _check_name(v))

    @model_validator(mode="after")
    def _vals(self):
        if not self.value:
            raise ValueError("address object needs at least one value")
        if self.type == "group":
            for m in self.value:
                _check_name(m)
            return self
        for v in self.value:
            if self.type == "range":
                a, _, b = v.partition("-")
                ia, ib = ipaddress.ip_address(_ip_text(a)), ipaddress.ip_address(_ip_text(b))
                if ia.version != ib.version or int(ia) > int(ib):
                    raise ValueError(f"invalid range {v}")
            elif self.type == "host":
                _ip(v)
            else:
                _net(v)
        return self


PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?\Z")


class ServiceObject(BaseModel):
    name: str
    protocol: Literal["tcp", "udp", "icmp", "icmpv6", "any"] = "tcp"
    ports: list[str] = Field(default_factory=list)  # "443", "8000-8080"
    description: str = ""

    _n = field_validator("name")(lambda cls, v: _check_name(v))

    @field_validator("ports")
    @classmethod
    def _ports(cls, v: list[str]) -> list[str]:
        for p in v:
            if not PORT_RE.match(p):
                raise ValueError(f"invalid port {p}")
            parts = [int(x) for x in p.split("-")]
            if any(x < 1 or x > 65535 for x in parts) or (len(parts) == 2 and parts[0] > parts[1]):
                raise ValueError(f"invalid port {p}")
        return v


class Policy(BaseModel):
    """Forwarding policy, evaluated top-down, first match wins."""

    id: int = Field(ge=1, le=99999)
    name: str
    enabled: bool = True
    src_zone: str = "any"
    dst_zone: str = "any"
    src: list[str] = Field(default_factory=lambda: ["any"])  # address object names
    dst: list[str] = Field(default_factory=lambda: ["any"])
    service: list[str] = Field(default_factory=lambda: ["any"])  # service object names
    action: Literal["accept", "drop", "reject"] = "accept"
    log: bool = False
    ips: bool = False  # hand matched traffic to Suricata NFQUEUE (if available)
    schedule: Optional[str] = None  # reserved
    comment: str = ""


class NatRule(BaseModel):
    id: int = Field(ge=1, le=99999)
    name: str
    enabled: bool = True
    type: Literal["masquerade", "snat", "dnat"]
    in_interface: Optional[str] = None  # dnat
    out_interface: Optional[str] = None  # snat / masquerade
    src: str = "any"  # address object name or CIDR
    dst: str = "any"
    protocol: Literal["tcp", "udp", "any"] = "any"
    dport: Optional[str] = None  # original destination port (dnat)
    to_address: Optional[str] = None  # snat/dnat target IP
    to_port: Optional[int] = Field(default=None, ge=1, le=65535)
    comment: str = ""

    @model_validator(mode="after")
    def _chk(self):
        if self.type in ("snat", "dnat") and not self.to_address:
            raise ValueError("snat/dnat need to_address")
        if self.to_address:
            _ip(self.to_address)
        if self.type == "dnat" and self.protocol == "any" and (self.dport or self.to_port):
            raise ValueError("port translation requires protocol tcp or udp")
        if self.dport and not PORT_RE.match(self.dport):
            raise ValueError("invalid dport")
        return self


class StaticRoute(BaseModel):
    """Static route; applied with ``proto 250`` so FAC routes never mix with others."""

    destination: str
    gateway: Optional[str] = None
    interface: Optional[str] = None
    metric: int = Field(default=100, ge=0, le=65535)
    description: str = ""
    enabled: bool = True

    @model_validator(mode="after")
    def _chk(self):
        self.destination = _net(self.destination)
        if self.gateway:
            _ip(self.gateway)
        if self.interface and not IFNAME_RE.match(self.interface):
            raise ValueError("invalid interface name")
        if not self.gateway and not self.interface:
            raise ValueError("route needs gateway or interface")
        return self


DSCP_NAMES = ("cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "af11", "af12", "af13", "af21", "af22",
              "af23", "af31", "af32", "af33", "af41", "af42", "af43", "ef", "le")


class QosClass(BaseModel):
    """HTB leaf class. Traffic is classified by service ports (either direction of
    the connection, via nft ``ct original proto-dst``), by address objects
    and/or by the DSCP value it already carries."""

    name: str
    rate_mbit: float = Field(gt=0, le=400000)
    ceil_mbit: Optional[float] = Field(default=None, ge=0, le=400000)
    priority: int = Field(default=4, ge=0, le=7)
    match_service: list[str] = Field(default_factory=list)
    match_address: list[str] = Field(default_factory=list)   # address object names / CIDRs (either side)
    match_dscp: Optional[str] = None                         # classify packets already marked e.g. "ef"
    set_dscp: Optional[str] = None                           # re-mark classified packets (nft ip dscp set)
    description: str = ""

    _n = field_validator("name")(lambda cls, v: _check_name(v))

    @field_validator("match_address")
    @classmethod
    def _addr(cls, v: list[str]) -> list[str]:
        return [x if NAME_RE.match(x) else _net(x) for x in v]

    @field_validator("match_dscp", "set_dscp")
    @classmethod
    def _dscp(cls, v):
        if v is not None and v not in DSCP_NAMES:
            raise ValueError(f"unknown DSCP name {v} (use one of {', '.join(DSCP_NAMES)})")
        return v


class QosConfig(BaseModel):
    enabled: bool = False
    interface: str = "eth0"                      # egress (upload when this is the WAN interface)
    bandwidth_mbit: float = Field(default=100, gt=0, le=400000)
    classes: list[QosClass] = Field(default_factory=list)
    default_rate_mbit: float = Field(default=1, gt=0, le=400000)   # guaranteed rate of the default class 1:99
    leaf_qdisc: Literal["auto", "fq_codel", "sfq", "pfifo"] = "auto"
    ingress_enabled: bool = False                # download shaping on the same interface via IFB
    ingress_mbit: Optional[float] = Field(default=None, gt=0, le=400000)

    @field_validator("interface")
    @classmethod
    def _ifn(cls, v: str) -> str:
        if not IFNAME_RE.match(v):
            raise ValueError("invalid interface name")
        return v

    @model_validator(mode="after")
    def _chk(self):
        names = [c.name for c in self.classes]
        if len(names) != len(set(names)):
            raise ValueError("duplicate QoS class names")
        if len(self.classes) > 80:
            raise ValueError("at most 80 QoS classes (tc minor ids 1:10..1:5f; 1:99 is the default class)")
        for c in self.classes:
            if c.ceil_mbit is not None and c.ceil_mbit < c.rate_mbit:
                raise ValueError(f"class {c.name}: ceil must be >= rate")
        return self


DOMAIN_NAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}\Z")
LIST_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}\Z")


def _norm_domains(v: list[str]) -> list[str]:
    out = []
    for d in v:
        d = d.strip().lower().rstrip(".")
        if d.startswith("*."):
            d = d[2:]
        if not DOMAIN_NAME_RE.match(d):
            raise ValueError(f"invalid domain {d}")
        out.append(d)
    return list(dict.fromkeys(out))


class DnsFilter(BaseModel):
    """DNS filtering resolver (dnsmasq) for the internal zones.

    blocked_domains/allowed_domains match the domain *and all sub-domains*.
    categories  ids of the bundled lists in ``fac/content/blocklists`` (ads, malware, ...)
    lists       names of imported lists (``<data>/dns/lists/<name>.txt``, see /api/dns/lists)
    """

    enabled: bool = False
    blocked_domains: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    categories: list[str] = Field(default_factory=list)
    lists: list[str] = Field(default_factory=list)
    upstream: list[str] = Field(default_factory=lambda: ["1.1.1.1", "9.9.9.9"])
    block_mode: Literal["nxdomain", "null"] = "nxdomain"   # NXDOMAIN or 0.0.0.0/::
    zones: list[str] = Field(default_factory=list)          # empty = every lan/dmz/guest/mgmt zone
    force_redirect: bool = True                             # LAN udp/tcp 53 -> firewall resolver
    block_dot: bool = True                                  # DNS-over-TLS tcp/853 (+ DoQ udp/853)
    doh_block_ips: list[str] = Field(default_factory=list)  # known DoH resolver IPs/CIDRs (tcp/443 blocked)
    safe_search: bool = False                               # pin search engines to their safe-search hosts
    log_queries: bool = True
    cache_size: int = Field(default=10000, ge=0, le=1000000)

    @field_validator("blocked_domains", "allowed_domains")
    @classmethod
    def _doms(cls, v: list[str]) -> list[str]:
        return _norm_domains(v)

    @field_validator("upstream")
    @classmethod
    def _ups(cls, v: list[str]) -> list[str]:
        for u in v:
            host, _, port = u.partition("#")
            _ip(host)
            if port and not (port.isdigit() and 0 < int(port) < 65536):
                raise ValueError(f"invalid upstream port in {u}")
        return v

    @field_validator("categories", "lists")
    @classmethod
    def _lnames(cls, v: list[str]) -> list[str]:
        for n in v:
            if not LIST_NAME_RE.match(n):
                raise ValueError(f"invalid list/category name {n}")
        return v

    @field_validator("doh_block_ips")
    @classmethod
    def _doh(cls, v: list[str]) -> list[str]:
        return [_net(x) for x in v]


WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=\Z")


class WgPeer(BaseModel):
    name: str
    public_key: str
    allowed_ips: list[str]
    endpoint: Optional[str] = None          # host:port (road warriors: leave empty)
    keepalive: Optional[int] = Field(default=None, ge=0, le=65535)
    enabled: bool = True
    description: str = ""

    _n = field_validator("name")(lambda cls, v: _check_name(v))

    @field_validator("public_key")
    @classmethod
    def _key(cls, v: str) -> str:
        if not WG_KEY_RE.match(v.strip()):
            raise ValueError("public_key must be a base64 WireGuard key (44 chars)")
        return v.strip()

    @field_validator("allowed_ips")
    @classmethod
    def _aips(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("peer needs at least one allowed IP")
        return [_net(x) for x in v]

    @field_validator("endpoint")
    @classmethod
    def _ep(cls, v):
        if v and not re.match(r"^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.\-]{1,253}):\d{1,5}$", v):
            raise ValueError("endpoint must be host:port")
        return v


class WireGuard(BaseModel):
    """WireGuard VPN server. The private key lives in ``<data>/vpn/<iface>.key``
    (0600) and is never part of the config; ``private_key`` is only read for
    backward compatibility with v0.1 configs."""

    enabled: bool = False
    interface: str = "wg0"
    listen_port: int = Field(default=51820, ge=1, le=65535)
    address: str = "10.99.0.1/24"
    private_key: Optional[str] = None       # deprecated (v0.1); prefer the key file
    public_key: Optional[str] = None        # informational, filled in by FAC
    mtu: int = Field(default=1420, ge=1280, le=9000)
    endpoint_host: Optional[str] = None     # address clients connect to (client config)
    client_dns: Optional[str] = None        # DNS server pushed in client configs
    client_allowed_ips: list[str] = Field(default_factory=list)  # routes for clients; empty = VPN net + LAN zones
    peers: list[WgPeer] = Field(default_factory=list)

    @field_validator("private_key", "public_key")
    @classmethod
    def _keys(cls, v, info):
        if v in (None, ""):
            return None
        v = v.strip()
        if not WG_KEY_RE.match(v) and info.field_name == "public_key":
            return None  # informational only (FAC fills it in); never fail loading a stored config
        if not WG_KEY_RE.match(v):  # also keeps newlines/extra [Peer] sections out of wg(8) configs
            raise ValueError("WireGuard keys are 44 characters of base64 (wg genkey / wg pubkey)")
        return v

    @field_validator("interface")
    @classmethod
    def _ifn(cls, v: str) -> str:
        if not IFNAME_RE.match(v):
            raise ValueError("invalid interface name")
        return v

    @field_validator("endpoint_host")
    @classmethod
    def _eph(cls, v):
        if v in (None, ""):
            return None
        v = v.strip()
        if v.startswith("[") and v.endswith("]"):
            v = v[1:-1]
        if not (HOST_RE.match(v) or IP_TEXT_RE.match(v)):
            raise ValueError("endpoint_host must be a hostname or IP address")
        if ":" in v:
            _ip(v)
            return f"[{v}]"
        return v

    @field_validator("client_dns")
    @classmethod
    def _cdns(cls, v):
        if v in (None, ""):
            return None
        out = [x.strip() for x in v.split(",") if x.strip()]
        for x in out:
            if not (IP_TEXT_RE.match(x) or HOST_RE.match(x)):
                raise ValueError(f"client_dns: invalid server {x[:60]!r}")
            if IP_TEXT_RE.match(x):
                _ip(x)
        return ", ".join(out) or None

    @model_validator(mode="after")
    def _chk(self):
        _iface_addr(self.address)
        names = [p.name for p in self.peers]
        if len(names) != len(set(names)):
            raise ValueError("duplicate WireGuard peer names")
        keys = [p.public_key for p in self.peers]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate WireGuard peer public keys")
        nets = [(p.name, ipaddress.ip_network(a)) for p in self.peers if p.enabled for a in p.allowed_ips]
        for i, (n1, a) in enumerate(nets):
            for n2, b in nets[i + 1:]:
                if n1 != n2 and a.version == b.version and a.overlaps(b):
                    raise ValueError(f"peers {n1} and {n2} have overlapping allowed IPs ({a}, {b})")
        self.client_allowed_ips = [_net(c) for c in self.client_allowed_ips]
        return self


# SIDs of the generated application rules: BASE + num*10 + k (first three domains, protocol), MORE + num*100_000 + k (the rest)
APP_SID_BASE, APP_SID_MORE = 9_200_000, 920_000_000
CUSTOM_APP_NUM = 900  # first number of custom apps; the built-in catalogue stays below


def sid_app_num(sid: int) -> int | None:
    """The number of the application whose generated rule has this SID (None = not an application rule)."""
    if APP_SID_BASE <= sid < APP_SID_BASE + 100_000:
        return (sid - APP_SID_BASE) // 10
    if APP_SID_MORE <= sid < APP_SID_MORE + 10_000 * 100_000:
        return (sid - APP_SID_MORE) // 100_000
    return None


RULE_ACTIONS = ("alert", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth", "pass")
APP_ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,23}\Z")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(\*\.)?([a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}\Z")


def _check_cidrs(v: list[str]) -> list[str]:
    for c in v:
        _net(c)
    return [c.strip() for c in v]


class ActiveResponse(BaseModel):
    """IPS-style blocking that works without NFQUEUE: matching Suricata alerts put
    the offending address, or the pair of a client and a server, into an nft set (with a timeout)."""

    enabled: bool = True
    severity_threshold: int = Field(default=0, ge=0, le=4)  # 0 = off; else block alerts with severity <= N
    categories: list[str] = Field(default_factory=list)  # alert.category values that block
    sids: list[int] = Field(default_factory=list)  # alerts of these SIDs block
    rule_metadata: bool = True  # honour "metadata: fac_action block" in rules
    block_timeout_sec: int = Field(default=3600, ge=0, le=30 * 86400)  # 0 = until removed
    target: Literal["auto", "src", "dst"] = "auto"  # auto: attacker side (rule 'target' / home_net)
    never_block: list[str] = Field(default_factory=list)  # CIDRs that are never blocked

    _c = field_validator("never_block")(lambda cls, v: _check_cidrs(v))


class IpsConfig(BaseModel):
    """Suricata IDS/IPS settings (owned by the security engine work; extend freely)."""

    enabled: bool = False
    mode: Literal["ids", "ips"] = "ids"
    interfaces: list[str] = Field(default_factory=list)  # af-packet ifaces; [] = internal zone ifaces
    home_net: list[str] = Field(default_factory=list)  # [] = RFC1918
    inline_scope: Literal["policies", "all"] = "policies"  # IPS mode: queue IPS policies or all forwarded
    et_open: bool = True  # include the suricata-update ruleset when it was downloaded
    distribution_rules: bool = False  # /etc/suricata/rules/*.rules (decoder/protocol events; noisy)
    disabled_sids: list[int] = Field(default_factory=list)
    drop_sids: list[int] = Field(default_factory=list)  # IPS mode: action -> drop; IDS: active response
    custom_rules: list[str] = Field(default_factory=list)
    active_response: ActiveResponse = Field(default_factory=ActiveResponse)

    _h = field_validator("home_net")(lambda cls, v: _check_cidrs(v))

    @field_validator("interfaces")
    @classmethod
    def _ifn(cls, v: list[str]) -> list[str]:
        for i in v:
            if not IFNAME_RE.match(i):
                raise ValueError(f"invalid interface name: {i}")
        return v

    @field_validator("custom_rules")
    @classmethod
    def _rules(cls, v: list[str]) -> list[str]:
        out = []
        for r in v:
            r = r.strip()
            if not r or r.startswith("#"):
                continue
            # Suricata joins a line that ends in a backslash with the next one, stops reading at a zero byte, and reads 8192 bytes at once
            if re.search(r"[\x00-\x08\x0a-\x1f\x7f]|\\$", r) or len(r.encode()) > 4000:
                raise ValueError("custom rule must be a single line, without control characters and without a backslash at its end")
            if r.split(" ", 1)[0] not in RULE_ACTIONS or not re.search(r"\bsid\s*:\s*\d+\s*;", r):
                raise ValueError(f"custom rule needs a valid action and sid: {r[:60]}")
            # keywords that run scripts or read/write files on the firewall are refused
            if RULE_FORBIDDEN_RE.search(r):
                raise ValueError(f"custom rule uses a forbidden keyword (lua/luajit, dataset or datarep "
                                 f"save/load/state, filestore, file hash lists): {r[:60]}")
            out.append(r)
        return out


# After "dataset:" the three words are refused up to the end of the rule, not up to the next ";": where Suricata sees the end of an
# option depends on backslashes, and a filter that guesses that differently has a hole
RULE_FORBIDDEN_RE = re.compile(r"(?:\b(?:lua|luajit)\s*:|\b(?:dataset|datarep)\s*:.*\b(?:save|load|state)\b"
                               r"|\bfilestore\b|\bfile(?:md5|sha1|sha256)\s*:)", re.I)


class AppSchedule(BaseModel):
    """Time window in which an application rule is active (firewall local time)."""

    days: list[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] = Field(default_factory=list)
    start: str = Field(default="00:00", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")
    end: str = Field(default="23:59", pattern=r"^([01]\d|2[0-3]):[0-5]\d$")


class AppRule(BaseModel):
    app: str  # catalog id (fac/content/apps.json) or custom app id
    action: Literal["allow", "monitor", "block"] = "block"
    enabled: bool = True
    src_zone: str = "any"
    src: list[str] = Field(default_factory=lambda: ["any"])  # address object names or CIDRs
    schedule: Optional[AppSchedule] = None
    comment: str = ""

    @field_validator("app")
    @classmethod
    def _app(cls, v: str) -> str:
        if not APP_ID_RE.match(v):
            raise ValueError("invalid application id")
        return v

    @field_validator("src_zone")
    @classmethod
    def _zone(cls, v: str) -> str:
        return v if v == "any" else _check_name(v)

    @field_validator("src")
    @classmethod
    def _src(cls, v: list[str]) -> list[str]:
        out = []
        for x in v:
            if x == "any" or NAME_RE.match(x):
                out.append(x)
            else:
                out.append(_net(x))
        return out


class CustomApp(BaseModel):
    id: str
    num: Optional[int] = Field(default=None, ge=CUSTOM_APP_NUM, le=9999)  # SID block; given once, never moves
    name: str = ""
    category: str = "custom"
    domains: list[str] = Field(default_factory=list)  # "example.com" matches it and its sub-domains
    tcp_ports: list[str] = Field(default_factory=list)
    udp_ports: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)  # CIDRs

    @field_validator("id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not APP_ID_RE.match(v):
            raise ValueError("app id: lowercase letters, digits, _ (max 24)")
        return v

    @field_validator("name", "category")
    @classmethod
    def _txt(cls, v: str) -> str:
        # rendered into Suricata rule text msg:"FAC APP <name> ..."
        if not SAFE_TEXT_RE.match(v):
            raise ValueError("name/category: max 64 printable characters without quotes, ; | \\")
        return v

    @field_validator("domains")
    @classmethod
    def _doms(cls, v: list[str]) -> list[str]:
        out = []
        for d in v:
            d = d.strip().lower().rstrip(".").removeprefix("*.")
            if not DOMAIN_RE.match(d):
                raise ValueError(f"invalid domain {d}")
            out.append(d)
        return out

    @field_validator("tcp_ports", "udp_ports")
    @classmethod
    def _ports(cls, v: list[str]) -> list[str]:
        for p in v:
            parts = [int(x) for x in p.split("-")] if PORT_RE.match(p) else []
            if not parts or any(x < 1 or x > 65535 for x in parts) or (len(parts) == 2 and parts[0] > parts[1]):
                raise ValueError(f"invalid port {p}")
        return v

    _c = field_validator("ips")(lambda cls, v: _check_cidrs(v))


class AppControl(BaseModel):
    """Application control settings (owned by the security engine work; extend freely)."""

    enabled: bool = False
    rules: list[AppRule] = Field(default_factory=list)
    custom_apps: list[CustomApp] = Field(default_factory=list)
    block_quic: bool = False  # drop UDP/443 so browsers fall back to TLS (SNI becomes visible)
    dns_learning: bool = True  # dnsmasq nftset: resolved app addresses are added to app sets
    learned_timeout_sec: int = Field(default=3600, ge=60, le=86400)


class AnalyticsSettings(BaseModel):
    """Background traffic sampler + reports (``engine/analytics.py``)."""

    enabled: bool = True
    interval_sec: int = Field(default=10, ge=2, le=300)
    retention_days: int = Field(default=7, ge=1, le=90)
    targets: list[Literal["host", "lab"]] = Field(default_factory=lambda: ["host", "lab"])  # lab only when up
    top_n: int = Field(default=10, ge=3, le=50)


class Settings(BaseModel):
    hostname: str = "fac"
    default_forward_policy: Literal["drop", "accept"] = "drop"
    allow_mgmt_ports: list[int] = Field(default_factory=lambda: [22, 8443])
    mgmt_zone: str = "any"  # zone allowed to reach the GUI/SSH on the firewall itself
    log_denied: bool = True
    ip_forward: bool = True
    confirm_timeout_sec: int = Field(default=60, ge=0, le=3600)
    ips_queue: int = Field(default=0, ge=0, le=65535)
    ips_fail_open: bool = True


class FacConfig(BaseModel):
    version: int = 1
    settings: Settings = Field(default_factory=Settings)
    zones: list[Zone] = Field(default_factory=list)
    interfaces: list[InterfaceConfig] = Field(default_factory=list)
    addresses: list[AddressObject] = Field(default_factory=list)
    services: list[ServiceObject] = Field(default_factory=list)
    policies: list[Policy] = Field(default_factory=list)
    nat: list[NatRule] = Field(default_factory=list)
    routes: list[StaticRoute] = Field(default_factory=list)
    qos: QosConfig = Field(default_factory=QosConfig)
    dns_filter: DnsFilter = Field(default_factory=DnsFilter)
    wireguard: WireGuard = Field(default_factory=WireGuard)
    ips: IpsConfig = Field(default_factory=IpsConfig)
    app_control: AppControl = Field(default_factory=AppControl)
    analytics: AnalyticsSettings = Field(default_factory=AnalyticsSettings)

    @model_validator(mode="after")
    def _refs(self):
        """Cross-reference validation: every name used must exist, ids unique."""
        zones = {z.name for z in self.zones} | {"any"}
        addrs = {a.name for a in self.addresses} | {"any"}
        svcs = {s.name for s in self.services} | {"any"}
        errs: list[str] = []
        for coll, label in ((self.zones, "zone"), (self.addresses, "address"), (self.services, "service")):
            names = [o.name for o in coll]
            dup = {n for n in names if names.count(n) > 1}
            if dup:
                errs.append(f"duplicate {label} names: {sorted(dup)}")
        for coll, label in ((self.policies, "policy"), (self.nat, "nat")):
            ids = [o.id for o in coll]
            dup = {i for i in ids if ids.count(i) > 1}
            if dup:
                errs.append(f"duplicate {label} ids: {sorted(dup)}")
        seen_if: dict[str, str] = {}
        for z in self.zones:
            for i in z.interfaces:
                if i in seen_if:
                    errs.append(f"interface {i} is in zones {seen_if[i]} and {z.name}")
                seen_if[i] = z.name
        for a in self.addresses:
            if a.type == "group":
                for m in a.value:
                    if m not in addrs or m == a.name:
                        errs.append(f"address group {a.name}: unknown member {m}")
        for p in self.policies:
            for z in (p.src_zone, p.dst_zone):
                if z not in zones:
                    errs.append(f"policy {p.id}: unknown zone {z}")
            for a in p.src + p.dst:
                if a not in addrs:
                    errs.append(f"policy {p.id}: unknown address {a}")
            for s in p.service:
                if s not in svcs:
                    errs.append(f"policy {p.id}: unknown service {s}")
        for n in self.nat:
            for a in (n.src, n.dst):
                if a not in addrs:
                    try:
                        _net(a)
                    except ValueError:
                        errs.append(f"nat {n.id}: unknown address {a}")
        if errs:
            raise ValueError("; ".join(errs))
        self._number_custom_apps()
        return self

    def _number_custom_apps(self) -> None:
        """Give every custom app a number of its own (its SIDs) and forget the rule overrides of deleted apps."""
        apps, lists = self.app_control.custom_apps, (self.ips.disabled_sids, self.ips.drop_sids, self.ips.active_response.sids)
        if apps and all(a.num is None for a in apps):  # stored by 0.4.4 or earlier: the number was the position
            for i, a in enumerate(apps):
                a.num = CUSTOM_APP_NUM + i
        taken = {sid_app_num(s) for sids in lists for s in sids}
        used: set[int] = set()
        for a in apps:
            if a.num in used:
                a.num = None
            if a.num is not None:
                used.add(a.num)
        for a in apps:
            if a.num is None:  # not a number whose old rule overrides are still stored
                a.num = next(n for n in range(CUSTOM_APP_NUM, 10_000) if n not in used and n not in taken)
                used.add(a.num)
        for sids in lists:
            sids[:] = [s for s in sids if (n := sid_app_num(s)) is None or n < CUSTOM_APP_NUM or n in used]

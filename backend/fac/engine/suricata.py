"""Suricata engine manager: FAC-owned configuration, rule sets, process control.

Layout (one tree per target, so the Practice Lab never touches the host engine)::

    <data_dir>/suricata/<target>/suricata.yaml        generated, verified with `suricata -T`
    <data_dir>/suricata/<target>/rules/*.rules         fac-local, fac-app, fac-custom, suricata-update
    <data_dir>/suricata/<target>/classification.config distro file + FAC classtypes
    <data_dir>/suricata/<target>/log/eve.json          EVE JSON (alert, flow, dns, http, tls, anomaly, stats, drop)
    <data_dir>/suricata/<target>/run/suricata.socket   unix-command socket (suricatasc)
    <data_dir>/suricata/update/                        suricata-update data dir + output (ET Open)

Modes
-----
* ``ids``  AF_PACKET on the firewall interfaces (lab: inside ``fac-fw``).
* ``ips``  NFQUEUE inline (``-q <settings.ips_queue>``) when the kernel has
  nft_queue/nfnetlink_queue; otherwise FAC falls back to IDS + active response
  (``engine/ids.py``) and reports a warning.

Host target: when systemd is PID 1, FAC writes its own unit
``fac-suricata.service`` (the distro unit hard-codes ``--af-packet``, see
ENGINE_RESEARCH F-03); otherwise the process supervisor (``procs``) is used,
exactly like in the lab.

Official references: docs.suricata.io/en/suricata-7.0.x — af-packet
(configuration/suricata-yaml.html#af-packet), NFQ (setting-up-ipsinline-for-linux.html),
EVE (output/eve/eve-json-output.html), unix socket (unix-socket.html),
rule reload (rule-management/rule-reload.html), suricata-update
(suricata-update.readthedocs.io).
"""
from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import os
import re
import shlex
import threading
import time
from collections import Counter
from pathlib import Path

from ..models import FacConfig
from . import procs, runner, system

CONTENT = Path(__file__).resolve().parents[1] / "content"
LOCAL_RULES = CONTENT / "suricata" / "fac-local.rules"
DISTRO_RULE_DIR = Path("/etc/suricata/rules")
DISTRO_CLASSIFICATION = Path("/etc/suricata/classification.config")
DISTRO_REFERENCE = Path("/etc/suricata/reference.config")
SYSTEM_UPDATE_RULES = Path("/var/lib/suricata/rules/suricata.rules")
UNIT_NAME = "fac-suricata.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT_NAME
PROC_NAME = "suricata"
RFC1918 = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
PRIVATE = [*RFC1918, "fc00::/7"]
FAC_CLASSTYPES = [
    "config classification: fac-app,Application control match,3",
    "config classification: fac-custom,FAC custom rule,2",
]
RULE_RE = re.compile(r"^\s*(#\s*)?(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+(\S+)\s[^(]*\((.*)\)\s*$")
OPT_RE = re.compile(r'(\w[\w.\-]*)\s*(?::\s*((?:[^;"\\]|"(?:[^"\\]|\\.)*"|\\.)*))?;')


# ------------------------------------------------------------------ paths

def base_dir(data_dir, target: str) -> Path:
    if target not in ("host", "lab"):
        raise ValueError("target must be host or lab")
    return Path(data_dir) / "suricata" / target


def paths(data_dir, target: str, base: Path | None = None) -> dict[str, Path]:
    b = Path(base) if base else base_dir(data_dir, target)
    return {"base": b, "yaml": b / "suricata.yaml", "rules": b / "rules", "log": b / "log",
            "eve": b / "log" / "eve.json", "run": b / "run", "socket": b / "run" / "suricata.socket",
            "pid": b / "run" / "suricata.pid", "classification": b / "classification.config",
            "state": b / "state.json", "update": Path(data_dir) / "suricata" / "update"}


def installed() -> bool:
    return bool(runner.which("suricata"))


@functools.lru_cache(maxsize=1)
def version() -> str | None:
    if not installed():
        return None
    r = runner.run(["suricata", "-V"], record=False)
    m = re.search(r"version\s+([\d.]+)", r.stdout + r.stderr)
    return m.group(1) if m else None


@functools.lru_cache(maxsize=1)
def app_layer_protos() -> frozenset[str] | None:
    """App-layer protocols this Suricata build knows (6.0 lacks e.g. bittorrent-dht); None = unknown."""
    if not installed():
        return None
    r = runner.run(["suricata", "--list-app-layer-protos"], record=False)
    protos = {l.strip() for l in r.stdout.splitlines() if re.fullmatch(r"[a-z0-9][a-z0-9\-]*", l.strip())}
    return frozenset(protos) or None


def supported_app_rule(line: str, protos: frozenset[str] | None) -> bool:
    """False for an ``app-layer-protocol:X`` rule this engine cannot load (pure)."""
    m = re.search(r"app-layer-protocol:\s*!?([\w\-]+)", line)
    return not (m and protos is not None and m.group(1) not in protos)


# ------------------------------------------------------------------ capability

_NFQ_CACHE: dict = {}


def nfqueue_capability(refresh: bool = False) -> dict:
    """Can this kernel load an nftables ``queue`` statement?

    ``FAC_NFQUEUE=on|off`` overrides detection (tests, or an operator who knows
    better). Detection is a kernel dry-run (``nft -c``) of a throw-away table
    containing a queue rule: it fails with ENOENT when nft_queue /
    nfnetlink_queue are missing (ENGINE_RESEARCH F-02). Nothing is committed.
    Kernel modules are global, so the result applies to every namespace."""
    env = os.environ.get("FAC_NFQUEUE", "auto").lower()
    if env in ("on", "1", "yes"):
        return {"available": True, "method": "env FAC_NFQUEUE=on", "detail": ""}
    if env in ("off", "0", "no"):
        return {"available": False, "method": "env FAC_NFQUEUE=off", "detail": ""}
    if _NFQ_CACHE and not refresh and time.time() - _NFQ_CACHE["ts"] < 300:
        return _NFQ_CACHE["res"]
    if not runner.which("nft"):
        res = {"available": False, "method": "nft missing", "detail": "nft binary not found"}
    else:
        script = ("table inet fac_capcheck {\n chain c {\n  type filter hook forward priority 0; policy accept;\n"
                  "  queue num 0 bypass\n }\n}\n")
        r = runner.run(["nft", "-c", "-f", "-"], input=script, record=False)
        res = {"available": r.ok, "method": "nft -c dry-run (queue statement)",
               "detail": "" if r.ok else re.sub(r"^\S+:\d+:[\d-]+:\s*", "", (r.stderr.strip().splitlines() or [""])[0])[:200]}
    _NFQ_CACHE.update({"ts": time.time(), "res": res})
    return res


def nfqueue_available() -> bool:
    return bool(nfqueue_capability()["available"])


def effective_mode(cfg: FacConfig) -> str:
    """'off' | 'ids' | 'ips' (ips only if NFQUEUE can be used)."""
    if not cfg.ips.enabled:
        return "off"
    if cfg.ips.mode == "ips" and nfqueue_available():
        return "ips"
    return "ids"


# ------------------------------------------------------------------ interfaces / nets

def monitor_interfaces(cfg: FacConfig) -> list[str]:
    """AF_PACKET interfaces. Default: interfaces of internal zones (lan/dmz/guest/
    mgmt/vpn). Watching the inside of the firewall shows real client addresses
    (before SNAT / after DNAT) and every flow exactly once."""
    if cfg.ips.interfaces:
        return list(dict.fromkeys(cfg.ips.interfaces))
    inner = [i for z in cfg.zones if z.role in ("lan", "dmz", "guest", "mgmt", "vpn", "custom") for i in z.interfaces]
    if inner:
        return list(dict.fromkeys(inner))
    return list(dict.fromkeys(i for z in cfg.zones for i in z.interfaces))


def home_net(cfg: FacConfig, links: list[dict] | None = None) -> list[str]:
    """HOME_NET: ``ips.home_net``, else the private ranges plus the networks (IPv4 and IPv6) of the inside
    interfaces, taken from the configuration and from ``links`` (the live addresses, ``system.get_links``)."""
    if cfg.ips.home_net:
        return cfg.ips.home_net
    inside = {i for z in cfg.zones if z.role != "wan" for i in z.interfaces}
    addrs = [a for i in cfg.interfaces if i.name in inside for a in i.addresses]
    addrs += [a for l in links or [] if l["name"] in inside for a in l.get("addresses", [])]
    nets = [ipaddress.ip_network(n) for n in PRIVATE]
    for a in addrs:
        n = ipaddress.ip_interface(a).network
        if not n.is_link_local and not any(n.version == p.version and n.subnet_of(p) for p in nets):
            nets.append(n)
    return [str(n) for n in nets]


# ------------------------------------------------------------------ rules

def parse_rule(line: str, source: str = "") -> dict | None:
    """Parse one Suricata rule line (enabled or commented-out) into a dict."""
    m = RULE_RE.match(line)
    if not m:
        return None
    commented, action, proto, body = m.group(1), m.group(2), m.group(3), m.group(4)
    opts: dict[str, list[str]] = {}
    for k, v in OPT_RE.findall(body + (";" if not body.rstrip().endswith(";") else "")):
        opts.setdefault(k, []).append((v or "").strip())
    if "sid" not in opts:
        return None
    try:
        sid = int(opts["sid"][0])
    except ValueError:
        return None
    meta: dict[str, str] = {}
    for mv in opts.get("metadata", []):
        for item in mv.split(","):
            k, _, v = item.strip().partition(" ")
            if k:
                meta[k] = v.strip()
    msg = opts.get("msg", [""])[0].strip('"')
    return {"sid": sid, "gid": int(opts.get("gid", ["1"])[0] or 1), "rev": int((opts.get("rev", ["1"])[0] or "1").strip() or 1),
            "action": action, "proto": proto, "msg": msg, "classtype": opts.get("classtype", [None])[0],
            "enabled": not commented, "source": source, "metadata": meta,
            "target": opts.get("target", [None])[0]}


def rewrite_rule(line: str, enabled: bool | None = None, action: str | None = None) -> str:
    """Enable/disable (comment) a rule line and/or change its action."""
    s = line.lstrip()
    is_commented = s.startswith("#")
    body = s.lstrip("#").lstrip()
    if action:
        body = re.sub(r"^\w+", action, body, count=1)
    want_enabled = (not is_commented) if enabled is None else enabled
    return body if want_enabled else "# " + body


def transform_rules(lines, disabled: set[int], drop: set[int], ips_mode: bool) -> list[str]:
    """Apply FAC SID overrides to rule lines (pure)."""
    out = []
    for line in lines:
        r = parse_rule(line)
        if not r:
            out.append(line.rstrip("\n"))
            continue
        en = None
        act = None
        if r["sid"] in disabled:
            en = False
        if ips_mode and r["sid"] in drop and r["action"] == "alert":
            act = "drop"
        if not ips_mode and r["action"] in ("drop", "reject", "rejectsrc", "rejectdst", "rejectboth"):
            act = "alert"  # IDS: drop rules only alert (and may trigger active response)
        out.append(rewrite_rule(line.rstrip("\n"), en, act) if (en is not None or act) else line.rstrip("\n"))
    return out


def update_rules_path(data_dir) -> Path | None:
    """Output of ``suricata-update`` (FAC-managed first, then the system default)."""
    own = paths(data_dir, "host")["update"] / "rules" / "suricata.rules"
    for p in (own, SYSTEM_UPDATE_RULES):
        if p.exists() and p.stat().st_size > 0:
            return p
    return None


def rule_sources(cfg: FacConfig, data_dir) -> list[tuple[str, list[str]]]:
    """(name, lines) for every rule source the config enables (pure apart from reads)."""
    from . import appctl  # local import: appctl imports this module
    src: list[tuple[str, list[str]]] = [("fac-local", LOCAL_RULES.read_text().splitlines())]
    protos = app_layer_protos()
    app_lines = [l for l in appctl.suricata_rules(cfg) if supported_app_rule(l, protos)]
    if app_lines:
        src.append(("fac-app", app_lines))
    if cfg.ips.custom_rules:
        src.append(("fac-custom", list(cfg.ips.custom_rules)))
    if cfg.ips.et_open:
        up = update_rules_path(data_dir)
        if up:
            src.append(("suricata-update", up.read_text(errors="replace").splitlines()))
    if cfg.ips.distribution_rules and DISTRO_RULE_DIR.is_dir():
        for f in sorted(DISTRO_RULE_DIR.glob("*.rules")):
            src.append((f"dist-{f.stem}", f.read_text(errors="replace").splitlines()))
    return src


def render_rule_files(cfg: FacConfig, data_dir, mode: str) -> dict[str, str]:
    """{filename: content} for the target's rules directory."""
    dis, drop = set(cfg.ips.disabled_sids), set(cfg.ips.drop_sids)
    out = {}
    for name, lines in rule_sources(cfg, data_dir):
        hdr = [f"# {name} - generated by HackNyang FAC (do not edit; SID overrides live in the FAC config)"]
        out[f"{name}.rules"] = "\n".join(hdr + transform_rules(lines, dis, drop, mode == "ips")) + "\n"
    return out


# ------------------------------------------------------------------ suricata.yaml

def _ylist(items: list[str]) -> str:
    return "[" + ",".join(items) + "]"


def render_yaml(cfg: FacConfig, p: dict[str, Path], mode: str, rule_files: list[str], links: list[dict] | None = None) -> str:
    """A compact, complete Suricata 7 configuration (no include of the distro file,
    so package upgrades cannot change FAC's behaviour)."""
    fail_open = cfg.settings.ips_fail_open
    hn = _ylist(home_net(cfg, links))
    afp = "\n".join(
        f"  - interface: {i}\n    cluster-id: {99 - n}\n    cluster-type: cluster_flow\n    defrag: yes\n"
        f"    use-mmap: yes\n    tpacket-v3: yes\n    checksum-checks: no"
        for n, i in enumerate(monitor_interfaces(cfg))) or "  - interface: default"
    rules = "\n".join(f"  - {f}" for f in rule_files) or "  []"
    return f"""%YAML 1.1
---
# Generated by HackNyang FAC - do not edit by hand (mode: {mode})
vars:
  address-groups:
    HOME_NET: "{hn}"
    EXTERNAL_NET: "!$HOME_NET"
    HTTP_SERVERS: "$HOME_NET"
    SMTP_SERVERS: "$HOME_NET"
    SQL_SERVERS: "$HOME_NET"
    DNS_SERVERS: "$HOME_NET"
    TELNET_SERVERS: "$HOME_NET"
    AIM_SERVERS: "$EXTERNAL_NET"
    DC_SERVERS: "$HOME_NET"
    DNP3_SERVER: "$HOME_NET"
    DNP3_CLIENT: "$HOME_NET"
    MODBUS_CLIENT: "$HOME_NET"
    MODBUS_SERVER: "$HOME_NET"
    ENIP_CLIENT: "$HOME_NET"
    ENIP_SERVER: "$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
    SHELLCODE_PORTS: "!80"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544

default-log-dir: {p['log']}
stats:
  enabled: yes
  interval: 8

outputs:
  - fast:
      enabled: no
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            tagged-packets: yes
            metadata: yes
        - anomaly:
            enabled: yes
        - http:
            extended: yes
        - dns
        - tls:
            extended: yes
        - drop:
            alerts: yes
        - ssh
        - flow
        - stats:
            totals: yes
            threads: no
            deltas: no
  - stats:  # the same numbers are in eve.json, which FAC rotates
      enabled: no

logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: no
    - file:
        enabled: yes
        level: info
        filename: suricata.log

af-packet:
{afp}

nfq:
  mode: accept
  fail-open: {'yes' if fail_open else 'no'}

app-layer:
  protocols:
    http:
      enabled: yes
    tls:
      enabled: yes
      detection-ports:
        dp: 443
    dns:
      tcp:
        enabled: yes
        detection-ports:
          dp: 53
      udp:
        enabled: yes
        detection-ports:
          dp: 53
    ssh:
      enabled: yes
    smtp:
      enabled: yes
    ftp:
      enabled: yes
    http2:
      enabled: yes
    quic:
      enabled: yes
    rdp:
      enabled: yes
    rfb:
      enabled: yes
    bittorrent-dht:
      enabled: yes
    telnet:
      enabled: yes
    imap:
      enabled: detection-only
    mqtt:
      enabled: yes
    krb5:
      enabled: yes
    snmp:
      enabled: yes
    ike:
      enabled: yes
    dcerpc:
      enabled: yes
    nfs:
      enabled: yes
    tftp:
      enabled: yes
    ntp:
      enabled: yes
    dhcp:
      enabled: yes
    sip:
      enabled: yes
    smb:
      enabled: yes
      detection-ports:
        dp: 139, 445

# fail-open: never drop flows because of engine-internal exceptions (F-04)
exception-policy: {'ignore' if fail_open else 'auto'}
stream:
  memcap: 64mb
  checksum-validation: no
  midstream: true
  inline: auto
  reassembly:
    memcap: 256mb
    depth: 1mb
flow:
  memcap: 128mb
  hash-size: 65536
  prealloc: 10000
host-mode: router
unix-command:
  enabled: yes
  filename: {p['socket']}
detect:
  profile: medium
  sgh-mpm-context: auto
  inspection-recursion-limit: 3000
mpm-algo: auto
spm-algo: auto
threading:
  set-cpu-affinity: no
  detect-thread-ratio: 1.0

default-rule-path: {p['rules']}
rule-files:
{rules}
classification-file: {p['classification']}
reference-config-file: {DISTRO_REFERENCE}
threshold-file: {p['base'] / 'threshold.config'}
"""


def write_config(cfg: FacConfig, data_dir, target: str, mode: str | None = None, base: Path | None = None) -> dict:
    """Write suricata.yaml + rule files for ``target`` (or into ``base`` for a
    dry-run validation). Returns a summary incl. a content digest."""
    mode = mode or effective_mode(cfg)
    p = paths(data_dir, target, base)
    for k in ("base", "rules", "log", "run"):
        p[k].mkdir(parents=True, exist_ok=True)
    files = render_rule_files(cfg, data_dir, mode if mode != "off" else "ids")
    for old in p["rules"].glob("*.rules"):
        if old.name not in files:
            old.unlink()
    for name, text in files.items():
        (p["rules"] / name).write_text(text)
    cls = DISTRO_CLASSIFICATION.read_text() if DISTRO_CLASSIFICATION.exists() else ""
    p["classification"].write_text(cls.rstrip("\n") + "\n# FAC\n" + "\n".join(FAC_CLASSTYPES) + "\n")
    thr = p["base"] / "threshold.config"
    if not thr.exists():
        thr.write_text("# FAC threshold/suppress entries (suppress gen_id 1, sig_id N, track by_src, ip X)\n")
    y = render_yaml(cfg, p, mode, sorted(files), system.get_links(_ns(target)))
    p["yaml"].write_text(y)
    rules_digest = hashlib.sha256("".join(files[k] for k in sorted(files)).encode()).hexdigest()[:16]
    return {"yaml": str(p["yaml"]), "rule_files": sorted(files), "mode": mode,
            "interfaces": monitor_interfaces(cfg), "yaml_digest": hashlib.sha256(y.encode()).hexdigest()[:16],
            "rules_digest": rules_digest, "rules": sum(1 for t in files.values() for l in t.splitlines()
                                                       if l and not l.startswith("#"))}


_TESTED: dict[str, dict] = {}  # digest of what passed -> result; ET Open takes minutes on a small VM
_TEST_LOCK = threading.Lock()  # two tests at once would both run into the time limit


def _content_digest(p: dict[str, Path]) -> str:
    """Everything ``suricata -T`` reads, independent of the folder it was written to."""
    h = hashlib.sha256(f"{version()}\n".encode())
    for f in (p["yaml"], p["classification"], p["base"] / "threshold.config", *sorted(p["rules"].glob("*.rules"))):
        h.update(f.name.encode() + b"\0" + (f.read_bytes().replace(str(p["base"]).encode(), b"") if f.exists() else b"") + b"\0")
    return h.hexdigest()


def test_config(data_dir, target: str, timeout: float = 180, base: Path | None = None) -> dict:
    """``suricata -T``: parse the YAML and load every rule (no packets).
    The same content is not tested twice: a change is validated when proposed and again when applied."""
    p = paths(data_dir, target, base)
    if not installed():
        return {"ok": False, "error": "suricata is not installed", "output": ""}
    with _TEST_LOCK:
        key = _content_digest(p)
        if key not in _TESTED:
            res = _run_test(p, timeout)
            if not res["ok"]:  # may be a timeout: try again next time
                return res
            while len(_TESTED) >= 4:
                del _TESTED[next(iter(_TESTED))]
            _TESTED[key] = res
        return _TESTED[key]


def _run_test(p: dict[str, Path], timeout: float) -> dict:
    logf = p["log"] / "suricata.log"
    p["log"].mkdir(parents=True, exist_ok=True)
    start = logf.stat().st_size if logf.exists() else 0
    r = runner.run(["suricata", "-T", "-c", str(p["yaml"]), "-l", str(p["log"])], timeout=timeout)
    log = ""
    try:
        with open(logf, "rb") as f:
            f.seek(start)
            log = f.read().decode(errors="replace")
    except OSError:
        pass
    full = r.stdout + r.stderr + log
    out = full[-4000:]
    err = None
    warnings: list[str] = []
    ok = r.ok
    if not r.ok:
        errs = [l.split("Error: ", 1)[-1] for l in full.splitlines() if "Error" in l]
        # Third-party rule sets (ET Open / distribution) may contain a few rules
        # this engine build cannot load; Suricata skips them at runtime. Only
        # FAC's own rules (local/app/custom) and YAML errors fail validation.
        bad_files = set(re.findall(r"from file \S*/([\w.\-]+\.rules) at line", full))
        sig_only = all(("error parsing signature" in e or "Loading signatures failed" in e
                        or "unknown rule keyword" in e or "detect-parse" in e or "detect:" in e) for e in errs)
        if bad_files and sig_only and not (bad_files & {"fac-local.rules", "fac-app.rules", "fac-custom.rules"}):
            ok = True
            n = len(re.findall(r"error parsing signature", full))
            warnings.append(f"{n} third-party rule(s) failed to load and will be skipped ({', '.join(sorted(bad_files))})")
        else:
            err = ("; ".join(errs[:3]) if errs else out.strip().splitlines()[-1] if out.strip() else f"rc={r.rc}")[:600]
    return {"ok": ok, "error": err, "warnings": warnings, "output": out, "command": r.cmdline}


# ------------------------------------------------------------------ process control

def _ns(target: str) -> str | None:
    return "fac-fw" if target == "lab" else None


def argv(cfg: FacConfig, data_dir, target: str, mode: str) -> list[str]:
    p = paths(data_dir, target)
    a = ["suricata", "-c", str(p["yaml"]), "-l", str(p["log"]), "--pidfile", str(p["pid"]), "-k", "none"]
    if mode == "ips":
        a += ["-q", str(cfg.settings.ips_queue)]
    else:
        a += ["--af-packet"]
    return a


def systemd_unit(cmd: list[str]) -> str:
    """FAC's own unit (the distro ``suricata.service`` always uses --af-packet, F-03)."""
    return ("[Unit]\nDescription=Suricata IDS/IPS managed by HackNyang FAC\n"
            "After=network-online.target nftables.service\nWants=network-online.target\n"
            "Conflicts=suricata.service\n\n[Service]\nType=simple\n"
            f"ExecStart=/usr/bin/{' '.join(cmd)}\n"
            "ExecReload=/bin/kill -USR2 $MAINPID\nRestart=on-failure\nRestartSec=5\n"
            "LimitNOFILE=65536\n\n[Install]\nWantedBy=multi-user.target\n")


def _use_systemd(target: str) -> bool:
    return target == "host" and procs.has_systemd()


def _clean_stale(p: dict) -> None:
    for k in ("pid", "socket"):
        try:
            p[k].unlink()
        except OSError:
            pass


def start(cfg: FacConfig, data_dir, target: str, mode: str | None = None, wait: float = 240) -> dict:
    """(Re)start Suricata for ``target`` and wait until the unix socket answers."""
    mode = mode or effective_mode(cfg)
    if mode == "off":
        return stop(data_dir, target)
    if not installed():
        return {"ok": False, "error": "suricata is not installed"}
    p = paths(data_dir, target)
    cmd = argv(cfg, data_dir, target, mode)
    stop(data_dir, target)
    _clean_stale(p)
    if _use_systemd(target):
        UNIT_PATH.write_text(systemd_unit(cmd))
        runner.run(["systemctl", "daemon-reload"], timeout=30)
        if procs.unit_active("suricata.service"):
            procs.systemctl("stop", "suricata.service")
        r = procs.systemctl("restart", UNIT_NAME)
        if not r.ok:
            return {"ok": False, "error": r.stderr.strip()[:300], "via": "systemd"}
        via = "systemd"
    else:
        procs.spawn(data_dir, PROC_NAME, cmd, ns=_ns(target), log=str(p["log"] / "suricata.out"))
        via = "procs"
    ok = wait_ready(data_dir, target, wait)
    if ok and mode == "ids":
        wait_capturing(cfg, target)
    st = status(data_dir, target)
    _save_state(p, {"mode": mode, "argv": cmd, "started": time.time(), "via": via, **(_loaded(p) if ok else {})})
    if not ok:
        tail = _tail_text(p["log"] / "suricata.log", 1500) or _tail_text(p["log"] / "suricata.out", 1500)
        return {"ok": False, "error": "suricata did not become ready", "log": tail, "status": st, "via": via}
    return {"ok": True, "mode": mode, "via": via, "status": st, "command": shlex.join(cmd)}


def stop(data_dir, target: str) -> dict:
    p = paths(data_dir, target)
    if _use_systemd(target) and UNIT_PATH.exists():
        procs.systemctl("stop", UNIT_NAME)
    procs.stop(data_dir, PROC_NAME, _ns(target), timeout=10)
    _clean_stale(p)
    st = _load_state(p)
    if st:
        st["stopped"] = time.time()
        _save_state(p, st)
    return {"ok": True, "running": False}


def running(data_dir, target: str) -> bool:
    if _use_systemd(target) and UNIT_PATH.exists():
        return procs.unit_active(UNIT_NAME)
    return bool(procs.status(data_dir, PROC_NAME, _ns(target)).get("running"))


def wait_ready(data_dir, target: str, timeout: float = 60) -> bool:
    """Ready = process alive and the unix socket answers ``version``."""
    t0 = time.time()
    while time.time() - t0 < timeout:
        if not running(data_dir, target):
            time.sleep(0.3)
            if not running(data_dir, target):
                return False
        if paths(data_dir, target)["socket"].exists() and sc(data_dir, target, "uptime", timeout=5).get("ok"):
            return True
        time.sleep(0.5)
    return False


def capture_sockets(proc_net_packet: str) -> dict[int, int]:
    """Pure: open AF_PACKET sockets that receive everything (``ETH_P_ALL``), per interface index."""
    rows = [l.split() for l in proc_net_packet.splitlines()[1:]]
    return dict(Counter(int(r[4]) for r in rows if len(r) > 5 and r[3] == "0003" and r[5] == "1"))


def wait_capturing(cfg: FacConfig, target: str, timeout: float = 10) -> None:
    """The control socket answers before the capture threads have opened their sockets: a connection made in between
    is never seen. Ready = every monitored interface that is up has its sockets and no more are being added.
    An interface that cannot be opened is retried by Suricata itself, so a timeout is not an error."""
    ns, seen, t0 = _ns(target), None, time.time()
    up = {l["index"] for l in system.get_links(ns) if l["name"] in monitor_interfaces(cfg) and "UP" in l["flags"]}
    while time.time() - t0 < timeout:
        now = capture_sockets(runner.run(["cat", "/proc/net/packet"], ns=ns, record=False).stdout)
        if now == seen and up <= set(now):
            return
        seen = now
        time.sleep(0.25)


def sc(data_dir, target: str, command: str, timeout: float = 30) -> dict:
    """Run a suricatasc command; return {"ok", "message"} (message parsed JSON)."""
    sock = paths(data_dir, target)["socket"]
    if not sock.exists():
        return {"ok": False, "error": "unix socket not present (suricata not running)"}
    if not runner.which("suricatasc"):
        return {"ok": False, "error": "suricatasc not installed"}
    r = runner.run(["suricatasc", "-c", command, str(sock)], timeout=timeout, record=command not in ("uptime", "reopen-log-files"))
    txt = r.stdout.strip()
    try:
        data = json.loads(txt.splitlines()[-1]) if txt else {}
    except ValueError:
        data = {"return": "NOK", "message": txt[:500]}
    return {"ok": r.ok and data.get("return") == "OK", "message": data.get("message"), "error": None if r.ok else r.stderr.strip()[:300]}


def _loaded(p: dict) -> dict:
    """Digests of the files the running engine has read (kept in its state file)."""
    rules = hashlib.sha256()
    for f in (p["classification"], *sorted(p["rules"].glob("*.rules"))):
        rules.update(f.name.encode() + b"\0" + (f.read_bytes() if f.exists() else b"") + b"\0")
    return {"yaml_loaded": hashlib.sha256(p["yaml"].read_bytes()).hexdigest() if p["yaml"].exists() else "",
            "rules_loaded": rules.hexdigest()}


def outdated(data_dir, target: str) -> str | None:
    """What the running engine has not read yet: "yaml" (needs a restart), "rules" (needs a reload) or None.
    The files alone do not tell: a start or a reload by hand, or one that failed, may lie in between."""
    p = paths(data_dir, target)
    st, now = _load_state(p), _loaded(p)
    return next((k for k in ("yaml", "rules") if st.get(f"{k}_loaded") != now[f"{k}_loaded"]), None)


def reload_rules(data_dir, target: str) -> dict:
    p = paths(data_dir, target)
    read = _loaded(p)
    r = sc(data_dir, target, "reload-rules", timeout=180)
    if r.get("ok"):
        stats = sc(data_dir, target, "ruleset-stats")
        r["ruleset"] = stats.get("message")
        if isinstance(r["ruleset"], list) and r["ruleset"] and r["ruleset"][0].get("rules_loaded") == 0:
            return {**r, "ok": False, "error": "no rule was loaded"}  # Suricata answers "done" to that, too
        _save_state(p, {**_load_state(p), "rules_loaded": read["rules_loaded"]})
    return r


def status(data_dir, target: str) -> dict:
    p = paths(data_dir, target)
    run = installed() and running(data_dir, target)
    st = _load_state(p)
    out = {"installed": installed(), "version": version(), "target": target, "running": run,
           "mode": st.get("mode") if run else None, "via": st.get("via"), "started": st.get("started") if run else None,
           "config": str(p["yaml"]) if p["yaml"].exists() else None, "eve": str(p["eve"]),
           "eve_exists": p["eve"].exists(), "socket": p["socket"].exists(),
           "nfqueue": nfqueue_capability(), "suricata_update": update_info(data_dir)}
    if run:
        up = sc(data_dir, target, "uptime", timeout=5)
        out["uptime"] = up.get("message") if up.get("ok") else None
        rs = sc(data_dir, target, "ruleset-stats", timeout=5)
        if rs.get("ok") and isinstance(rs.get("message"), list) and rs["message"]:
            out["rules_loaded"] = rs["message"][0].get("rules_loaded")
            out["rules_failed"] = rs["message"][0].get("rules_failed")
    return out


def _tail_text(path: Path, n: int) -> str:
    try:
        return path.read_text(errors="replace")[-n:]
    except OSError:
        return ""


def _load_state(p: dict) -> dict:
    try:
        return json.loads(p["state"].read_text())
    except (OSError, ValueError):
        return {}


def _save_state(p: dict, st: dict) -> None:
    p["state"].parent.mkdir(parents=True, exist_ok=True)
    p["state"].write_text(json.dumps(st))


def log_tail(data_dir, target: str, n: int = 6000) -> str:
    return _tail_text(paths(data_dir, target)["log"] / "suricata.log", n)


# ------------------------------------------------------------------ snapshot / restore (applier)

def snapshot_files(data_dir, target: str) -> dict:
    p = paths(data_dir, target)
    files = {}
    if p["base"].exists():
        for f in [p["yaml"], p["classification"], *p["rules"].glob("*.rules")]:
            if f.exists():
                files[str(f)] = f.read_text(errors="replace")
    return {"files": files, "running": installed() and running(data_dir, target), "state": _load_state(p)}


def restore_files(data_dir, target: str, snap: dict) -> None:
    p = paths(data_dir, target)
    if p["rules"].exists():
        for f in p["rules"].glob("*.rules"):
            if str(f) not in snap["files"]:
                f.unlink()
    for path, text in snap["files"].items():
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(text)


# ------------------------------------------------------------------ suricata-update (ET Open)

def update_info(data_dir) -> dict:
    up = update_rules_path(data_dir)
    meta = {}
    mp = paths(data_dir, "host")["update"] / "last-update.json"
    try:
        meta = json.loads(mp.read_text())
    except (OSError, ValueError):
        pass
    return {"available": bool(runner.which("suricata-update")), "rules_file": str(up) if up else None,
            "rules_mtime": up.stat().st_mtime if up else None, "last": meta}


def run_update(data_dir, timeout: float = 600) -> dict:
    """Download ET Open with suricata-update into FAC's own data dir.

    Network failures are reported, not raised: suricata-update still writes the
    distribution rules it found, and FAC keeps working with its local rules."""
    if not runner.which("suricata-update"):
        return {"ok": False, "error": "suricata-update is not installed"}
    d = paths(data_dir, "host")["update"]
    (d / "data").mkdir(parents=True, exist_ok=True)
    r = runner.run(["suricata-update", "-D", str(d / "data"), "-o", str(d / "rules"), "--no-test", "--no-reload",
                    "--suricata-conf", "/etc/suricata/suricata.yaml"], timeout=timeout)
    text = "\n".join(l for l in (r.stdout + r.stderr).splitlines() if "SyntaxWarning" not in l and not l.startswith("  "))
    fetch_errors = list(dict.fromkeys(l.split("<Error> -- ", 1)[-1] for l in text.splitlines() if "<Error>" in l))
    m = re.search(r"total: (\d+); enabled: (\d+)", text)
    res = {"ok": r.ok and not fetch_errors, "rc": r.rc, "time": time.time(),
           "rules_total": int(m.group(1)) if m else None, "rules_enabled": int(m.group(2)) if m else None,
           "et_open_downloaded": r.ok and not fetch_errors and "Fetching" in text,
           "errors": fetch_errors[:5], "output": text[-3000:]}
    (d / "last-update.json").write_text(json.dumps({k: v for k, v in res.items() if k != "output"}))
    return res


# ------------------------------------------------------------------ rule catalogue (search / list)

_RULE_CACHE: dict = {}


def list_rules(cfg: FacConfig, data_dir, q: str = "", source: str | None = None, sid: int | None = None,
               enabled: bool | None = None, limit: int = 200, offset: int = 0) -> dict:
    """Search all rule sources; ``enabled`` reflects FAC's disabled_sids override."""
    from . import appctl
    up = update_rules_path(data_dir) if cfg.ips.et_open else None
    key = (LOCAL_RULES.stat().st_mtime, tuple(appctl.suricata_rules(cfg)), tuple(cfg.ips.custom_rules),
           (str(up), up.stat().st_mtime) if up else None, cfg.ips.distribution_rules)
    if _RULE_CACHE.get("key") != key:
        rules = []
        for name, lines in rule_sources(cfg, data_dir):
            for line in lines:
                r = parse_rule(line, name)
                if r:
                    rules.append(r)
        _RULE_CACHE.update({"key": key, "rules": rules})
    dis, drop = set(cfg.ips.disabled_sids), set(cfg.ips.drop_sids)
    ql = q.lower().strip()
    out = []
    total = 0
    by_source: dict[str, int] = {}
    for r in _RULE_CACHE["rules"]:
        eff = dict(r, enabled=r["enabled"] and r["sid"] not in dis, disabled_by_fac=r["sid"] in dis,
                   drop=r["sid"] in drop, block=r["metadata"].get("fac_action") == "block")
        by_source[r["source"]] = by_source.get(r["source"], 0) + 1
        if source and r["source"] != source:
            continue
        if sid is not None and r["sid"] != sid:
            continue
        if enabled is not None and eff["enabled"] != enabled:
            continue
        if ql and ql not in r["msg"].lower() and ql != str(r["sid"]) and ql not in (r["classtype"] or ""):
            continue
        total += 1
        if offset <= total - 1 < offset + limit:
            out.append(eff)
    return {"total": total, "rules": out, "sources": by_source}


def find_rule_source_line(cfg: FacConfig, data_dir, sid: int) -> dict | None:
    r = list_rules(cfg, data_dir, sid=sid, limit=1)
    return r["rules"][0] if r["rules"] else None


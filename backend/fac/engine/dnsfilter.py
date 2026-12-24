"""DNS filtering engine (SEC-05/06): a FAC-managed dnsmasq instance is the
resolver of the internal zones.

* target ``lab``  -> dnsmasq runs inside ``fac-fw`` (listens on the LAN/DMZ
  interface addresses), upstream = the lab Internet DNS 203.0.113.50.
* target ``host`` -> systemd unit ``fac-dnsmasq.service`` when installed
  (deploy/fac-dnsmasq.service), otherwise a supervised process (procs).

Files: ``<data>/dns/<target>/{dnsmasq.conf, blocklist.conf, index.json,
dnsmasq.log, dnsmasq.pid, safesearch.hosts}``; imported lists:
``<data>/dns/lists/<name>.txt`` (+ ``.json`` metadata).

Enforcement (no bypass) lives in ``compiler/fragments/dns.py``: LAN udp/tcp 53
is redirected to the firewall, DoT 853 and listed DoH IPs are rejected.

dnsmasq(8): https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import signal
import sys
import threading
import time
from collections import Counter
from pathlib import Path

from ..compiler import services as svc
from ..models import DOMAIN_NAME_RE, LIST_NAME_RE, FacConfig
from . import procs, runner

CONTENT = Path(__file__).resolve().parents[1] / "content" / "blocklists"
PROC = "dnsmasq"
UNIT = "fac-dnsmasq.service"
UNIT_PATH = Path("/etc/systemd/system") / UNIT
LAB_UPSTREAM = "203.0.113.50"
MAX_IMPORT_BYTES = 20 * 1024 * 1024
MAX_IMPORT_ENTRIES = 500_000
LOG_ROTATE_BYTES = 16 * 1024 * 1024
IMPORT_ROOTS = ("/tmp", "/srv/fac", "/var/lib/fac/dns/import")
SAFE_SEARCH = {  # host -> safe-search host (documented by each provider)
    "www.google.com": "forcesafesearch.google.com",
    "www.bing.com": "strict.bing.com",
    "www.youtube.com": "restrictmoderate.youtube.com",
    "m.youtube.com": "restrictmoderate.youtube.com",
    "duckduckgo.com": "safe.duckduckgo.com",
}

_DATA_DIR: Path = Path(os.environ.get("FAC_DATA_DIR", "/var/lib/fac"))


def set_data_dir(d) -> None:
    global _DATA_DIR
    _DATA_DIR = Path(d)


def data_dir() -> Path:
    return _DATA_DIR


def target_dir(target: str, base=None, create: bool = True) -> Path:
    if target not in ("host", "lab"):
        raise ValueError("target must be host or lab")
    p = Path(base or _DATA_DIR) / "dns" / target
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p


def lists_dir(base=None, create: bool = True) -> Path:
    p = Path(base or _DATA_DIR) / "dns" / "lists"
    if create:
        p.mkdir(parents=True, exist_ok=True)
    return p


def ns_of(target: str) -> str | None:
    return None if target == "host" else "fac-fw"


# ---------------------------------------------------------------- lists

def parse_list(text: str) -> tuple[list[str], int]:
    """Accept hosts files (``0.0.0.0 d``), plain domain lists, AdBlock ``||d^``
    and dnsmasq ``address=/d/`` lines. Returns (domains, rejected_count)."""
    out: list[str] = []
    bad = 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("!") or line.startswith("["):
            continue
        cand: list[str]
        if line.startswith("||"):
            cand = [line[2:].split("^", 1)[0]]
        elif line.startswith("address=/") or line.startswith("server=/"):
            cand = [line.split("/")[1]]
        else:
            parts = line.split()
            if len(parts) >= 2 and re.match(r"^[0-9a-fA-F.:]+$", parts[0]):
                cand = parts[1:]
            else:
                cand = parts[:1]
        for d in cand:
            d = d.strip().lower().rstrip(".")
            if d.startswith("*."):
                d = d[2:]
            if d in ("localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0"):
                continue
            if DOMAIN_NAME_RE.match(d):
                out.append(d)
            else:
                bad += 1
    return list(dict.fromkeys(out)), bad


def categories() -> list[dict]:
    out = []
    for f in sorted(CONTENT.glob("*.txt")):
        meta = {"id": f.stem}
        for line in f.read_text().splitlines():
            m = re.match(r"^#\s*(\w+):\s*(.*)$", line)
            if m:
                meta[m.group(1)] = m.group(2)
        meta["count"] = len(parse_list(f.read_text())[0])
        out.append(meta)
    return out


def category_domains(cat: str) -> list[str]:
    if not LIST_NAME_RE.match(cat):
        return []
    f = CONTENT / f"{cat}.txt"
    return parse_list(f.read_text())[0] if f.exists() else []


def imported_lists(base=None) -> list[dict]:
    out = []
    for m in sorted(lists_dir(base, create=False).glob("*.json")):
        try:
            out.append(json.loads(m.read_text()))
        except ValueError:
            continue
    return out


def list_domains(name: str, base=None) -> list[str]:
    if not LIST_NAME_RE.match(name):
        return []
    f = lists_dir(base, create=False) / f"{name}.txt"
    return f.read_text().split() if f.exists() else []


def _allowed_path(p: Path, base) -> bool:
    roots = [Path(r) for r in IMPORT_ROOTS] + [Path(base or _DATA_DIR) / "dns" / "import"]
    rp = p.resolve()
    return any(rp == r.resolve() or r.resolve() in rp.parents for r in roots)


FETCH_TOTAL_SEC = 90       # whole download (not per read)
FETCH_MAX_REDIRECTS = 3


class _GuardedMixin:
    """http.client connection that refuses non-public peers *after* connecting
    (the address actually used, so DNS rebinding cannot bypass the check)."""

    def connect(self):  # noqa: D401
        super().connect()
        peer = self.sock.getpeername()[0]
        if not _public_ip(peer):
            self.sock.close()
            raise ValueError(f"refusing to fetch from non-public address {peer} "
                             "(set FAC_IMPORT_ALLOW_PRIVATE=1 to allow LAN servers)")


def _public_ip(ip: str) -> bool:
    import ipaddress
    if os.environ.get("FAC_IMPORT_ALLOW_PRIVATE") == "1":
        return True
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return False
    if getattr(a, "ipv4_mapped", None):
        a = a.ipv4_mapped
    return a.is_global and not a.is_multicast


def fetch_url(url: str, max_bytes: int = MAX_IMPORT_BYTES, total_sec: float = FETCH_TOTAL_SEC) -> bytes:
    """GET ``url`` (http/https only) with SSRF limits: public addresses only
    (checked on the connected socket), at most 3 redirects (each re-checked, never from https to http),
    an overall deadline and a size limit."""
    import http.client
    import ssl
    import urllib.parse

    class _H(_GuardedMixin, http.client.HTTPConnection):
        pass

    class _HS(_GuardedMixin, http.client.HTTPSConnection):
        pass

    deadline = time.time() + total_sec
    for _hop in range(FETCH_MAX_REDIRECTS + 1):
        if not re.match(r"^https?://[^\s]+$", url) or len(url) > 2048:
            raise ValueError("url must be http(s)")
        u = urllib.parse.urlsplit(url)
        if not u.hostname or u.username or u.password:
            raise ValueError("url must be http(s)://host/path without credentials")
        port = u.port or (443 if u.scheme == "https" else 80)
        left = max(1.0, deadline - time.time())
        conn = (_HS(u.hostname, port, timeout=min(20, left), context=ssl.create_default_context())
                if u.scheme == "https" else _H(u.hostname, port, timeout=min(20, left)))
        try:
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            conn.request("GET", path, headers={"User-Agent": "HackNyang-FAC-blocklist/0.2", "Accept": "*/*"})
            r = conn.getresponse()
            if r.status in (301, 302, 303, 307, 308):
                loc = r.getheader("Location")
                if not loc:
                    raise ValueError(f"redirect {r.status} without Location")
                nxt = urllib.parse.urljoin(url, loc)
                if u.scheme == "https" and not nxt.lower().startswith("https://"):
                    raise ValueError("the server redirects from https to http; use an address that stays on https")
                url = nxt
                continue
            if r.status != 200:
                raise ValueError(f"HTTP {r.status} {r.reason}")
            buf = bytearray()
            while True:
                if time.time() > deadline:
                    raise ValueError(f"download took longer than {int(total_sec)} s")
                chunk = r.read(65536)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > max_bytes:
                    raise ValueError(f"list larger than {max_bytes} bytes")
            return bytes(buf)
        finally:
            conn.close()
    raise ValueError("too many redirects")


def import_list(name: str, *, category: str = "custom", url: str | None = None, path: str | None = None,
                content: str | None = None, max_bytes: int = MAX_IMPORT_BYTES, base=None) -> dict:
    """Import a hosts/domain list from a URL (http/https), a local file under an
    allowed import directory, or inline content. Stores the normalised domains."""
    if not LIST_NAME_RE.match(name):
        raise ValueError("list name: lowercase letters, digits, _ or -, max 32")
    if not LIST_NAME_RE.match(category):
        raise ValueError("invalid category")
    max_bytes = max(1024, min(int(max_bytes), MAX_IMPORT_BYTES))
    if sum(x is not None for x in (url, path, content)) != 1:
        raise ValueError("give exactly one of url, path or content")
    if url:
        data = fetch_url(url, max_bytes)
        source = url
    elif path:
        p = Path(path)
        if not _allowed_path(p, base):
            raise ValueError(f"path must be inside one of {', '.join(IMPORT_ROOTS)}")
        if not p.is_file():
            raise ValueError("file not found")
        if p.stat().st_size > max_bytes:
            raise ValueError(f"file larger than {max_bytes} bytes")
        data = p.read_bytes()
        source = str(p)
    else:
        data = content.encode()
        source = "upload"
    if len(data) > max_bytes:
        raise ValueError(f"list larger than {max_bytes} bytes")
    domains, bad = parse_list(data.decode("utf-8", errors="replace"))
    if not domains:  # an error page or an empty file must not replace a working list
        raise ValueError("no domain found in this list")
    if len(domains) > MAX_IMPORT_ENTRIES:
        raise ValueError(f"list has more than {MAX_IMPORT_ENTRIES} domains")
    d = lists_dir(base)
    (d / f"{name}.txt").write_text("\n".join(domains) + "\n")
    meta = {"name": name, "category": category, "source": source, "count": len(domains), "rejected": bad,
            "bytes": len(data), "time": time.time(),
            "warning": "downloaded over http: anyone on the way could have changed the list" if url and not url.lower().startswith("https://") else None}
    (d / f"{name}.json").write_text(json.dumps(meta))
    return meta


def delete_list(name: str, base=None) -> bool:
    if not LIST_NAME_RE.match(name):
        return False
    d = lists_dir(base)
    found = (d / f"{name}.txt").exists()
    (d / f"{name}.txt").unlink(missing_ok=True)
    (d / f"{name}.json").unlink(missing_ok=True)
    return found


def build_blocklist(cfg: FacConfig, base=None) -> tuple[dict[str, str], list[str]]:
    """domain -> category for everything that will be blocked (allowlist removed).
    Returns (index, warnings)."""
    d = cfg.dns_filter
    idx: dict[str, str] = {}
    warnings: list[str] = []
    for cat in d.categories:
        doms = category_domains(cat)
        if not doms:
            warnings.append(f"unknown or empty category {cat}")
        for x in doms:
            idx.setdefault(x, cat)
    metas = {m["name"]: m for m in imported_lists(base)}
    for name in d.lists:
        doms = list_domains(name, base)
        if not doms:
            warnings.append(f"imported list {name} is missing or empty")
        cat = metas.get(name, {}).get("category", "custom")
        for x in doms:
            idx.setdefault(x, cat)
    for x in d.blocked_domains:
        idx[x] = "custom"
    for a in d.allowed_domains:
        idx.pop(a, None)
    return idx, warnings


def classify(domain: str, idx: dict[str, str], allowed: list[str] | None = None) -> dict:
    """Would ``domain`` be blocked? Longest matching suffix decides
    (dnsmasq's most-specific rule), allowlist entries are --server rules."""
    domain = domain.lower().rstrip(".")
    labels = domain.split(".")
    allow = set(allowed or [])
    for i in range(len(labels)):
        suf = ".".join(labels[i:])
        if suf in allow:
            return {"domain": domain, "blocked": False, "allowed_by": suf}
        if suf in idx:
            return {"domain": domain, "blocked": True, "rule": suf, "category": idx[suf]}
    return {"domain": domain, "blocked": False}


# ---------------------------------------------------------------- config files

def render(cfg: FacConfig, target: str, base=None, resolve_safe=None, out_dir: Path | None = None) -> dict:
    """Produce all files for ``target`` (pure apart from reading list files)."""
    d = cfg.dns_filter
    td = out_dir or target_dir(target, base)
    td.mkdir(parents=True, exist_ok=True)
    idx, warnings = build_blocklist(cfg, base)
    upstream = [LAB_UPSTREAM] if target == "lab" else list(d.upstream)
    hosts_lines: list[str] = []
    cnames: list[str] = []
    if d.enabled and d.safe_search:
        last = _safe_addresses(target, base)
        for src, dst in SAFE_SEARCH.items():
            ip = resolve_safe(dst) if resolve_safe else None
            if not ip and dst in last:
                ip = last[dst]
                if resolve_safe:
                    warnings.append(f"safe search: {dst} did not resolve; {src} keeps the previous address {ip}")
            if ip:
                hosts_lines.append(f"{ip} {dst}")
                cnames.append(f"{src},{dst}")
            else:
                warnings.append(f"safe search: could not resolve {dst}; {src} not pinned")
    conf = svc.dnsmasq_conf(cfg, upstream=upstream, log_path=str(td / "dnsmasq.log"),
                            pid_path=str(td / "dnsmasq.pid"), blocklist_path=str(td / "blocklist.conf"),
                            addn_hosts=str(td / "safesearch.hosts") if hosts_lines else None, cnames=cnames)
    block = "\n".join(["# Generated by HackNyang FAC", *svc.blocklist_lines(sorted(idx), d.block_mode)]) + "\n"
    return {"dir": td, "conf": conf, "blocklist": block, "index": idx, "hosts": "\n".join(hosts_lines) + "\n",
            "warnings": warnings}


def _safe_addresses(target: str, base=None) -> dict[str, str]:
    """Safe-search host -> address the resolver was last given."""
    try:
        lines = (target_dir(target, base, create=False) / "safesearch.hosts").read_text().splitlines()
    except OSError:
        return {}
    return {name: ip for ip, name in (x.split() for x in lines if len(x.split()) == 2)}


def _write(files: dict) -> None:
    td: Path = files["dir"]
    (td / "blocklist.conf").write_text(files["blocklist"])
    (td / "index.json").write_text(json.dumps(files["index"]))
    (td / "safesearch.hosts").write_text(files["hosts"])
    (td / "dnsmasq.conf").write_text(files["conf"])


def lists_changed(cfg: FacConfig, target: str, base=None) -> bool:
    """True when the block set derived from categories/imported lists differs
    from what the running resolver loaded (e.g. a list re-imported under the
    same name)."""
    p = target_dir(target, base, create=False) / "index.json"
    try:
        cur = json.loads(p.read_text())
    except (OSError, ValueError):
        return True
    return cur != build_blocklist(cfg, base)[0]


def needed(cfg: FacConfig) -> bool:
    """dnsmasq runs when filtering is on, or when App Control asks for nftset lines."""
    return cfg.dns_filter.enabled or bool(svc._appctl_lines(cfg))


def resolve_a(server: str, name: str, ns: str | None = None, timeout: float = 2.0) -> dict:
    """Real DNS A query via the lab agent helper (works in any namespace)."""
    agent = str(Path(__file__).with_name("lab_agent.py"))
    r = runner.run([sys.executable, agent, "dns", server, name, str(timeout)], ns=ns, timeout=timeout + 4,
                   record=False)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "error": r.stderr.strip()[-200:] or "query failed"}


def validate(cfg: FacConfig, target: str, base=None) -> dict:
    errors: list[str] = []
    warnings: list[str] = []
    if not needed(cfg):
        return {"errors": [], "warnings": []}
    if not runner.which("dnsmasq"):
        return {"errors": ["dnsmasq is not installed (apt install dnsmasq-base)"], "warnings": []}
    ifs = svc.dns_listen_interfaces(cfg)
    if not ifs:
        warnings.append("no LAN/DMZ/guest/mgmt zone interfaces: dnsmasq will only answer on loopback")
    known = {z.name for z in cfg.zones}
    for z in cfg.dns_filter.zones:
        if z not in known:
            errors.append(f"unknown zone {z}")
    import shutil
    import tempfile
    tmp = Path(tempfile.mkdtemp(prefix="fac-dns-validate-"))
    try:
        files = render(cfg, target, base, out_dir=tmp)
        warnings += [w for w in files["warnings"] if not w.startswith("safe search")]
        _write(files)
        r = runner.run(["dnsmasq", "--test", "-C", str(files["dir"] / "dnsmasq.conf")], record=False)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if not r.ok:
        errors.append("dnsmasq --test: " + (r.stderr or r.stdout).strip()[:300])
    if target == "host" and procs.has_systemd() and procs.unit_active("dnsmasq.service"):
        warnings.append("the distribution dnsmasq.service is running and may hold port 53; "
                        "FAC uses bind-dynamic but consider 'systemctl disable --now dnsmasq'")
    return {"errors": errors, "warnings": warnings}


# ---------------------------------------------------------------- process control

def _use_unit(target: str) -> bool:
    return target == "host" and procs.has_systemd() and UNIT_PATH.exists()


def running(target: str, base=None) -> bool:
    if _use_unit(target):
        return procs.unit_active(UNIT)
    return procs.status(base or _DATA_DIR, PROC, ns_of(target)).get("running", False)


def start(target: str, base=None) -> dict:
    td = target_dir(target, base)
    if _use_unit(target):
        r = procs.systemctl("restart", UNIT)
        cmds = [r.cmdline]
        if r.ok and not procs.unit_enabled(UNIT):
            # first successful host apply: start the resolver at boot from now on
            e = procs.systemctl("enable", UNIT)
            cmds.append(e.cmdline)
        return {"ok": r.ok, "error": r.stderr.strip() or None, "commands": cmds}
    err = td / "dnsmasq.err"
    st = procs.spawn(base or _DATA_DIR, PROC, ["dnsmasq", "-k", "-C", str(td / "dnsmasq.conf")],
                     ns=ns_of(target), log=str(err))
    for _ in range(15):
        time.sleep(0.1)
        st = procs.status(base or _DATA_DIR, PROC, ns_of(target))
        if not st.get("running"):
            break
    if not st.get("running"):
        tail = err.read_text()[-400:] if err.exists() else ""
        return {"ok": False, "error": "dnsmasq exited: " + tail.strip(), "commands": [shlex.join(st.get("argv", []))]}
    return {"ok": True, "error": None, "commands": [shlex.join(st.get("argv", []))], "pid": st.get("pid")}


def stop(target: str, base=None) -> list[str]:
    if _use_unit(target):
        r = procs.systemctl("stop", UNIT)
        cmds = [r.cmdline]
        if procs.unit_enabled(UNIT):
            cmds.append(procs.systemctl("disable", UNIT).cmdline)
        return cmds
    procs.stop(base or _DATA_DIR, PROC, ns_of(target))
    return [f"stop dnsmasq ({target})"]


def snapshot(target: str, base=None) -> dict:
    td = target_dir(target, base)
    files = {}
    for n in ("dnsmasq.conf", "blocklist.conf", "index.json", "safesearch.hosts"):
        p = td / n
        files[n] = p.read_text() if p.exists() else None
    return {"files": files, "running": running(target, base)}


def apply(cfg: FacConfig, target: str, base=None) -> dict:
    if base:
        set_data_dir(base)
    if not needed(cfg):
        cmds = stop(target, base)
        return {"ok": True, "error": None, "commands": cmds, "detail": "DNS filter disabled; resolver stopped"}
    ns = ns_of(target)
    upstreams = [LAB_UPSTREAM] if target == "lab" else [u.split("#")[0] for u in cfg.dns_filter.upstream or ["1.1.1.1"]]

    ups = ", ".join(upstreams)

    def safe(name):
        return next((r["answers"][0] for u in upstreams if (r := resolve_a(u, name, ns=ns)).get("answers")), None)

    files = render(cfg, target, base, resolve_safe=safe if cfg.dns_filter.safe_search else None)
    before = snapshot(target, base)
    _write(files)
    rotate_log(target, base)
    after = snapshot(target, base)
    if before["running"] and before["files"] == after["files"]:
        # idempotent apply: same files, resolver up -> no restart (no cache flush)
        return {"ok": True, "error": None, "commands": [], "warnings": files["warnings"], "unchanged": True,
                "detail": f"{len(files['index'])} blocked domains, upstream {ups} (unchanged)"}
    res = start(target, base)
    res["warnings"] = files["warnings"]
    res["detail"] = f"{len(files['index'])} blocked domains, upstream {ups}"
    return res


def restore(snap: dict, target: str, base=None) -> dict:
    if not snap:
        return {"ok": True, "error": None}
    td = target_dir(target, base)
    for n, text in snap["files"].items():
        p = td / n
        if text is None:
            p.unlink(missing_ok=True)
        else:
            p.write_text(text)
    if snap.get("running") and snap["files"].get("dnsmasq.conf"):
        r = start(target, base)
        return {"ok": r["ok"], "error": r.get("error")}
    stop(target, base)
    return {"ok": True, "error": None}


_ROTATE = threading.Lock()


def rotate_log(target: str, base=None, limit: int = LOG_ROTATE_BYTES) -> bool:
    """Keep one old generation; dnsmasq reopens its log file on SIGUSR2 (dnsmasq(8)). Called every second by
    the background poller (api/security.py) and by ``stats``."""
    log = target_dir(target, base, create=False) / "dnsmasq.log"
    with _ROTATE:
        return log.exists() and log.stat().st_size >= limit and _rotate(log)


def _rotate(log: Path) -> bool:
    st = log.stat()
    os.replace(log, log.with_suffix(".log.1"))
    # dnsmasq has dropped privileges (user nobody/dnsmasq) and may not be allowed to
    # create a file in the 0700 data dir: pre-create it with the same owner
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
    os.close(fd)
    try:
        os.chown(log, st.st_uid, st.st_gid)
    except OSError:
        pass
    pid_file = log.with_name("dnsmasq.pid")
    try:
        os.kill(int(pid_file.read_text().strip()), signal.SIGUSR2)
    except (OSError, ValueError):
        pass
    return True


# ---------------------------------------------------------------- query log

_LINE = re.compile(r"^(\w{3}\s+\d+\s[\d:]{8}) dnsmasq\[\d+\]: (\d+) ([0-9a-fA-F.:]+)/(\d+) (\S+) (.*)$")


def _query_name(text: str) -> str:
    """The client chooses the name, blanks included; quote such a name so that it cannot pass for another one."""
    name = text.strip()
    return name if re.fullmatch(r"\S*", name) else json.dumps(name)


def parse_log(lines, idx: dict[str, str] | None = None, allowed: list[str] | None = None) -> list[dict]:
    """dnsmasq ``log-queries=extra`` lines -> one record per query (by serial)."""
    recs: dict[str, dict] = {}
    order: list[str] = []
    for line in lines:
        m = _LINE.match(line.rstrip("\n"))
        if not m:
            continue
        ts, serial, client, _port, action, rest = m.groups()
        key = f"{serial}:{client}"
        if action.startswith("query["):
            name = _query_name(rest.rsplit(" from ", 1)[0])
            if key in recs:  # serial reuse after restart
                order.remove(key)
            recs[key] = {"time": ts, "client": client, "type": action[6:-1], "name": name, "status": "pending",
                         "answer": None, "upstream": None}
            order.append(key)
            continue
        r = recs.get(key)
        if not r:
            continue
        if action == "forwarded":
            r["upstream"] = rest.rsplit(" to ", 1)[-1].strip()
            r["status"] = "forwarded"
        elif action in ("reply", "cached", "config") or action.startswith("/"):
            ans = rest.rsplit(" is ", 1)[-1].strip()
            if r["answer"] is None:
                r["answer"] = ans
            if action == "config":
                r["status"] = "blocked"
            elif action == "cached" and r["status"] == "pending":
                r["status"] = "cached"
            elif action == "reply":
                r["status"] = "allowed" if r["status"] in ("pending", "forwarded") else r["status"]
            elif action.startswith("/"):
                r["status"] = "local"
    out = []
    for k in order:
        r = recs[k]
        if r["status"] == "blocked" and idx is not None:
            c = classify(r["name"].strip('"'), idx, set())  # classify why it WAS blocked, ignoring later allowlisting
            r["category"] = c.get("category", "custom")
            r["rule"] = c.get("rule")
        if r["status"] in ("cached",) and r["answer"] in ("NXDOMAIN",):
            r["status"] = "nxdomain"
        out.append(r)
    return out


def _tail(path: Path, max_bytes: int = 4 * 1024 * 1024) -> list[str]:
    if not path.exists():
        return []
    with open(path, "rb") as f:
        f.seek(0, 2)
        size = f.tell()
        f.seek(max(0, size - max_bytes))
        data = f.read().decode(errors="replace")
    lines = data.splitlines()
    return lines[1:] if size > max_bytes else lines


def _log_lines(target: str, base=None) -> list[str]:
    td = target_dir(target, base, create=False)
    return _tail(td / "dnsmasq.log.1", 1024 * 1024) + _tail(td / "dnsmasq.log")


def answers(target: str, base=None) -> dict[str, set[str]]:
    """Question name -> addresses the resolver answered (its own log; an alias counts for the name asked)."""
    asked: dict[str, str] = {}
    out: dict[str, set[str]] = {}
    for line in _log_lines(target, base):
        m = _LINE.match(line)
        if not m:
            continue
        _ts, serial, client, port, action, rest = m.groups()
        key = f"{serial}:{client}:{port}"
        if action.startswith("query["):
            asked[key] = _query_name(rest.rsplit(" from ", 1)[0]).lower()
        elif key in asked and (action in ("reply", "cached") or action.startswith("/")):
            try:
                out.setdefault(asked[key], set()).add(str(ipaddress.ip_address(rest.rsplit(" is ", 1)[-1].strip())))
            except ValueError:
                pass  # <CNAME>, NXDOMAIN, ...
    return out


def _records(target: str, base=None) -> list[dict]:
    td = target_dir(target, base, create=False)
    try:
        idx = json.loads((td / "index.json").read_text())
    except (OSError, ValueError):
        idx = {}
    return parse_log(_log_lines(target, base), idx)


def queries(target: str, limit: int = 200, q: str | None = None, status: str | None = None, base=None) -> list[dict]:
    recs = _records(target, base)
    if q:
        recs = [r for r in recs if q.lower() in r["name"] or q == r["client"]]
    if status:
        recs = [r for r in recs if r["status"] == status]
    return list(reversed(recs[-max(1, min(limit, 5000)):]))


def stats(target: str, base=None) -> dict:
    """Contract for analytics: queries, blocked, top blocked domains, top clients,
    by category, recent query log entries."""
    rotate_log(target, base)
    recs = _records(target, base)
    blocked = [r for r in recs if r["status"] == "blocked"]
    return {
        "target": target,
        "time": time.time(),
        "running": running(target, base),
        "queries": len(recs),
        "blocked": len(blocked),
        "allowed": sum(1 for r in recs if r["status"] in ("allowed", "forwarded")),
        "cached": sum(1 for r in recs if r["status"] == "cached"),
        "block_ratio": round(len(blocked) / len(recs), 4) if recs else 0.0,
        "top_blocked": [{"name": n, "count": c} for n, c in Counter(r["name"] for r in blocked).most_common(10)],
        "top_queried": [{"name": n, "count": c} for n, c in Counter(r["name"] for r in recs).most_common(10)],
        "top_clients": [{"client": n, "count": c} for n, c in Counter(r["client"] for r in recs).most_common(10)],
        "by_category": dict(Counter(r.get("category", "custom") for r in blocked)),
        "by_type": dict(Counter(r["type"] for r in recs)),
        "recent": list(reversed(recs[-50:])),
    }


def status(cfg: FacConfig, target: str, base=None) -> dict:
    td = target_dir(target, base, create=False)
    try:
        idx = json.loads((td / "index.json").read_text())
    except (OSError, ValueError):
        idx = {}
    st = procs.status(base or _DATA_DIR, PROC, ns_of(target)) if not _use_unit(target) else {"unit": UNIT}
    return {
        "target": target, "enabled": cfg.dns_filter.enabled, "needed": needed(cfg),
        "running": running(target, base), "process": st, "mode": "systemd" if _use_unit(target) else "supervised",
        "installed": bool(runner.which("dnsmasq")), "listen_interfaces": svc.dns_listen_interfaces(cfg),
        "upstream": [LAB_UPSTREAM] if target == "lab" else cfg.dns_filter.upstream,
        "blocked_entries": len(idx), "categories": cfg.dns_filter.categories, "lists": cfg.dns_filter.lists,
        "conf_path": str(td / "dnsmasq.conf"), "log_path": str(td / "dnsmasq.log"),
        "enforcement": {"redirect": cfg.dns_filter.enabled and cfg.dns_filter.force_redirect,
                        "block_dot": cfg.dns_filter.enabled and cfg.dns_filter.block_dot,
                        "doh_ips": len(cfg.dns_filter.doh_block_ips)},
    }

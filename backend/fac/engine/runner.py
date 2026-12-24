"""Single choke point for every external command FAC executes.

* Commands are always argv lists (never a shell string) -> no shell injection.
* Optional network-namespace target (``ip netns exec <ns> ...``) used by the
  built-in practice Lab.
* Every execution is recorded in a ring buffer so the GUI can show the *real*
  CLI behind each button (the "CLI connection" learning feature).
"""
from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import threading
import time
from collections import deque
from dataclasses import asdict, dataclass

_HISTORY: deque = deque(maxlen=300)
AFTER_RUN: list = []  # callbacks run after every command (procs.reap)
_LOCK = threading.Lock()


@dataclass
class CmdResult:
    argv: list[str]
    rc: int
    stdout: str
    stderr: str
    duration_ms: int
    ts: float

    @property
    def ok(self) -> bool:
        return self.rc == 0

    @property
    def cmdline(self) -> str:
        """The command as text. The GUI offers it for copying, so it has to mean the same when pasted into a shell."""
        return shlex.join(self.argv)

    def as_dict(self) -> dict:
        return asdict(self) | {"cmdline": self.cmdline}


# As root, bare command names resolve only in root-owned system directories,
# never in a PATH entry another user can write (e.g. ~/.local/bin via sudo -E).
SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def harden_path() -> None:
    if os.geteuid() == 0:
        os.environ["PATH"] = SAFE_PATH


harden_path()


def labns(name: str | None) -> str | None:
    """Map a logical Lab namespace id ("fac-fw", "fac-lan", ...) to the real
    netns name. ``FAC_LAB_PREFIX`` lets several FAC instances (parallel
    developers / CI jobs) each own a private Lab, e.g. prefix "dev1" ->
    "dev1-fw". Default prefix "fac" keeps names unchanged."""
    if not name:
        return name
    prefix = os.environ.get("FAC_LAB_PREFIX", "fac")
    if prefix != "fac" and name.startswith("fac-"):
        return f"{prefix}-{name[4:]}"
    return name


def which(tool: str) -> str | None:
    for p in (shutil.which(tool), f"/usr/sbin/{tool}", f"/sbin/{tool}", f"/usr/bin/{tool}"):
        if p and os.path.exists(p):
            return p
    return None


# wireguard-go keeps its control socket in the *global* directory
# /run/wireguard/<if>.sock (not per network namespace), so two userspace
# interfaces with the same name in different Lab namespaces (parallel labs,
# FAC_LAB_PREFIX) would collide. Inside a namespace FAC therefore runs ``wg`` and
# ``wireguard-go`` in a private mount namespace where /run/wireguard is a
# per-netns directory (/run/fac-wg/<netns>). Arguments are passed as positional
# parameters ("$1", "$@"), never interpolated into the shell text.
WG_SOCK_ROOT = "/run/fac-wg"
_WG_WRAP = 'mkdir -p "$1" /run/wireguard && mount --bind "$1" /run/wireguard && shift && exec "$@"'
_WG_TOOLS = ("wg", "wireguard-go")


def wg_sock_dir(ns: str) -> str:
    return f"{WG_SOCK_ROOT}/{ns}"


def ns_argv(argv: list[str], ns: str | None) -> list[str]:
    """argv for running ``argv`` inside the (already prefixed) namespace ``ns``."""
    argv = list(argv)
    if not ns:
        return argv
    if argv and argv[0] in _WG_TOOLS and os.environ.get("FAC_WG_ISOLATE", "1") != "0" \
            and shutil.which("unshare") and shutil.which("mount"):
        argv = ["unshare", "-m", "--propagation", "private", "sh", "-c", _WG_WRAP, "fac-wg", wg_sock_dir(ns), *argv]
    return ["ip", "netns", "exec", ns, *argv]


def run(argv: list[str], ns: str | None = None, input: str | None = None, timeout: float = 15,
        record: bool = True) -> CmdResult:
    ns = labns(ns)
    full = ns_argv(argv, ns)
    # what the operator would type (the wg socket wrapper is an implementation detail)
    shown = (["ip", "netns", "exec", ns] if ns else []) + list(argv)
    t0 = time.time()
    try:
        p = subprocess.run(full, input=input, capture_output=True, text=True, timeout=timeout)
        rc, out, err = p.returncode, p.stdout, p.stderr
    except FileNotFoundError as e:
        rc, out, err = 127, "", f"command not found: {e.filename}"
    except subprocess.TimeoutExpired as e:
        rc, out, err = 124, (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or ""), "timeout"
    res = CmdResult(shown, rc, out, err, int((time.time() - t0) * 1000), t0)
    if record:
        with _LOCK:
            _HISTORY.append(res)
    for fn in AFTER_RUN:
        try:
            fn()
        except Exception:  # pragma: no cover - never break a command for housekeeping
            pass
    return res


def history(limit: int = 100) -> list[dict]:
    with _LOCK:
        items = list(_HISTORY)
    out = []
    # newest *started* first (a long tcpdump finishes after later short commands)
    for r in sorted(items, key=lambda r: r.ts, reverse=True)[:max(0, limit)]:
        d = r.as_dict()
        d["ts_end"] = round(r.ts + r.duration_ms / 1000, 3)
        d["stdout"] = d["stdout"][:2000]
        d["stderr"] = d["stderr"][:1000]
        out.append(d)
    return out

"""Supervise long-running engine processes (dnsmasq, suricata, wireguard-go,
samplers...) for both targets.

* target ``lab``  -> the process is spawned inside the namespace with
  ``ip netns exec`` and tracked by a pidfile under ``<data_dir>/run``.
* target ``host`` -> prefer the distribution's systemd unit when one is given
  (``systemctl``); otherwise spawn and track exactly like the lab.

All commands are recorded by ``runner`` so the CLI console shows them.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from pathlib import Path

from . import runner


# Popen objects of processes we started, so they can be reaped (no zombies)
_POPENS: dict[int, subprocess.Popen] = {}


def track(p: subprocess.Popen) -> None:
    _POPENS[p.pid] = p
    reap()


def reap() -> None:
    """poll() every child we started: an exited child is reaped (no zombie)."""
    for pid, p in list(_POPENS.items()):
        try:
            done = p.poll() is not None
        except Exception:  # pragma: no cover - defensive
            done = True
        if done:
            _POPENS.pop(pid, None)


# every runner.run() reaps finished children too, so a crashed engine does not
# stay a zombie until somebody asks for its status
runner.AFTER_RUN.append(reap)


def _run_dir(data_dir) -> Path:
    p = Path(data_dir) / "run"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _meta_path(data_dir, name: str, ns: str | None) -> Path:
    return _run_dir(data_dir) / f"{name}@{ns or 'host'}.json"


def _stat(pid: int) -> list[str] | None:
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return None


def starttime(pid: int | None) -> int | None:
    """Kernel start time of ``pid`` (clock ticks since boot, proc(5) field 22).
    Stored next to the pid so a recycled pid (e.g. after a reboot) is never
    mistaken for - or signalled as - the process FAC started."""
    st = _stat(pid) if pid else None
    try:
        return int(st[19]) if st else None
    except (ValueError, IndexError):
        return None


def alive(pid: int | None, start: int | None = None) -> bool:
    if not pid:
        return False
    reap()
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    st = _stat(pid)
    if not st or st[0] == "Z":  # gone / zombie
        return False
    if start is not None and starttime(pid) != start:
        return False  # pid was recycled by an unrelated process
    return True


def _meta(m: Path) -> dict:
    try:
        return json.loads(m.read_text())
    except (OSError, ValueError):
        return {}


def spawn(data_dir, name: str, argv: list[str], ns: str | None = None, log: str | None = None,
          env: dict | None = None) -> dict:
    """Start (or restart) a managed process. Returns status()."""
    stop(data_dir, name, ns)
    ns = runner.labns(ns)
    full = runner.ns_argv(argv, ns)
    shown = (["ip", "netns", "exec", ns] if ns else []) + list(argv)
    out = open(log, "ab") if log else subprocess.DEVNULL
    try:
        p = subprocess.Popen(full, stdout=out, stderr=subprocess.STDOUT if log else subprocess.DEVNULL,
                             start_new_session=True, env={k: v for k, v in os.environ.items() if k != "FAC_ADMIN_PASSWORD"} | (env or {}))
    finally:
        if log:
            out.close()
    track(p)
    _meta_path(data_dir, name, ns).write_text(json.dumps({"pid": p.pid, "argv": shown, "started": time.time(),
                                                           "starttime": starttime(p.pid), "log": log}))
    with runner._LOCK:
        runner._HISTORY.append(runner.CmdResult(shown, 0, f"spawned pid {p.pid}", "", 0, time.time()))
    time.sleep(0.2)
    return status(data_dir, name, ns)


def stop(data_dir, name: str, ns: str | None = None, timeout: float = 3.0) -> bool:
    ns = runner.labns(ns)
    m = _meta_path(data_dir, name, ns)
    if not m.exists():
        return False
    d = _meta(m)
    pid, start = d.get("pid"), d.get("starttime")
    if alive(pid, start):
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            pass
        t0 = time.time()
        while alive(pid, start) and time.time() - t0 < timeout:
            time.sleep(0.1)
        if alive(pid, start):
            try:
                os.killpg(pid, signal.SIGKILL)
            except OSError:
                pass
    m.unlink(missing_ok=True)
    return True


def status(data_dir, name: str, ns: str | None = None) -> dict:
    ns = runner.labns(ns)
    m = _meta_path(data_dir, name, ns)
    if not m.exists():
        return {"name": name, "ns": ns, "running": False}
    d = _meta(m)
    return {"name": name, "ns": ns, "running": alive(d.get("pid"), d.get("starttime")), **d}


def systemctl(action: str, unit: str) -> runner.CmdResult:
    return runner.run(["systemctl", action, unit], timeout=30)


def unit_active(unit: str) -> bool:
    return runner.run(["systemctl", "is-active", "--quiet", unit], record=False, timeout=10).ok


def unit_enabled(unit: str) -> bool:
    return runner.run(["systemctl", "is-enabled", "--quiet", unit], record=False, timeout=10).ok


def has_systemd() -> bool:
    return Path("/run/systemd/system").exists()

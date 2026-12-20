"""V3/V4/V23 on a DISPOSABLE VM, from its console: apply the current candidate to the host, do not confirm
it, and check that FAC brings the previous state back by itself. Talks to the installed FAC service.

    sudo .venv/bin/python tests/vmware/verify_host_rollback.py rollback --this-is-a-disposable-vm
    sudo reboot
    sudo .venv/bin/python tests/vmware/verify_host_rollback.py state      # changes nothing

The password is asked for (or FAC_ADMIN_PASSWORD). Prints JSON; exit code 1 = not as expected.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request


class Api:
    def __init__(self, url: str):
        self.url, self.token = url.rstrip("/"), None
        self.ssl = ssl._create_unverified_context()  # this machine's own self-signed certificate

    def __call__(self, path: str, body: dict | None = None) -> dict:
        head = {"X-FAC-Request": "1", "Content-Type": "application/json"}
        if self.token:
            head["X-FAC-Session"] = self.token
        req = urllib.request.Request(self.url + path, None if body is None else json.dumps(body).encode(), head)
        with urllib.request.urlopen(req, timeout=60, context=self.ssl if self.url.startswith("https") else None) as r:
            return json.load(r)


def out(*argv: str) -> str:
    return subprocess.run(argv, capture_output=True, text=True).stdout.strip()


def table() -> str:
    """The loaded FAC table without its counters."""
    return re.sub(r"packets \d+ bytes \d+", "", out("nft", "list", "table", "inet", "fac"))


def gateway() -> str | None:
    m = re.search(r"default via (\S+)", out("ip", "route", "show", "default"))
    return m.group(1) if m else None


def state(api: Api) -> dict:
    st = api("/api/apply/status?target=host")
    units = {u: out("systemctl", "is-active", u) for u in ("fac", "fac-lockdown")}
    boot = {u: out("systemctl", "show", "-p", "ActiveEnterTimestamp", "--value", u) for u in units}
    res = {"live": st["live"], "alerts": st["alerts"], "pending": st["pending"], "units": units, "active_since": boot}
    return {**res, "ok": st["live"]["state"] == "loaded" and not st["alerts"]}


def rollback(api: Api, seconds: int) -> dict:
    before, gw = table(), gateway()
    r = api("/api/apply", {"target": "host", "confirm_timeout": seconds, "message": "verify_host_rollback"})
    res: dict = {"apply_ok": r["ok"], "error": r.get("error"), "gateway": gw}
    if not r["ok"]:
        return {**res, "ok": False}
    res["ping_gw_during"] = bool(gw) and subprocess.run(["ping", "-c", "2", "-W", "2", gw], capture_output=True).returncode == 0
    res["gui_during"] = bool(api("/api/apply/status?target=host")["pending"])
    time.sleep(seconds + 10)
    st = api("/api/apply/status?target=host")
    res["last_event"] = (st["last_event"] or {}).get("type")
    res["restored"] = table() == before
    return {**res, "ok": res["last_event"] == "rolled_back" and res["restored"] and res["gui_during"] and not st["alerts"]}


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("what", choices=["rollback", "state"])
    p.add_argument("--url", default="https://127.0.0.1:8443")
    p.add_argument("--seconds", type=int, default=20, help="confirm window")
    p.add_argument("--this-is-a-disposable-vm", action="store_true", dest="vm")
    a = p.parse_args()
    if os.geteuid() != 0:
        p.error("run as root")
    if a.what == "rollback" and not (a.vm and out("systemd-detect-virt") not in ("", "none")):
        p.error("this replaces the firewall of THIS machine for a moment: only on a disposable VM, from its console, "
                "with --this-is-a-disposable-vm")
    api = Api(a.url)
    api.token = api("/api/login", {"username": "admin", "password": os.environ.get("FAC_ADMIN_PASSWORD") or getpass.getpass()})["token"]
    res = state(api) if a.what == "state" else rollback(api, a.seconds)
    print(json.dumps(res, indent=1, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())

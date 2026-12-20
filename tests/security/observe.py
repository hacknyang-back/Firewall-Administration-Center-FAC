"""Drive a throwaway FAC server through its read paths and GUI pages so the
network (tshark) and behaviour (strace) observers have real traffic to record.

Run by tests/security/run_observe.sh inside an isolated network namespace.
Usage: observe.py <base_url> <out_dir>   (password in FAC_ADMIN_PASSWORD)
Writes <out_dir>/observe.json: API calls made, GUI pages loaded, and every
browser request that left 127.0.0.1 (the FAC frontend must make none).
"""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import urlparse

import httpx

BASE, OUT = sys.argv[1].rstrip("/"), sys.argv[2]
PAGES = ["dashboard", "interfaces", "zones", "routes", "topology", "lab", "policies", "addresses", "services",
         "nat", "sessions", "traffic", "fwlog", "audit", "reports", "threats", "ids", "appctrl", "dns", "vpn",
         "qos", "simulator", "capture", "cli", "ruleset", "configuration", "engines", "admin", "about", "trust",
         "easy", "learn", "boarding"]
SKIP = re.compile(r"/stream|/live|/events/tail|/capture/")  # long-lived responses

c = httpx.Client(base_url=BASE, timeout=10)
r = c.post("/api/login", json={"username": "admin", "password": os.environ["FAC_ADMIN_PASSWORD"]})
r.raise_for_status()
tok = r.json()["token"]
c.headers["X-FAC-Session"] = tok
calls = []
for path, ops in c.get("/api/openapi.json").json()["paths"].items():
    if "get" not in ops or "{" in path or SKIP.search(path):
        continue
    try:
        calls.append([path, c.get(path).status_code])
    except httpx.HTTPError as e:
        calls.append([path, type(e).__name__])
cfg = c.get("/api/config").json()
calls.append(["PUT /api/config", c.put("/api/config", json=cfg, headers={"X-FAC-Request": "1"}).status_code])

external, pages = [], []
from playwright.sync_api import sync_playwright  # noqa: E402

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome",
                          args=["--no-sandbox", "--disable-background-networking", "--disable-component-update",
                                "--no-first-run", "--disable-sync"])
    ctx = b.new_context()
    ctx.add_init_script(f"sessionStorage.setItem('fac.session', {json.dumps(tok)})")
    pg = ctx.new_page()
    csp = []
    pg.on("request", lambda q: external.append(q.url) if urlparse(q.url).hostname not in ("127.0.0.1", None)
          and not q.url.startswith(("data:", "blob:")) else None)
    pg.on("console", lambda m: csp.append(m.text) if "Content Security Policy" in m.text else None)
    for name in PAGES:
        pg.goto(f"{BASE}/#/{name}")
        pg.wait_for_timeout(1200)
        pages.append([name, pg.title()])
    b.close()

json.dump({"api_calls": calls, "pages": pages, "browser_external_requests": sorted(set(external)),
           "csp_console_violations": csp}, open(os.path.join(OUT, "observe.json"), "w"), indent=1)
print(f"api {len(calls)} pages {len(pages)} external {len(set(external))} csp {len(csp)}")

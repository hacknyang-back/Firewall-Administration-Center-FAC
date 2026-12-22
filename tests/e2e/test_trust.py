"""Security & Trust screen: shows the generated record (frontend/data/security-trust.json)
inside the console and before sign-in (trust.html), with authentication on.

The counts on screen must equal the data file, every check must be listed, and the
public page must not need (or open) an authenticated API.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "frontend/data/security-trust.json"
CHROME = next((p for p in (os.environ.get("FAC_CHROME"), "/usr/bin/google-chrome", shutil.which("google-chrome"),
                           shutil.which("chromium"), shutil.which("chromium-browser")) if p and os.path.exists(p)), None)
sync_api = pytest.importorskip("playwright.sync_api")
if not CHROME:
    pytest.skip("Chrome/Chromium not available", allow_module_level=True)
if not DATA.exists():
    pytest.skip("security-trust.json not generated yet (tests/security/build_trust_data.py)", allow_module_level=True)
PW = "trust-test-password-1"


@pytest.fixture(scope="module")
def server():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    data = tempfile.mkdtemp(prefix="fac-trust-test-")
    env = dict(os.environ, FAC_DATA_DIR=data, FAC_AUTH="on", FAC_ADMIN_PASSWORD=PW)
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "fac.app:create_app", "--host", "127.0.0.1",
                             "--port", str(port)], cwd=ROOT / "backend", env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            urllib.request.urlopen(base + "/api/session", timeout=1)
            break
        except Exception:
            time.sleep(0.1)
    yield base
    proc.terminate()
    proc.wait(5)
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture()
def page(server):
    with sync_api.sync_playwright() as p:
        b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
        ctx = b.new_context(viewport={"width": 1366, "height": 900})
        pg = ctx.new_page()
        pg.errors, pg.api = [], []
        pg.on("console", lambda m: pg.errors.append(m.text) if m.type == "error" else None)
        pg.on("pageerror", lambda e: pg.errors.append(str(e)))
        pg.on("request", lambda r: pg.api.append(r.url) if "/api/" in r.url else None)
        yield pg
        b.close()


def _check_record(pg, d):
    pg.wait_for_selector(".trust-row")
    rows = pg.locator(".trust-row")
    assert rows.count() == len(d["checks"]) + len(d["product_checks"]) + len(d.get("ai_checks", []))
    for c in d["checks"]:
        assert d["checks"] and pg.locator(f"#chk-{c['id']} summary .chip").first.inner_text() == c["status"]
    shown = {li.locator(".chip").inner_text(): int(li.locator("b").inner_text()) for li in pg.locator(".trust-counts li").all()}
    for s in shown:
        assert shown[s] == sum(1 for c in d["checks"] if c["status"] == s), s
    assert pg.locator(".trust-record dd.mono").first.inner_text() == d["commit"][:12]
    pg.locator(f"#chk-{d['checks'][0]['id']} summary").click()
    assert pg.locator(f"#chk-{d['checks'][0]['id']} .trust-detail dt").count() >= 4
    assert pg.locator(".trust-findings tbody tr").count() == len(d["findings"])


def test_public_trust_page_before_sign_in(page, server):
    d = json.loads(DATA.read_text())
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(server + "/api/config")
    assert e.value.code == 401  # auth is really on
    r = urllib.request.urlopen(server + "/trust.html")
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    page.goto(server + "/trust.html")
    _check_record(page, d)
    # the only API it touches is the public session probe (for the running version)
    assert {u.split("/api/")[1] for u in page.api} <= {"session"}
    assert page.errors == []


def test_console_trust_page_after_sign_in(page, server):
    d = json.loads(DATA.read_text())
    page.goto(server + "/")
    page.fill("#login-pass", PW)
    page.click("form button[type=submit]")
    page.wait_for_selector(".hn-nav a[data-id='trust']")
    page.goto(server + "/#/trust")
    _check_record(page, d)
    assert page.errors == []

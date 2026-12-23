"""Security Assurance regression tests (docs/SECURITY_ASSURANCE_REPORT.md, SA-*).

Access control over every API operation, browser security headers, login
throttling, no default password, username timing, Swagger UI opt-in, root
command lookup, and input-validation payloads at the API boundary.
"""
import json
import os
import re
import stat
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import ROOT, login
from fastapi.testclient import TestClient

import fac.app as appmod
import fac.auth as authmod
from fac.app import create_app
from fac.engine import runner
from fac.models import FacConfig

H = {"X-FAC-Request": "1"}
PUBLIC = {("post", "/api/login"), ("post", "/api/logout"), ("get", "/api/session")}


@pytest.fixture
def client(data_dir, monkeypatch):
    monkeypatch.setattr("fac.app.AUTH_DISABLED", False)
    return TestClient(create_app(data_dir))


def operations(c):
    for path, ops in c.get("/api/openapi.json").json()["paths"].items():
        for m in ops:
            yield m, path, re.sub(r"\{[^}]+\}", "x", path)


def test_every_api_operation_requires_login(client):
    """SA-AC1: enumerated from the OpenAPI schema, so a new router cannot slip through."""
    ops = list(operations(client))
    assert len(ops) > 100
    open_ops = [(m, p) for m, p, url in ops if client.request(m.upper(), url, json={}).status_code != 401]
    assert set(open_ops) <= PUBLIC, open_ops


def test_every_mutating_operation_requires_csrf_header(client):
    """SA-AC2: a logged-in browser tricked into a cross-site POST lacks X-FAC-Request."""
    assert login(client).status_code == 200
    bad = [(m, p) for m, p, url in operations(client)
           if m != "get" and (m, p) not in PUBLIC and client.request(m.upper(), url, json={}).status_code != 403]
    assert bad == []


@pytest.mark.parametrize("path", ["/", "/index.html", "/api/session", "/api/openapi.json"])
def test_security_headers(client, path):
    """SA-01 (SEC-A1): CSP with self-only scripts, no framing by other sites, nosniff."""
    r = client.get(path)
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "'unsafe-eval'" not in csp
    assert "frame-ancestors 'self'" in csp and "object-src 'none'" in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "SAMEORIGIN"
    assert r.headers["referrer-policy"] == "no-referrer"


def test_gui_pages_have_no_inline_script():
    """script-src 'self' blocks inline scripts: the shipped pages must not need them."""
    fe = appmod.FRONTEND
    for page in ("index.html", "edu-dev.html"):
        html = (fe / page).read_text()
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), page
        assert not re.search(r"\son[a-z]+=", html), page


def test_login_throttled_per_client(client):
    """SA-02 (SEC-A2): 10 failures in 5 minutes -> 429 with Retry-After, even for the right password."""
    for _ in range(authmod.LOGIN_MAX_FAILS):
        assert login(client, "wrong-password").status_code == 401
    r = login(client)
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    assert any(x["detail"].startswith("throttled") and not x["ok"] for x in client.app.state.store.audit_tail())


def test_throttle_window_expires(tmp_path, monkeypatch):
    a = authmod.Auth(tmp_path)
    now = [1000.0]
    monkeypatch.setattr(authmod.time, "time", lambda: now[0])
    for _ in range(authmod.LOGIN_MAX_FAILS):
        assert a.attempt("10.0.0.1") == 0
    assert a.attempt("10.0.0.1") > 0 and a.attempt("10.0.0.2") == 0
    now[0] += authmod.LOGIN_WINDOW_SEC + 1
    assert a.attempt("10.0.0.1") == 0


def test_successful_login_clears_failures(client):
    for _ in range(authmod.LOGIN_MAX_FAILS - 1):
        login(client, "wrong-password")
    assert login(client).status_code == 200
    assert login(client, "wrong-password").status_code == 401  # counter restarted, not 429


def test_parallel_guesses_cannot_pass_the_limit(tmp_path):
    a = authmod.Auth(tmp_path)
    with ThreadPoolExecutor(30) as ex:
        waits = list(ex.map(lambda _: a.attempt("10.0.0.1"), range(60)))
    assert waits.count(0) == authmod.LOGIN_MAX_FAILS


def test_cookie_is_neither_set_nor_accepted(client):
    """Cookies reach every port of a host: another web server there would get the session."""
    r = login(client)
    assert "fac_session=\"\"" in r.headers["set-cookie"]  # only clears what older releases left
    other = TestClient(client.app, headers=H, cookies={"fac_session": r.json()["token"]})
    opened = [(m, p) for m, p, url in operations(client)
              if other.request(m.upper(), url, json={}).status_code != 401 and (m, p) not in PUBLIC]
    assert opened == [] and other.get("/api/session").json()["authenticated"] is False


def test_password_change_needs_the_current_one_and_ends_other_sessions(client):
    login(client)
    other = TestClient(client.app, headers=H)
    login(other)
    new = {"current": "hacknyang", "password": "another-password"}
    assert client.post("/api/password", headers=H, json=new | {"current": "wrong"}).status_code == 403
    assert other.get("/api/me").status_code == 200
    assert client.post("/api/password", headers=H, json=new).status_code == 200
    assert client.get("/api/me").status_code == 200 and other.get("/api/me").status_code == 401
    assert login(TestClient(client.app)).status_code == 401
    f = client.app.state.auth.path
    assert stat.S_IMODE(f.stat().st_mode) == 0o600 and not f.with_suffix(".tmp").exists()


def test_login_with_the_old_password_cannot_outlive_its_change(tmp_path, monkeypatch):
    """A login that already passed the password check must not open its session after the others were ended."""
    a = authmod.Auth(tmp_path)
    checked, real = threading.Event(), a.verify

    def slow(user, pw):
        ok = real(user, pw)
        if threading.current_thread().name == "login":
            checked.set()
            time.sleep(0.3)  # the password change arrives here
        return ok
    monkeypatch.setattr(a, "verify", slow)
    got = []
    t = threading.Thread(target=lambda: got.append(a.login("admin", "hacknyang")), name="login")
    t.start()
    checked.wait(5)
    assert a.change_password("admin", "hacknyang", "another-password", None)
    t.join()
    assert got[0] and a.check(got[0]) is None


def test_installer_never_imports_from_its_start_folder():
    for n, line in enumerate((ROOT / "install.sh").read_text().splitlines(), 1):
        assert not re.search(r"python3?\"? +-c\b", line), f"install.sh:{n} needs -I"


def test_session_has_an_absolute_end(tmp_path, monkeypatch):
    a = authmod.Auth(tmp_path)
    now = [1000.0]
    monkeypatch.setattr(authmod.time, "time", lambda: now[0])
    tok = a.login("admin", "hacknyang")
    while now[0] < 1000 + authmod.SESSION_MAX:  # an open page polls for ever
        assert a.check(tok) == "admin"
        now[0] += 3600
    now[0] += 1
    assert a.check(tok) is None


def test_development_mode_keeps_csrf_and_refuses_foreign_names(client):
    client.app.state.auth_disabled = True
    assert client.post("/api/lab/destroy").status_code == 403  # any web page could send this
    for host, ok in (("127.0.0.1:8080", True), ("localhost:8080", True), ("[::1]:8080", True), ("192.168.0.7", True),
                     ("evil.example", False), ("evil.example:8080", False), ("", True)):
        assert (client.get("/api/config", headers={"Host": host}).status_code == 200) is ok, host


def test_service_preview_never_shows_a_private_key(client):
    login(client)
    c = client.app.state.store.candidate().model_dump()
    c["wireguard"].update(enabled=True, private_key="aB3" + "x" * 39 + "A=")
    client.app.state.store.save_candidate(FacConfig.model_validate(c))
    assert c["wireguard"]["private_key"] not in client.get("/api/compile/services").text


@pytest.mark.parametrize("opt", ["filemd5:/etc/shadow", "filesha1: x", "filesha256:list"])
def test_custom_rules_cannot_name_files(opt):
    with pytest.raises(ValueError, match="forbidden"):
        FacConfig.model_validate({"ips": {"custom_rules": [f'alert http any any -> any any (msg:"x"; {opt}; sid:1000001;)']}})


def test_names_do_not_accept_a_trailing_newline():
    with pytest.raises(ValueError):
        FacConfig.model_validate({"zones": [{"name": "LAN\n", "role": "lan", "interfaces": []}]})


def _run_prod(tmp_path, **env):
    """The uvicorn command line run.sh --prod would start."""
    py = tmp_path / "python3"
    py.write_text('#!/bin/sh\necho "$@"\n')
    py.chmod(0o755)
    (tmp_path / "run.sh").write_text((ROOT / "run.sh").read_text())  # no .venv next to it: uses python3 from PATH
    base = {"PATH": f"{tmp_path}:/usr/bin:/bin", "FAC_DATA_DIR": str(tmp_path)}
    return subprocess.run(["bash", str(tmp_path / "run.sh"), "--prod"], env=base | env, capture_output=True, text=True)


def test_unusable_tls_files_never_mean_clear_text_on_the_network(tmp_path):
    crt, key = tmp_path / "c.pem", tmp_path / "k.pem"
    r = _run_prod(tmp_path, FAC_TLS_CERT=str(crt), FAC_TLS_KEY=str(key))
    assert "--host 127.0.0.1" in r.stdout and "--ssl" not in r.stdout and "ERROR" in r.stderr
    crt.touch(), key.touch()
    r = _run_prod(tmp_path, FAC_TLS_CERT=str(crt), FAC_TLS_KEY=str(key))
    assert "--host 0.0.0.0" in r.stdout and f"--ssl-keyfile {key}" in r.stdout
    assert "--no-proxy-headers" in r.stdout  # the client address is never taken from a header


def test_no_certificate_means_this_machine_only(tmp_path):
    r = _run_prod(tmp_path)
    assert "--host 127.0.0.1" in r.stdout and "--ssl" not in r.stdout and "warning" in r.stderr
    assert "--host 10.0.0.5" in _run_prod(tmp_path, FAC_HOST="10.0.0.5").stdout  # somebody insists (own TLS in front)


def test_no_default_admin_password(tmp_path, monkeypatch):
    """SA-04: without FAC_ADMIN_PASSWORD the first password is random and stored 0600."""
    monkeypatch.delenv("FAC_ADMIN_PASSWORD", raising=False)
    a = authmod.Auth(tmp_path)
    f = tmp_path / authmod.INITIAL_PW_FILE
    pw = f.read_text().strip()
    assert stat.S_IMODE(f.stat().st_mode) == 0o600 and len(pw) >= 16
    assert a.login("admin", "hacknyang") is None
    assert a.login("admin", pw)


def test_unknown_user_costs_one_scrypt(tmp_path, monkeypatch):
    """SA-03 (SEC-A3): unknown and known users take the same hashing path."""
    a = authmod.Auth(tmp_path)
    calls = []
    real = authmod._hash
    monkeypatch.setattr(authmod, "_hash", lambda p, s: calls.append(1) or real(p, s))
    assert a.login("nobody", "x") is None
    assert a.login("admin", "wrong") is None
    assert len(calls) == 2


def test_swagger_ui_is_opt_in(data_dir, monkeypatch):
    """SA-05: Swagger UI/ReDoc load CDN scripts into the FAC origin; off unless FAC_API_DOCS=1."""
    monkeypatch.delenv("FAC_API_DOCS", raising=False)
    c = TestClient(create_app(data_dir))
    assert c.get("/api/docs").status_code == 404 and c.get("/redoc").status_code == 404
    assert c.get("/api/openapi.json").status_code == 200
    monkeypatch.setenv("FAC_API_DOCS", "1")
    assert TestClient(create_app(data_dir)).get("/api/docs").status_code == 200


def test_root_command_lookup_ignores_user_path(monkeypatch):
    """SA-06: as root, PATH is reset to root-owned system directories."""
    monkeypatch.setenv("PATH", "/home/someone/.local/bin:/usr/bin")
    monkeypatch.setattr(runner.os, "geteuid", lambda: 0)
    runner.harden_path()
    assert os.environ["PATH"] == runner.SAFE_PATH


@pytest.mark.parametrize("name", ["a;rm -rf /", "$(id)", "../../etc", "a b", "`x`", "a\nb"])
def test_object_names_with_shell_or_path_payloads_rejected(client, name):
    """SA-IV1: names reach nft comments/sets: anything outside NAME_RE is refused at the API."""
    assert login(client).status_code == 200
    cfg = client.get("/api/config").json()
    cfg["addresses"].append({"name": name, "type": "host", "value": ["192.0.2.1"]})
    r = client.put("/api/config", json=cfg, headers=H)
    assert r.status_code in (400, 422), r.text
    assert name not in json.dumps(client.get("/api/config").json())


@pytest.mark.parametrize("name", ["..", "..%2F..%2Fusers.json", "%2e%2e", "users.json", "x" * 5000])
def test_capture_download_cannot_leave_capture_dir(client, data_dir, name):
    """SA-IV2: /api/captures/{name} serves only files inside data/captures; an over-long
    name is a 404, not a 500 (SA-12, found by the ZAP rescan)."""
    assert login(client).status_code == 200
    (data_dir / "captures").mkdir(parents=True, exist_ok=True)
    r = client.get(f"/api/captures/{name}")
    assert r.status_code == 404
    assert b"salt" not in r.content


def test_lab_pid_file_read_tolerates_concurrent_destroy(tmp_path):
    """SA-13 (ZAP rescan): a status read racing a Lab destroy answered 500 (FileNotFoundError)."""
    from fac.engine import lab
    assert lab._read_pids(tmp_path) == {}
    lab._pidfile(tmp_path).write_text("{")  # half-written
    assert lab._read_pids(tmp_path) == {}
    lab._pidfile(tmp_path).write_text('{"fac-lan": 1}')
    assert lab._read_pids(tmp_path) == {"fac-lan": 1}

import conftest
import pytest
from fastapi.testclient import TestClient

from fac.app import create_app

H = {"X-FAC-Request": "1"}


@pytest.fixture
def client(data_dir, monkeypatch):
    monkeypatch.setattr("fac.app.AUTH_DISABLED", False)
    return TestClient(create_app(data_dir))


def login(c):
    assert conftest.login(c).status_code == 200


def test_auth_required(client):
    assert client.get("/api/config").status_code == 401
    assert client.get("/api/session").json()["authenticated"] is False
    assert client.post("/api/login", json={"username": "admin", "password": "nope"}).status_code == 401
    login(client)
    assert client.get("/api/session").json()["authenticated"] is True
    assert client.get("/api/config").status_code == 200


def test_csrf_header_required(client):
    login(client)
    r = client.post("/api/config/addresses", json={"name": "A", "type": "host", "value": ["10.0.0.1"]})
    assert r.status_code == 403


def test_crud_roundtrip_and_reference_check(client):
    login(client)
    r = client.post("/api/config/addresses", json={"name": "A", "type": "host", "value": ["10.0.0.1"]}, headers=H)
    assert r.status_code == 200
    assert client.post("/api/config/addresses", json={"name": "A", "type": "host", "value": ["10.0.0.2"]},
                       headers=H).status_code == 400
    r = client.post("/api/config/policies", json={"id": 5, "name": "p", "src": ["A"], "position": 0}, headers=H)
    assert r.status_code == 200 and r.json()["config"]["policies"][0]["id"] == 5
    # cannot delete an address that a policy references
    assert client.delete("/api/config/addresses/A", headers=H).status_code in (400, 422)
    assert client.post("/api/policies/move", json={"id": 5, "to_index": 99}, headers=H).json()["config"]["policies"][-1]["id"] == 5
    assert client.delete("/api/config/policies/5", headers=H).status_code == 200
    assert client.delete("/api/config/addresses/A", headers=H).status_code == 200


def test_compile_and_services_preview(client):
    login(client)
    c = client.get("/api/compile").json()
    assert c["ok"] and "table inet fac" in c["script"]
    s = client.get("/api/compile/services").json()
    assert {"tc", "dnsmasq", "wireguard", "suricata", "network"} <= set(s)


def test_audit_and_status(client):
    login(client)
    st = client.get("/api/apply/status?target=lab").json()
    assert st["dirty"] is True and st["pending"] is None and "now" in st
    assert client.get("/api/logs/audit").json()[0]["action"] == "login"

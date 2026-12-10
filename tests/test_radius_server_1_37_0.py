"""RADIUS server first safe slice (1.37.0, migration 0056). Covers config-gen determinism, redaction,
injection, CRUD + secret masking, policy simulator, test-auth
harness, accounting idempotency, disabled-by-default, certs,
staging/promote/rollback and RBAC count (252 -> 256).
"""
import os

import pytest


@pytest.fixture()
def radius_env(tmp_path, monkeypatch):
    monkeypatch.setenv("MOSNIC_RADIUS_CONFIG_DIR", str(tmp_path / "cfg"))
    return tmp_path


def _setup(client, auth_headers):
    h = auth_headers
    r = client.post("/api/v1/radius-server/groups", headers=h,
                    json={"name": "wifi-users",
                          "reply_attributes": {"Filter-Id": "wifi"}})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/radius-server/clients", headers=h, json={
        "name": "omada-test", "ip_or_cidr": "192.0.2.10",
        "client_type": "omada", "shared_secret": "test-secret-123",
        "break_glass_confirmed": True})
    assert r.status_code == 201, r.text
    assert r.json()["shared_secret_once"] == "test-secret-123"
    r = client.post("/api/v1/radius-server/users", headers=h, json={
        "username": "alice", "password": "AlicePass123",
        "groups": ["wifi-users"]})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/radius-server/policies", headers=h, json={
        "name": "wifi-accept", "priority": 10, "outcome": "accept",
        "match_ssid": "TestSSID", "vlan_id": 20})
    assert r.status_code == 201, r.text
    return h


def test_disabled_by_default_and_rbac_count(client, auth_headers):
    from backend.app.permissions import ALL_PERMISSIONS
    assert len(ALL_PERMISSIONS) == len(set(ALL_PERMISSIONS)) == 263
    for key in ("radius_server.view", "radius_server.manage",
                "radius_server.secrets", "radius_server.test"):
        assert key in ALL_PERMISSIONS
    r = client.get("/api/v1/radius-server/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is False
    assert body["ports_published"] is False
    assert body["counts"]["clients"] == 0
    methods = {m["key"]: m for m in body["auth_methods"]}
    assert methods["pap"]["enabled"] is True
    assert methods["chap_legacy"]["legacy"] is True
    assert methods["eap_tls"]["available"] is False  # no certs yet


def test_crud_and_secret_masking(client, auth_headers):
    h = _setup(client, auth_headers)
    r = client.get("/api/v1/radius-server/clients", headers=h)
    c = r.json()["clients"][0]
    assert c["secret_masked"] == "********"
    assert "test-secret-123" not in r.text
    assert "shared_secret_once" not in c
    r = client.get("/api/v1/radius-server/users", headers=h)
    u = r.json()["users"][0]
    assert u["password_masked"] == "********"
    assert "AlicePass123" not in r.text
    assert u["groups"] == ["wifi-users"]
    assert "NT hash" in u["credential_warning"]


def test_injection_rejected(client, auth_headers):
    h = auth_headers
    for payload in (
            {"name": 'x" } evil {', "ip_or_cidr": "192.0.2.1",
             "shared_secret": "test-secret-123"},
            {"name": "ok", "ip_or_cidr": "not-an-ip",
             "shared_secret": "test-secret-123"},
            {"name": "ok", "ip_or_cidr": "192.0.2.1",
             "shared_secret": 'bad"secret123'}):
        r = client.post("/api/v1/radius-server/clients", headers=h,
                        json=payload)
        assert r.status_code == 400, r.text
    r = client.post("/api/v1/radius-server/groups", headers=h, json={
        "name": "g1", "reply_attributes": {"Evil-Attr": "x"}})
    assert r.status_code == 400
    r = client.post("/api/v1/radius-server/users", headers=h,
                    json={"username": "bad\nname"})
    assert r.status_code == 400


def test_config_determinism_redaction_and_promote(
        client, auth_headers, radius_env):
    h = _setup(client, auth_headers)
    r1 = client.get("/api/v1/radius-server/config/preview", headers=h)
    r2 = client.get("/api/v1/radius-server/config/preview", headers=h)
    assert r1.json()["bundle_hash"] == r2.json()["bundle_hash"]
    assert "test-secret-123" not in r1.text
    assert "AlicePass123" not in r1.text
    assert "********" in r1.json()["files"]["clients.conf"]
    assert "omada-test" in r1.json()["files"]["clients.conf"]
    r = client.post("/api/v1/radius-server/config/promote", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "promoted"
    assert r.json()["validation_status"] in (
        "structural_only", "radiusd_ok")
    current = radius_env / "cfg" / "current" / "clients.conf"
    assert current.exists()
    assert oct(os.stat(current).st_mode)[-3:] == "600"
    # second promote + rollback restores previous bundle
    client.post("/api/v1/radius-server/config/promote", headers=h)
    r = client.post("/api/v1/radius-server/config/rollback", headers=h)
    assert r.json()["ok"] is True


def test_policy_simulator_and_test_auth(client, auth_headers):
    h = _setup(client, auth_headers)
    r = client.post("/api/v1/radius-server/simulate", headers=h, json={
        "username": "alice", "client_name": "omada-test",
        "ssid": "TestSSID", "auth_type": "pap"})
    assert r.json()["outcome"] == "accept"
    assert r.json()["reply_attributes"]["Tunnel-Private-Group-Id"] == "20"
    r = client.post("/api/v1/radius-server/simulate", headers=h, json={
        "username": "alice", "ssid": "OtherSSID"})
    assert r.json()["outcome"] == "reject"
    assert r.json()["default_reject"] is True

    def auth(**kw):
        body = {"username": "alice", "password": "AlicePass123",
                "client_name": "omada-test", "ssid": "TestSSID"}
        body.update(kw)
        return client.post("/api/v1/radius-server/test-auth",
                           headers=h, json=body).json()
    assert auth()["result"] == "accept"
    assert auth(password="wrong-password")["result"] == "reject"
    assert auth(client_name="unknown-nas")["result"] == "reject"
    assert auth(client_ip="198.51.100.9")["result"] == "reject"
    assert auth(auth_type="mschapv2_peap")["result"] == "accept"
    assert auth(auth_type="eap_tls")["result"] == "reject"


def test_accounting_idempotency_and_sessions(client, auth_headers):
    h = _setup(client, auth_headers)
    rec = {"nas_identifier": "omada-test", "session_id": "s1",
           "record_type": "start", "username": "alice",
           "calling_station_id": "AA:BB:CC:DD:EE:FF",
           "called_station_id": "TestSSID",
           "event_time": "2026-12-09T20:00:00"}
    r = client.post("/api/v1/radius-server/accounting/ingest",
                    headers=h, json=rec)
    assert r.json()["duplicate"] is False
    r = client.post("/api/v1/radius-server/accounting/ingest",
                    headers=h, json=rec)
    assert r.json()["duplicate"] is True
    rec2 = {**rec, "record_type": "stop",
            "event_time": "2026-12-09T20:30:00", "input_octets": 1234}
    client.post("/api/v1/radius-server/accounting/ingest",
                headers=h, json=rec2)
    r = client.get("/api/v1/radius-server/sessions", headers=h)
    sessions = r.json()["sessions"]
    assert len(sessions) == 1
    assert sessions[0]["status"] == "stopped"
    assert sessions[0]["input_octets"] == 1234


def test_certificates_and_revocation(client, auth_headers):
    h = auth_headers
    r = client.post("/api/v1/radius-server/certificates", headers=h,
                    json={"name": "radius-ca", "cert_type": "ca",
                          "common_name": "MosNIC RADIUS CA", "days": 365})
    assert r.status_code == 201, r.text
    assert r.json()["fingerprint_sha256"]
    assert "PRIVATE KEY" not in r.text
    r = client.post("/api/v1/radius-server/certificates", headers=h,
                    json={"name": "radius-server", "cert_type": "server",
                          "common_name": "radius.local", "days": 365,
                          "san_dns": ["radius.local"]})
    assert r.status_code == 201, r.text
    server_id = r.json()["id"]
    r = client.post("/api/v1/radius-server/certificates", headers=h,
                    json={"name": "alice-laptop", "cert_type": "client",
                          "common_name": "alice", "days": 180})
    client_id = r.json()["id"]
    r = client.get("/api/v1/radius-server/status", headers=h)
    methods = {m["key"]: m for m in r.json()["auth_methods"]}
    assert methods["eap_tls"]["available"] is True
    r = client.post(
        f"/api/v1/radius-server/certificates/{client_id}/revoke",
        headers=h)
    assert r.json()["status"] == "revoked"
    assert server_id


def test_nt_hash_vector():
    from backend.app.services.radius_server import nt_hash
    assert nt_hash("password") == \
        "8846f7eaee8fb117ad06bdd830b7586c"


def test_enable_is_explicit_and_honest(client, auth_headers):
    h = auth_headers
    r = client.put("/api/v1/radius-server/status", headers=h,
                   json={"enabled": True})
    assert r.json()["enabled"] is True
    assert "compose --profile radius" in r.json()["enable_instructions"]
    r = client.put("/api/v1/radius-server/status", headers=h,
                   json={"enabled": False})
    assert r.json()["ports_published"] is False

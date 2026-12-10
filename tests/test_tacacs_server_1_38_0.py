"""TACACS+ server first safe slice (1.38.0, migration 0057).

Harness here mirrors daemon decisions via the local test-auth /
simulator and config compiler. Real wire proof against pinned
tac_plus-ng in an isolated network is still required before live
enable (no daemon binary/docker in this environment).
"""
import os

import pytest


@pytest.fixture()
def tacacs_env(tmp_path, monkeypatch):
    from backend.app.services import tacacs_server as svc
    monkeypatch.setattr(svc, "CONFIG_ROOT", tmp_path / "cfg")
    return tmp_path


def _setup(client, h):
    r = client.post("/api/v1/tacacs-server/command-policies", headers=h,
                    json={"name": "read-only", "default_action": "deny",
                          "rules": [
                              {"action": "deny",
                               "command": r"^(configure|reload)\b"},
                              {"action": "allow",
                               "command": r"^(show|ping)\b"}]})
    assert r.status_code == 201, r.text
    policy_id = r.json()["id"]
    r = client.post("/api/v1/tacacs-server/av-profiles", headers=h, json={
        "name": "operator-av", "privilege_level": 7,
        "av_pairs": [{"name": "timeout", "value": "600",
                      "mandatory": False}]})
    assert r.status_code == 201, r.text
    av_id = r.json()["id"]
    r = client.post("/api/v1/tacacs-server/groups", headers=h, json={
        "name": "operators", "privilege_level": 7,
        "av_profile_id": av_id, "command_policy_id": policy_id})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/tacacs-server/client-groups", headers=h,
                    json={"name": "core"})
    assert r.status_code == 201, r.text
    cg_id = r.json()["id"]
    r = client.post("/api/v1/tacacs-server/clients", headers=h, json={
        "name": "core-sw1", "ip_or_cidr": "192.0.2.10",
        "shared_secret": "test-shared-secret-123",
        "client_group_id": cg_id, "break_glass_confirmed": True})
    assert r.status_code == 201, r.text
    assert r.json()["shared_secret_once"] == "test-shared-secret-123"
    r = client.post("/api/v1/tacacs-server/users", headers=h, json={
        "username": "alice", "password": "AlicePass123",
        "groups": ["operators"], "primary_group": "operators"})
    assert r.status_code == 201, r.text
    return h


def test_disabled_by_default_rbac_and_checklist(client, auth_headers):
    from backend.app.permissions import ALL_PERMISSIONS
    assert len(ALL_PERMISSIONS) == len(set(ALL_PERMISSIONS)) == 263
    for key in ("tacacs.view", "tacacs.manage_users",
                "tacacs.manage_clients", "tacacs.manage_policies",
                "tacacs.manage_service", "tacacs.view_accounting",
                "tacacs.export_accounting"):
        assert key in ALL_PERMISSIONS
    r = client.get("/api/v1/tacacs-server/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is False
    assert body["counts"]["clients"] == 0
    assert body["daemon"] == "tac_plus-ng"
    assert len(body["daemon_pin"]) == 40
    # Enable refused until break-glass checklist complete.
    r = client.put("/api/v1/tacacs-server/status", headers=auth_headers,
                   json={"enabled": True})
    assert r.status_code == 400
    checklist = {k: True for k in body["break_glass_checklist"]}
    r = client.put("/api/v1/tacacs-server/status", headers=auth_headers,
                   json={"break_glass_checklist": checklist,
                         "enabled": True})
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is True
    assert "compose --profile tacacs" in r.json()["enable_instructions"]


def test_crud_masking_and_injection(client, auth_headers):
    h = _setup(client, auth_headers)
    r = client.get("/api/v1/tacacs-server/clients", headers=h)
    assert "test-shared-secret-123" not in r.text
    assert r.json()["clients"][0]["secret_masked"] == "********"
    assert r.json()["clients"][0]["secret_fingerprint"]
    r = client.get("/api/v1/tacacs-server/users", headers=h)
    assert "AlicePass123" not in r.text
    u = r.json()["users"][0]
    assert u["password_masked"] == "********"
    assert u["effective_privilege_level"] == 7
    assert {"name": "priv-lvl", "value": "7", "mandatory": True} in \
        u["effective_av_pairs"]
    for payload in (
            {"name": 'x" } evil {', "ip_or_cidr": "192.0.2.1",
             "shared_secret": "test-shared-secret-123"},
            {"name": "broad", "ip_or_cidr": "0.0.0.0/0",
             "shared_secret": "test-shared-secret-123"},
            {"name": "ok", "ip_or_cidr": "192.0.2.1",
             "shared_secret": 'bad"secret12345'},
            {"name": "nosecret", "ip_or_cidr": "192.0.2.2"}):
        r = client.post("/api/v1/tacacs-server/clients", headers=h,
                        json=payload)
        assert r.status_code == 400, r.text
    r = client.post("/api/v1/tacacs-server/command-policies", headers=h,
                    json={"name": "evil", "rules": [
                        {"action": "allow", "command": "(a+)+$"}]})
    assert r.status_code == 400
    r = client.post("/api/v1/tacacs-server/av-profiles", headers=h, json={
        "name": "evil-av",
        "av_pairs": [{"name": "priv-lvl", "value": "99"}]})
    assert r.status_code == 400


def test_harness_auth_command_and_simulator(client, auth_headers):
    h = _setup(client, auth_headers)
    # Valid auth + session authz + allowed command.
    r = client.post("/api/v1/tacacs-server/test-auth", headers=h, json={
        "username": "alice", "password": "AlicePass123",
        "source_ip": "192.0.2.10", "command": "show version"})
    assert r.json()["result"] == "accept", r.text
    assert r.json()["privilege_level"] == 7
    assert r.json()["command_decision"]["decision"] == "allow"
    # Denied command (deny wins / default deny).
    r = client.post("/api/v1/tacacs-server/test-auth", headers=h, json={
        "username": "alice", "password": "AlicePass123",
        "source_ip": "192.0.2.10", "command": "configure terminal"})
    assert r.json()["command_decision"]["decision"] == "deny"
    r = client.post("/api/v1/tacacs-server/simulate", headers=h, json={
        "username": "alice", "client_name": "core-sw1",
        "command": "reload"})
    assert r.json()["command_decision"]["decision"] == "deny"
    assert "deny rule" in r.json()["command_decision"]["reason"]
    # Bad password, unknown client.
    r = client.post("/api/v1/tacacs-server/test-auth", headers=h, json={
        "username": "alice", "password": "wrong-password",
        "source_ip": "192.0.2.10"})
    assert r.json()["result"] == "reject"
    r = client.post("/api/v1/tacacs-server/test-auth", headers=h, json={
        "username": "alice", "password": "AlicePass123",
        "source_ip": "198.51.100.9"})
    assert r.json() == {"result": "reject", "reason": "unknown client"}
    # Disabled user.
    users = client.get("/api/v1/tacacs-server/users",
                       headers=h).json()["users"]
    uid = users[0]["id"]
    r = client.put(f"/api/v1/tacacs-server/users/{uid}", headers=h, json={
        "username": "alice", "enabled": False,
        "groups": ["operators"], "primary_group": "operators"})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/tacacs-server/test-auth", headers=h, json={
        "username": "alice", "password": "AlicePass123",
        "source_ip": "192.0.2.10"})
    assert r.json()["result"] == "reject"


def test_config_promote_rollback_and_nonleakage(
        client, auth_headers, tacacs_env):
    h = _setup(client, auth_headers)
    r1 = client.get("/api/v1/tacacs-server/config/preview", headers=h)
    r2 = client.get("/api/v1/tacacs-server/config/preview", headers=h)
    assert r1.json()["summary"]["hash"] == r2.json()["summary"]["hash"]
    assert "test-shared-secret-123" not in r1.text
    assert "AlicePass123" not in r1.text
    r = client.post("/api/v1/tacacs-server/config/promote", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "promoted"
    assert r.json()["validation_status"] in (
        "structural_only", "daemon_validated")
    current = tacacs_env / "cfg" / "current.cfg"
    assert current.exists()
    assert oct(os.stat(current).st_mode)[-3:] == "600"
    text = current.read_text()
    assert "password login = crypt $6$" in text
    assert "AlicePass123" not in text
    assert "device core-sw1" in text
    assert "set priv-lvl = 7" in text
    # Invalid candidate: corrupt a client secret in DB via service
    # validation path — simulate by direct model edit.
    from backend.app.database import SessionLocal
    from backend.app.models import TacacsClient
    db = SessionLocal()
    row = db.query(TacacsClient).first()
    row.secret_encrypted = "not-fernet"
    db.commit()
    db.close()
    r = client.post("/api/v1/tacacs-server/config/promote", headers=h)
    assert r.json()["status"] == "validation_failed"
    # Previous known-good remains current.
    assert "device core-sw1" in current.read_text()


def test_accounting_ingest_search_export(client, auth_headers):
    h = _setup(client, auth_headers)
    payload = {"event_type": "acct_command", "username": "alice",
               "client_name": "core-sw1", "session_id": "s1",
               "command": "show run password hunter2secret",
               "result": "accept",
               "event_time": "2026-12-09T12:00:00"}
    r = client.post("/api/v1/tacacs-server/events/ingest", headers=h,
                    json=payload)
    assert r.json()["created"] is True
    r = client.post("/api/v1/tacacs-server/events/ingest", headers=h,
                    json=payload)
    assert r.json()["created"] is False  # idempotent
    r = client.get("/api/v1/tacacs-server/events?q=show", headers=h)
    events = r.json()["events"]
    assert len(events) == 1
    assert "hunter2secret" not in r.text  # redacted
    r = client.get("/api/v1/tacacs-server/events/export", headers=h)
    assert r.status_code == 200
    assert "acct_command" in r.text
    assert "hunter2secret" not in r.text
    assert "test-shared-secret-123" not in r.text

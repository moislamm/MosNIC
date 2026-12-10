"""RADIUS authentication tests. The pyrad client is mocked — no real
network I/O: the fake is installed on the module attribute the login
flow and the test endpoint actually call, so the whole request path
(settings -> login -> provision/role/fallback/audit) is exercised.
"""
import pytest

import backend.app.api.v1.auth as auth_mod
import backend.app.api.v1.settings as settings_mod
from backend.app.database import SessionLocal
from backend.app.models import AuditLog, Setting, User
from backend.app.services.radius import RadiusResult, resolve_role


def _enable_radius(client, auth_headers, **overrides):
    payload = {"radius_enabled": "true", "radius_host": "192.168.1.53",
               "radius_port": "1812", "radius_secret": "s3cret-shared",
               "radius_timeout": "5", "radius_retries": "2",
               "radius_role_map": '{"NetAdmins": "network_admin", "Admins": "admin"}'}
    payload.update(overrides)
    r = client.put("/api/v1/settings", json=payload, headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()


def _audit_actions(username):
    db = SessionLocal()
    try:
        return [row.action for row in db.query(AuditLog).filter(
            AuditLog.username == username).order_by(AuditLog.created_at).all()]
    finally:
        db.close()


def _user_row(username):
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.username == username).first()
        if u is None:
            return None
        return {"username": u.username, "email": u.email,
                "role": u.role.name if u.role is not None else None,
                "is_active": u.is_active, "failed_logins": u.failed_logins}
    finally:
        db.close()


def test_resolve_role_mapping():
    # Legacy map values are translated to the new names.
    role_map = {"NetAdmins": "network_admin", "Admins": "admin"}
    # Filter-Id wins over Class.
    assert resolve_role({"Filter-Id": ["NetAdmins"], "Class": ["Admins"]}, role_map) == "senior"
    # Class is used when there is no Filter-Id.
    assert resolve_role({"Filter-Id": [], "Class": ["Admins"]}, role_map) == "superadmin"
    # A group value that is itself a valid role name is used directly.
    assert resolve_role({"Filter-Id": ["junior"], "Class": []}, {}) == "junior"
    assert resolve_role({"Filter-Id": ["senior"], "Class": []}, {}) == "senior"
    # Legacy group values translate too.
    assert resolve_role({"Filter-Id": ["readonly"], "Class": []}, {}) == "junior"
    assert resolve_role({"Filter-Id": ["network_admin"], "Class": []}, {}) == "senior"
    assert resolve_role({"Filter-Id": ["admin"], "Class": []}, {}) == "superadmin"
    # A custom role name maps directly when it is a valid role.
    assert resolve_role({"Filter-Id": ["auditor"], "Class": []}, {},
                        valid_roles={"junior", "senior", "manager", "superadmin", "auditor"}) == "auditor"
    # Unknown group (or a mapping to an invalid role) defaults to junior.
    assert resolve_role({"Filter-Id": ["SomeOtherGroup"], "Class": []}, role_map) == "junior"
    assert resolve_role({"Filter-Id": ["Bad"], "Class": []}, {"Bad": "superuser"}) == "junior"
    # No group attribute at all -> junior.
    assert resolve_role({"Filter-Id": [], "Class": []}, role_map) == "junior"
    assert resolve_role({}, role_map) == "junior"


def test_radius_accept_provisions_user(client, auth_headers, monkeypatch):
    _enable_radius(client, auth_headers)
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="accept", attributes={"Filter-Id": ["NetAdmins"]}))
    r = client.post("/api/v1/auth/login", data={"username": "ruser", "password": "radius-pass"})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200 and me.json()["username"] == "ruser"
    assert me.json()["role"]["name"] == "senior"
    assert "scans.delete" in me.json()["permissions"]
    row = _user_row("ruser")
    assert row is not None and row["email"] == "ruser@radius.local"
    assert "login_radius" in _audit_actions("ruser")


def test_radius_accept_updates_role_on_relogin(client, auth_headers, monkeypatch):
    _enable_radius(client, auth_headers)
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="accept", attributes={"Filter-Id": ["NetAdmins"]}))
    assert client.post("/api/v1/auth/login",
                       data={"username": "ruser", "password": "x"}).status_code == 200
    assert _user_row("ruser")["role"] == "senior"
    # Same user, different group next time: role follows the mapping.
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="accept", attributes={"Filter-Id": ["UnknownGroup"]}))
    assert client.post("/api/v1/auth/login",
                       data={"username": "ruser", "password": "x"}).status_code == 200
    assert _user_row("ruser")["role"] == "junior"


def test_radius_accept_never_changes_admin_role(client, auth_headers, monkeypatch):
    """RADIUS accepting the local admin's name must not demote it."""
    _enable_radius(client, auth_headers)
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="accept", attributes={"Filter-Id": ["UnknownGroup"]}))
    r = client.post("/api/v1/auth/login", data={"username": "admin", "password": "radius-pass"})
    assert r.status_code == 200, r.text
    assert _user_row("admin")["role"] == "superadmin"


def test_radius_reject_counts_as_failed_login(client, auth_headers, monkeypatch):
    _enable_radius(client, auth_headers)
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(status="reject", detail="Access-Reject"))
    r = client.post("/api/v1/auth/login", data={"username": "admin", "password": "wrong"})
    assert r.status_code == 401, r.text
    assert _user_row("admin")["failed_logins"] == 1
    assert "login_failed" in _audit_actions("admin")


def test_radius_unavailable_falls_back_to_local(client, auth_headers, monkeypatch):
    _enable_radius(client, auth_headers)
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="unavailable", detail="No response from RADIUS server"))
    # Local admin password still works during a RADIUS outage.
    r = client.post("/api/v1/auth/login", data={"username": "admin", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    actions = _audit_actions("admin")
    assert "login_radius_unavailable" in actions, actions
    assert "login" in actions
    # ...but a wrong local password still fails.
    r = client.post("/api/v1/auth/login", data={"username": "admin", "password": "wrong"})
    assert r.status_code == 401


def test_radius_secret_masked_in_settings_get(client, auth_headers):
    _enable_radius(client, auth_headers)
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["radius_secret"] == "********", r.json()["radius_secret"]
    # The real secret must not leak anywhere in the GET body.
    assert "s3cret-shared" not in r.text
    # Sending the masked value back keeps the stored secret.
    r = client.put("/api/v1/settings", json={"radius_secret": "********"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["radius_secret"] == "********"
    db = SessionLocal()
    try:
        row = db.query(Setting).filter(Setting.key == "radius_secret").first()
        # 1.36.0: Fernet-encrypted at rest, decrypts to the secret.
        from backend.app.services.secrets import decrypt_secret
        assert row is not None and decrypt_secret(row.value) == "s3cret-shared"
    finally:
        db.close()
    # Sending an empty value also keeps it; a real new value replaces it.
    client.put("/api/v1/settings", json={"radius_secret": ""}, headers=auth_headers)
    db = SessionLocal()
    try:
        row = db.query(Setting).filter(Setting.key == "radius_secret").first()
        from backend.app.services.secrets import decrypt_secret
        assert decrypt_secret(row.value) == "s3cret-shared"
    finally:
        db.close()
    r = client.put("/api/v1/settings", json={"radius_secret": "new-secret"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["radius_secret"] == "********"
    db = SessionLocal()
    try:
        row = db.query(Setting).filter(Setting.key == "radius_secret").first()
        from backend.app.services.secrets import decrypt_secret
        assert decrypt_secret(row.value) == "new-secret"
    finally:
        db.close()


def test_radius_settings_validation(client, auth_headers):
    r = client.put("/api/v1/settings", json={"radius_port": "99999"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings", json={"radius_retries": "0"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings", json={"radius_timeout": "0"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"radius_role_map": '{"G": "superuser"}'}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings", json={"radius_role_map": 'not json'}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings",
                   json={"radius_role_map": {"Ops": "readonly"}}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["radius_role_map"] == '{"Ops": "junior"}'


def test_auth_config_endpoint(client, auth_headers):
    # Public: no token needed, and it only exposes the enabled flag.
    r = client.get("/api/v1/auth/config")
    assert r.status_code == 200 and r.json() == {"radius_enabled": False, "tacacs_enabled": False, "sso_enabled": False, "setup_complete": True}
    _enable_radius(client, auth_headers)
    r = client.get("/api/v1/auth/config")
    assert r.status_code == 200 and r.json()["radius_enabled"] is True
    assert "radius_host" not in r.text and "s3cret" not in r.text


def test_radius_test_endpoint(client, auth_headers, monkeypatch):
    _enable_radius(client, auth_headers)
    calls = []

    def fake_auth(cfg, username, password):
        calls.append((cfg.host, cfg.port, username))
        return RadiusResult(status="accept", attributes={"Filter-Id": ["NetAdmins"]},
                            detail="Access-Accept")

    monkeypatch.setattr(settings_mod, "authenticate_radius", fake_auth)
    r = client.post("/api/v1/settings/radius/test",
                    json={"username": "tester", "password": "pw"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "accept", r.json()
    assert calls[0][0] == "192.168.1.53" and calls[0][1] == 1812
    assert "pw" not in r.text and "s3cret" not in r.text
    # Unavailable is reported honestly, not as a rejection.
    monkeypatch.setattr(settings_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(status="unavailable", detail="timed out"))
    r = client.post("/api/v1/settings/radius/test",
                    json={"username": "tester", "password": "pw"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["status"] == "unavailable", r.text
    # Non-admin cannot test RADIUS.
    r = client.post("/api/v1/users",
                    json={"username": "reader", "email": "ro@example.com",
                          "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login", data={"username": "reader", "password": "Str0ngPass!"})
    ro_headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    r = client.post("/api/v1/settings/radius/test",
                    json={"username": "tester", "password": "pw"}, headers=ro_headers)
    assert r.status_code == 403, r.text


def test_radius_test_endpoint_requires_config(client, auth_headers):
    # RADIUS not configured at all: honest 400, no attempt made.
    r = client.post("/api/v1/settings/radius/test",
                    json={"username": "tester", "password": "pw"}, headers=auth_headers)
    assert r.status_code == 400, r.text


def test_radius_role_map_accepts_custom_role(client, auth_headers):
    """Integration fix 2026-11-28: the settings validator must accept a
    custom role name that exists in the DB (the login path honours it),
    not only the four built-ins and legacy names."""
    r = client.post("/api/v1/roles",
                    json={"name": "auditor", "permissions": ["dashboard.view", "scans.view"]},
                    headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    r = client.put("/api/v1/settings",
                   json={"radius_role_map": {"VendorGroup": "auditor"}},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["radius_role_map"] == '{"VendorGroup": "auditor"}'
    # An unknown name is still rejected.
    r = client.put("/api/v1/settings",
                   json={"radius_role_map": {"VendorGroup": "nosuchrole"}},
                   headers=auth_headers)
    assert r.status_code == 400, r.text


def test_radius_accept_never_demotes_other_superadmin(client, auth_headers, monkeypatch):
    """Integration fix 2026-11-28: RADIUS must never change the role of
    ANY superadmin account, not just the account literally named admin."""
    r = client.post("/api/v1/users",
                    json={"username": "boss", "email": "boss@example.com",
                          "password": "Str0ngPass!", "role": "superadmin"},
                    headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    assert _user_row("boss")["role"] == "superadmin"
    _enable_radius(client, auth_headers)
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="accept", attributes={"Filter-Id": ["UnknownGroup"]}))
    r = client.post("/api/v1/auth/login", data={"username": "boss", "password": "radius-pass"})
    assert r.status_code == 200, r.text
    assert _user_row("boss")["role"] == "superadmin"

"""TOTP two-factor tests (WS-E). No live server, no real RADIUS:
the RADIUS path is mocked exactly like test_radius.py does.
"""
import json

import pyotp
import pytest

import backend.app.api.v1.auth as auth_mod
from backend.app.database import SessionLocal
from backend.app.models import AuditLog, User
from backend.app.services.radius import RadiusResult
from backend.app.services.totp import decrypt_totp_secret


def _user_row(username):
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.username == username).first()
        if u is None:
            return None
        # Role is now a table row (.name); legacy names canonicalise
        # (admin -> superadmin, network_admin -> senior, readonly -> junior).
        role_name = getattr(u.role, "name", None) if u.role is not None else None
        return {"username": u.username, "role": role_name, "totp_enabled": u.totp_enabled,
                "secret_enc": u.totp_secret_encrypted,
                "backup_codes": u.totp_backup_codes,
                "enabled_at": u.totp_enabled_at}
    finally:
        db.close()


def _audit_actions(username):
    db = SessionLocal()
    try:
        return [r.action for r in db.query(AuditLog).filter(
            AuditLog.username == username).order_by(AuditLog.created_at).all()]
    finally:
        db.close()


def _login(client, username, password):
    return client.post("/api/v1/auth/login", data={"username": username, "password": password})


def _enable_totp(client, headers):
    """Setup + verify for the authenticated user; returns backup codes."""
    r = client.post("/api/v1/auth/totp/setup", json={}, headers=headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["secret"] and body["otpauth_uri"].startswith("otpauth://totp/")
    assert body["qr_code"].startswith("data:image/png;base64,")
    code = pyotp.TOTP(body["secret"]).now()
    r = client.post("/api/v1/auth/totp/verify-setup", json={"code": code}, headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["totp_enabled"] is True
    codes = r.json()["backup_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10
    return body["secret"], codes


def _make_user(client, auth_headers, username, role="junior"):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = _login(client, username, "Str0ngPass!")
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_totp_disabled_by_default(client, auth_headers):
    r = client.get("/api/v1/auth/totp/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"totp_enabled": False, "totp_enabled_at": None,
                        "backup_codes_remaining": 0, "totp_required": False}
    row = _user_row("admin")
    assert row["totp_enabled"] is False and row["secret_enc"] is None


def test_setup_verify_flow(client, auth_headers):
    r = client.post("/api/v1/auth/totp/setup", json={}, headers=auth_headers)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    # Wrong code: stays disabled.
    r = client.post("/api/v1/auth/totp/verify-setup",
                    json={"code": "000000"}, headers=auth_headers)
    assert r.status_code == 401, r.text
    assert _user_row("admin")["totp_enabled"] is False
    # Correct code: enables, returns 10 backup codes once.
    r = client.post("/api/v1/auth/totp/verify-setup",
                    json={"code": pyotp.TOTP(secret).now()}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()["backup_codes"]) == 10
    row = _user_row("admin")
    assert row["totp_enabled"] is True and row["enabled_at"] is not None
    # Secret is stored encrypted (never plaintext) and decrypts back.
    assert row["secret_enc"] != secret
    assert decrypt_totp_secret(row["secret_enc"]) == secret
    # Backup codes are stored ONLY as SHA-256 hashes, never plaintext.
    stored = json.loads(row["backup_codes"])
    assert len(stored) == 10
    assert all(len(h) == 64 for h in stored)
    assert not any(c.replace("-", "") in row["backup_codes"]
                   for c in r.json()["backup_codes"])
    # Status now shows enabled with 10 codes remaining.
    r = client.get("/api/v1/auth/totp/status", headers=auth_headers)
    assert r.json()["totp_enabled"] is True
    assert r.json()["backup_codes_remaining"] == 10
    # Setup again while enabled is rejected.
    r = client.post("/api/v1/auth/totp/setup", json={}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "totp_enabled" in _audit_actions("admin")


def test_login_challenge_and_second_step(client, auth_headers):
    secret, _ = _enable_totp(client, auth_headers)
    # Correct password but TOTP enabled: 200 with totp_token, NO JWT.
    r = _login(client, "admin", "Str0ngPass!")
    assert r.status_code == 200, r.text
    assert r.json()["totp_required"] is True
    assert "access_token" not in r.json()
    token = r.json()["totp_token"]
    # Wrong code: 401, token still alive.
    r = client.post("/api/v1/auth/login/totp", json={"totp_token": token, "code": "000000"})
    assert r.status_code == 401, r.text
    # Correct code: JWT issued.
    r = client.post("/api/v1/auth/login/totp",
                    json={"totp_token": token, "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    assert r.json()["access_token"]
    # The token is single-use: replaying it fails even with a good code.
    r = client.post("/api/v1/auth/login/totp",
                    json={"totp_token": token, "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 401, r.text
    # A bogus token fails too.
    r = client.post("/api/v1/auth/login/totp",
                    json={"totp_token": "not-a-token", "code": "123456"})
    assert r.status_code == 401, r.text


def test_backup_code_consumed_once(client, auth_headers):
    _, codes = _enable_totp(client, auth_headers)
    code = codes[0]
    r = _login(client, "admin", "Str0ngPass!")
    token = r.json()["totp_token"]
    r = client.post("/api/v1/auth/login/totp", json={"totp_token": token, "code": code})
    assert r.status_code == 200, r.text
    assert r.json()["access_token"]
    assert _user_row("admin")["backup_codes"] is not None
    assert len(json.loads(_user_row("admin")["backup_codes"])) == 9
    # Same backup code again: rejected (fresh token from a new login).
    r = _login(client, "admin", "Str0ngPass!")
    token2 = r.json()["totp_token"]
    r = client.post("/api/v1/auth/login/totp", json={"totp_token": token2, "code": code})
    assert r.status_code == 401, r.text


def test_totp_rate_limit_five_failures_kills_token(client, auth_headers):
    secret, _ = _enable_totp(client, auth_headers)
    r = _login(client, "admin", "Str0ngPass!")
    token = r.json()["totp_token"]
    for i in range(4):
        r = client.post("/api/v1/auth/login/totp",
                        json={"totp_token": token, "code": "000000"})
        assert r.status_code == 401 and "Too many" not in r.text, r.text
    r = client.post("/api/v1/auth/login/totp", json={"totp_token": token, "code": "000000"})
    assert r.status_code == 401 and "Too many" in r.text, r.text
    # Token is dead: even the correct code no longer works with it.
    r = client.post("/api/v1/auth/login/totp",
                    json={"totp_token": token, "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 401, r.text
    # A fresh password login issues a fresh, working token.
    r = _login(client, "admin", "Str0ngPass!")
    assert r.json()["totp_required"] is True


def test_disable_flow(client, auth_headers):
    _enable_totp(client, auth_headers)
    # Wrong password / wrong code both fail; TOTP stays on.
    r = client.post("/api/v1/auth/totp/disable",
                    json={"password": "WrongPass!", "code": "123456"}, headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/auth/totp/disable",
                    json={"password": "Str0ngPass!", "code": "000000"}, headers=auth_headers)
    assert r.status_code == 401, r.text
    assert _user_row("admin")["totp_enabled"] is True
    # Correct password + a valid code disables it.
    secret = decrypt_totp_secret(_user_row("admin")["secret_enc"])
    r = client.post("/api/v1/auth/totp/disable",
                    json={"password": "Str0ngPass!", "code": pyotp.TOTP(secret).now()},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    row = _user_row("admin")
    assert row["totp_enabled"] is False and row["secret_enc"] is None
    assert row["backup_codes"] is None
    # Login is back to a single step with a JWT.
    r = _login(client, "admin", "Str0ngPass!")
    assert r.status_code == 200 and "access_token" in r.json(), r.text
    assert "totp_disabled" in _audit_actions("admin")


def test_superadmin_reset(client, auth_headers):
    user_headers = _make_user(client, auth_headers, "tuser")
    secret, _ = _enable_totp(client, user_headers)
    assert _user_row("tuser")["totp_enabled"] is True
    # Non-admin cannot reset.
    db = SessionLocal()
    try:
        uid = str(db.query(User).filter(User.username == "tuser").first().id)
    finally:
        db.close()
    r = client.post(f"/api/v1/auth/totp/reset/{uid}", headers=user_headers)
    assert r.status_code == 403, r.text
    # Unknown user: 404.
    r = client.post("/api/v1/auth/totp/reset/00000000-0000-0000-0000-000000000000",
                    headers=auth_headers)
    assert r.status_code == 404, r.text
    # Superadmin reset clears everything, audit-logged.
    r = client.post(f"/api/v1/auth/totp/reset/{uid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["username"] == "tuser" and r.json()["was_enabled"] is True
    row = _user_row("tuser")
    assert row["totp_enabled"] is False and row["secret_enc"] is None
    assert "totp_reset" in _audit_actions("admin")
    # The user can sign in with just their password again.
    r = _login(client, "tuser", "Str0ngPass!")
    assert r.status_code == 200 and "access_token" in r.json(), r.text


def test_radius_users_skip_totp(client, auth_headers, monkeypatch):
    """A RADIUS Access-Accept issues a JWT immediately even though the
    user has TOTP enabled; a RADIUS outage falling back to local auth
    still goes through the TOTP challenge."""
    _enable_totp(client, auth_headers)
    r = client.put("/api/v1/settings", json={
        "radius_enabled": "true", "radius_host": "192.168.1.53",
        "radius_port": "1812", "radius_secret": "s3cret-shared"},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="accept", attributes={"Filter-Id": ["admin"]}))
    r = _login(client, "admin", "radius-pass")
    assert r.status_code == 200, r.text
    assert "access_token" in r.json() and "totp_required" not in r.json(), r.text
    # Outage -> local fallback -> TOTP challenge, not a JWT.
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="unavailable", detail="No response"))
    r = _login(client, "admin", "Str0ngPass!")
    assert r.status_code == 200, r.text
    assert r.json()["totp_required"] is True and "access_token" not in r.json(), r.text


def test_totp_required_roles(client, auth_headers):
    # Create the junior user BEFORE the requirement is set, so the
    # helper's own login (which needs a JWT) still works; the fresh
    # login below is what hits the requirement.
    _make_user(client, auth_headers, "rouser")
    # Setting key defaults to [] and validates role names.
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200 and r.json()["totp_required_roles"] == "[]", r.text
    r = client.put("/api/v1/settings", json={"totp_required_roles": '["superuser"]'},
                   headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.put("/api/v1/settings", json={"totp_required_roles": '["readonly"]'},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    # Legacy role names are stored canonicalised to the new RBAC names.
    assert r.json()["totp_required_roles"] == '["junior"]'
    # A junior user without TOTP: password OK, but no JWT — instead a
    # setup-required token; setup + verify with that token works.
    r = _login(client, "rouser", "Str0ngPass!")
    assert r.status_code == 200, r.text
    assert r.json()["totp_required"] is True
    assert r.json()["totp_setup_required"] is True
    assert "access_token" not in r.json()
    token = r.json()["totp_token"]
    # The setup token cannot complete a login.
    r = client.post("/api/v1/auth/login/totp", json={"totp_token": token, "code": "123456"})
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/auth/totp/setup", json={"totp_token": token})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post("/api/v1/auth/totp/verify-setup",
                    json={"code": pyotp.TOTP(secret).now(), "totp_token": token})
    assert r.status_code == 200, r.text
    assert len(r.json()["backup_codes"]) == 10
    # Now login is the normal TOTP challenge, then a JWT.
    r = _login(client, "rouser", "Str0ngPass!")
    assert r.json()["totp_required"] is True
    assert "totp_setup_required" not in r.json()
    r = client.post("/api/v1/auth/login/totp",
                    json={"totp_token": r.json()["totp_token"],
                          "code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200 and "access_token" in r.json(), r.text


def test_migration_0015_columns_present():
    """The four 0015 columns exist on the User model (create_all path)
    and the migration file itself declares revision 0015 with the
    coordinator wiring comment."""
    cols = set(User.__table__.columns.keys())
    for name in ("totp_enabled", "totp_secret_encrypted",
                 "totp_backup_codes", "totp_enabled_at"):
        assert name in cols, name
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1]
            / "backend" / "alembic" / "versions" / "0015_totp.py").read_text()
    assert 'revision = "0015"' in text
    assert "COORDINATOR: wire chain" in text
    assert "Enum" not in text

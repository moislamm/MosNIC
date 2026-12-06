"""Small UI fixes (1.20.0) — last-login column + Notifications layout.

Backend: UserOut gains last_login_at (schemas.py), set by all three
login paths (local, TOTP second step, RADIUS) and exposed on the users
list + single-user endpoints. NULL for a never-logged-in user.
Frontend: Notifications two-column grid (source assertions) and the
User Management "Last login" column with the "Never" wording.
"""
from datetime import datetime, timezone
from pathlib import Path

import pyotp
import pytest

import backend.app.api.v1.auth as auth_mod
from backend.app.database import SessionLocal
from backend.app.models import AuditLog, User
from backend.app.services.radius import RadiusResult

ROOT = Path(__file__).resolve().parents[1]


def _read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def _parse(ts):
    """ISO 8601 string (naive UTC from the API) -> aware datetime."""
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _users_by_name(client, auth_headers):
    r = client.get("/api/v1/users", headers=auth_headers)
    assert r.status_code == 200, r.text
    return {u["username"]: u for u in r.json()}


def _make_user(client, auth_headers, username):
    """Create a user via the API; returns its id. Never logs in."""
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _login(client, username, password="Str0ngPass!"):
    return client.post("/api/v1/auth/login",
                       data={"username": username, "password": password})


def _null_last_login(username):
    """Reset last_login_at to NULL in the DB (simulates never logged in)."""
    db = SessionLocal()
    try:
        u = db.query(User).filter(User.username == username).first()
        assert u is not None
        u.last_login_at = None
        db.commit()
    finally:
        db.close()


def _last_login_audit(username):
    db = SessionLocal()
    try:
        row = db.query(AuditLog).filter(
            AuditLog.username == username, AuditLog.action == "login"
        ).order_by(AuditLog.created_at.desc()).first()
        return row.created_at if row else None
    finally:
        db.close()


def test_users_list_exposes_last_login_at(client, auth_headers):
    # The admin fixture logs in, so admin has a real timestamp.
    _make_user(client, auth_headers, "neverlogged")
    users = _users_by_name(client, auth_headers)
    assert "admin" in users and "neverlogged" in users
    for name, u in users.items():
        assert "last_login_at" in u, f"{name} is missing last_login_at"
    assert users["admin"]["last_login_at"] is not None
    assert users["neverlogged"]["last_login_at"] is None


def test_single_user_exposes_last_login_at(client, auth_headers):
    uid = _make_user(client, auth_headers, "singleuser")
    r = client.get(f"/api/v1/users/{uid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["last_login_at"] is None
    admin = _users_by_name(client, auth_headers)["admin"]
    r = client.get(f"/api/v1/users/{admin['id']}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["last_login_at"] is not None


def test_local_login_updates_last_login_at(client, auth_headers):
    _make_user(client, auth_headers, "localuser")
    assert _users_by_name(client, auth_headers)["localuser"]["last_login_at"] is None
    r = _login(client, "localuser")
    assert r.status_code == 200, r.text
    ts = _users_by_name(client, auth_headers)["localuser"]["last_login_at"]
    assert ts is not None
    # Agrees with the login audit row to the minute.
    audit_at = _last_login_audit("localuser")
    assert audit_at is not None
    audit_at = audit_at if audit_at.tzinfo else audit_at.replace(tzinfo=timezone.utc)
    assert _parse(ts).replace(second=0, microsecond=0) == audit_at.replace(
        second=0, microsecond=0)


def test_failed_login_does_not_update_last_login_at(client, auth_headers):
    _make_user(client, auth_headers, "failuser")
    assert _login(client, "failuser").status_code == 200
    before = _users_by_name(client, auth_headers)["failuser"]["last_login_at"]
    assert before is not None
    r = _login(client, "failuser", password="WrongPass!")
    assert r.status_code == 401
    after = _users_by_name(client, auth_headers)["failuser"]["last_login_at"]
    assert after == before


def test_totp_second_step_updates_last_login_at(client, auth_headers):
    # Create + log in (needed to enable TOTP), then reset to NULL so the
    # two login steps can be observed cleanly.
    _make_user(client, auth_headers, "totpuser")
    r = _login(client, "totpuser")
    assert r.status_code == 200, r.text
    headers = {"Authorization": f"Bearer {r.json()['access_token']}"}
    r = client.post("/api/v1/auth/totp/setup", json={}, headers=headers)
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    code = pyotp.TOTP(secret).now()
    r = client.post("/api/v1/auth/totp/verify-setup", json={"code": code},
                    headers=headers)
    assert r.status_code == 200, r.text
    assert r.json()["totp_enabled"] is True
    _null_last_login("totpuser")
    # Step 1 (password) alone must NOT set it — no JWT yet, no login.
    r = _login(client, "totpuser")
    assert r.status_code == 200, r.text
    assert r.json().get("totp_required") is True
    assert _users_by_name(client, auth_headers)["totpuser"]["last_login_at"] is None
    # Step 2 (correct TOTP code) sets it.
    code = pyotp.TOTP(secret).now()
    r = client.post("/api/v1/auth/login/totp",
                    json={"totp_token": r.json()["totp_token"], "code": code})
    assert r.status_code == 200, r.text
    assert _users_by_name(client, auth_headers)["totpuser"]["last_login_at"] is not None


def test_radius_login_updates_last_login_at(client, auth_headers, monkeypatch):
    r = client.put("/api/v1/settings", json={
        "radius_enabled": "true", "radius_host": "192.168.1.53",
        "radius_port": "1812", "radius_secret": "s3cret-shared",
        "radius_timeout": "5", "radius_retries": "2",
        "radius_role_map": '{"NetAdmins": "network_admin"}'},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    monkeypatch.setattr(auth_mod, "authenticate_radius",
                        lambda cfg, u, p: RadiusResult(
                            status="accept", attributes={"Filter-Id": ["NetAdmins"]}))
    r = client.post("/api/v1/auth/login",
                    data={"username": "ruser", "password": "radius-pass"})
    assert r.status_code == 200, r.text
    assert _users_by_name(client, auth_headers)["ruser"]["last_login_at"] is not None


def test_notifications_two_column_layout():
    src = _read("frontend/src/pages/Notifications.tsx")
    # Two-column grid on wide screens, narrow centred column gone.
    assert "lg:grid-cols-2" in src
    assert "max-w-3xl" not in src
    # The tablist sits at page level ABOVE the grid (spanning both
    # columns), not inside Card 1 / the grid.
    assert src.index('role="tablist"') < src.index('className="grid gap-4 lg:grid-cols-2"')
    # Both cards are grid children that can shrink; the settings table
    # already scrolls inside its card at half width.
    assert src.count('className="min-w-0 p-6"') == 2
    assert 'className="overflow-x-auto"' in src
    # The grid holds exactly the two cards — the dialogs moved out.
    grid = src[src.index('className="grid gap-4 lg:grid-cols-2"'):]
    assert grid.count("<Card") == 2


def test_user_management_last_login_column():
    src = _read("frontend/src/pages/UserManagement.tsx")
    # "Last login" header sits after "Created".
    assert src.index(">Last login<") > src.index(">Created<")
    # NULL renders as the honest word "Never", never a blank or dash.
    assert "'Never'" in src
    assert "u.last_login_at" in src
    # Same date format as the Created column on the same page.
    assert "new Date(u.last_login_at).toLocaleDateString()" in src
    types = _read("frontend/src/api/types.ts")
    assert "last_login_at" in types

"""Per-user settings (Alembic 0025, follow-up to MosNIC Round 2).

Settings, notifications, Telegram, integrations and scheduled reports
live under EACH user's own profile now — what a user sees depends on
who logs in. This suite proves, locally (SQLite via conftest):

- ownership on every new per-user endpoint (own user 200, other
  user 403, anonymous 401, superadmin on another user's personal
  settings 403);
- junior cannot reach system settings (403);
- one user's Telegram chat change does not affect another user's row;
- scheduled reports are scoped per owner (list shows only own) and
  take the owner's per-user defaults (report email / tier);
- NetBox resolves per-user first, system default second;
- migration 0025 up/down/up on a scratch SQLite DB preserves the
  existing Telegram / scheduled-report / integration rows (seeded
  global rows -> attribution/defaults -> downgrade restores them).
"""
from __future__ import annotations

import importlib.util
import json
import uuid
from pathlib import Path
from unittest.mock import MagicMock, patch

from sqlalchemy import create_engine, inspect, text

from backend.app.database import SessionLocal
from backend.app.models import NotificationSetting, User, UserSetting
from backend.app.services.notifications import deliver_event_notifications

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "backend" / "alembic" / "versions"


def _db():
    return SessionLocal()


def _login(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user(client, admin_headers, username, role):
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    uid = r.json()["id"]
    return uid, _login(client, username)


def _make_notif_row(client, headers, channel, event="scan_completed",
                    config=None, enabled=True):
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": channel, "event_type": event,
                          "config": config if config is not None else {},
                          "enabled": enabled}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _make_sched_report(client, headers, name, **overrides):
    body = {"name": name, "report_type": "inventory",
            "schedule_type": "weekly", "day_of_week": 0,
            "recipients": ["owner@example.com"], "format": "pdf"}
    body.update(overrides)
    r = client.post("/api/v1/scheduled-reports", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _deliver(db):
    resp = MagicMock()
    resp.status_code = 200
    with patch("httpx.post", return_value=resp) as post:
        out = deliver_event_notifications(db, "scan_completed",
                                          {"targets": ["192.168.1.0/24"]})
    return out, post


# --- My settings: ownership + validation -----------------------------------

def test_my_settings_anonymous_401(client):
    assert client.get("/api/v1/my-settings").status_code == 401
    assert client.put("/api/v1/my-settings",
                      json={"telegram_chat_id": "1"}).status_code == 401


def test_my_settings_defaults_use_account_email(client, auth_headers):
    junior_id, junior = _make_user(client, auth_headers, "pus_junior", "junior")
    r = client.get("/api/v1/my-settings", headers=junior)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["report_email"] == "pus_junior@example.com"
    assert body["report_default_tier"] == "senior"
    assert body["telegram_chat_id"] == ""
    assert body["telegram_enabled"] == "true"
    assert body["notifications_enabled"] == "true"
    assert body["netbox_url"] == ""
    assert body["netbox_token"] == ""


def test_my_settings_put_own_and_validation(client, auth_headers):
    _, junior = _make_user(client, auth_headers, "pus_junior2", "junior")
    r = client.put("/api/v1/my-settings", json={
        "telegram_chat_id": "12345", "report_email": "junior2@home.example",
        "report_default_tier": "executive",
        "report_default_sections": ["summary", "risks"],
        "netbox_url": "http://192.168.1.17:8000"}, headers=junior)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["telegram_chat_id"] == "12345"
    assert body["report_email"] == "junior2@home.example"
    assert body["report_default_tier"] == "executive"
    assert json.loads(body["report_default_sections"]) == ["summary", "risks"]
    # Bad values are 400s, never stored.
    for bad in ({"telegram_chat_id": "not-a-number"},
                {"telegram_chat_id": "1" * 65},
                {"report_email": "not-an-email"},
                {"report_default_tier": "boss"},
                {"report_default_sections": ["no-such-section"]},
                {"report_default_sections": "not-json"},
                {"netbox_url": "ftp://example.com"},
                {"smtp_host": "smtp.example.com"},   # system key, not per-user
                {"unknown_key": "x"}):
        r = client.put("/api/v1/my-settings", json=bad, headers=junior)
        assert r.status_code == 400, (bad, r.text)
    # Nothing bad stuck: the good values are still there.
    r = client.get("/api/v1/my-settings", headers=junior)
    assert r.json()["telegram_chat_id"] == "12345"
    assert r.json()["report_default_tier"] == "executive"


def test_my_settings_other_user_forbidden_even_for_superadmin(client, auth_headers):
    junior_id, junior = _make_user(client, auth_headers, "pus_junior3", "junior")
    senior_id, senior = _make_user(client, auth_headers, "pus_senior3", "senior")
    admin_id = client.get("/api/v1/auth/me", headers=auth_headers).json()["id"]
    # Another user: 403 for junior, senior AND the superadmin.
    for headers in (junior, senior, auth_headers):
        r = client.get(f"/api/v1/my-settings/{junior_id}", headers=headers)
        assert r.status_code == (200 if headers is junior else 403), r.text
        r = client.put(f"/api/v1/my-settings/{junior_id}",
                       json={"telegram_chat_id": "9"}, headers=headers)
        assert r.status_code == (200 if headers is junior else 403), r.text
    # A superadmin may not read a senior's settings either.
    assert client.get(f"/api/v1/my-settings/{senior_id}",
                      headers=auth_headers).status_code == 403
    assert client.put(f"/api/v1/my-settings/{senior_id}",
                      json={"telegram_chat_id": "9"},
                      headers=auth_headers).status_code == 403
    # ...but the admin's own id works, and a made-up id is still 403
    # (never a 404 that would leak whether the user exists).
    assert client.get(f"/api/v1/my-settings/{admin_id}",
                      headers=auth_headers).status_code == 200
    assert client.get(f"/api/v1/my-settings/{uuid.uuid4()}",
                      headers=auth_headers).status_code == 403


def test_my_settings_netbox_token_masked_and_kept(client, auth_headers):
    _, junior = _make_user(client, auth_headers, "pus_junior4", "junior")
    r = client.put("/api/v1/my-settings", json={
        "netbox_url": "http://192.168.1.17:8000",
        "netbox_token": "SECRETTOKEN-ABC"}, headers=junior)
    assert r.status_code == 200, r.text
    assert r.json()["netbox_token"] == "********"
    assert "SECRETTOKEN-ABC" not in r.text
    # Sending the mask (or "") keeps the stored token.
    r = client.put("/api/v1/my-settings", json={"netbox_token": "********"},
                   headers=junior)
    assert r.status_code == 200
    db = _db()
    try:
        user = db.query(User).filter(User.username == "pus_junior4").first()
        row = db.query(UserSetting).filter(
            UserSetting.user_id == user.id,
            UserSetting.key == "netbox_token").first()
        assert row is not None and row.value == "SECRETTOKEN-ABC"
    finally:
        db.close()
    r = client.put("/api/v1/my-settings", json={"netbox_token": ""}, headers=junior)
    assert r.status_code == 200
    db = _db()
    try:
        user = db.query(User).filter(User.username == "pus_junior4").first()
        row = db.query(UserSetting).filter(
            UserSetting.user_id == user.id,
            UserSetting.key == "netbox_token").first()
        assert row.value == "SECRETTOKEN-ABC"
    finally:
        db.close()


def test_junior_and_senior_cannot_reach_system_settings(client, auth_headers):
    _, junior = _make_user(client, auth_headers, "pus_junior5", "junior")
    _, senior = _make_user(client, auth_headers, "pus_senior5", "senior")
    for headers in (junior, senior):
        assert client.get("/api/v1/settings", headers=headers).status_code == 403
        assert client.put("/api/v1/settings", json={"max_scan_hosts": "10"},
                          headers=headers).status_code == 403


def test_system_telegram_bot_token_masked(client, auth_headers):
    r = client.put("/api/v1/settings", json={"telegram_bot_token": "SYS-TOKEN-1"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = client.get("/api/v1/settings", headers=auth_headers).json()
    assert body["telegram_bot_token"] == "********"
    assert "SYS-TOKEN-1" not in json.dumps(body)
    # Sending the mask keeps the stored token.
    client.put("/api/v1/settings", json={"telegram_bot_token": "********"},
               headers=auth_headers)
    db = _db()
    try:
        from backend.app.models import Setting
        row = db.query(Setting).filter(
            Setting.key == "telegram_bot_token").first()
        assert row is not None and row.value == "SYS-TOKEN-1"
    finally:
        db.close()


# --- Notification rows: owner-only ------------------------------------------

def test_notification_row_owner_only(client, auth_headers):
    _, senior_a = _make_user(client, auth_headers, "pus_seniorA", "senior")
    _, senior_b = _make_user(client, auth_headers, "pus_seniorB", "senior")
    _, manager = _make_user(client, auth_headers, "pus_manager", "manager")
    row = _make_notif_row(client, senior_a, "email",
                          config={"recipients": "a@example.com"})
    rid = row["id"]
    # The other senior sees nothing: list is empty, PUT/DELETE 404.
    assert client.get("/api/v1/notifications/settings",
                      headers=senior_b).json() == []
    assert client.put(f"/api/v1/notifications/settings/{rid}",
                      json={"enabled": False}, headers=senior_b).status_code == 404
    assert client.delete(f"/api/v1/notifications/settings/{rid}",
                         headers=senior_b).status_code == 404
    # A manager used to see any row via users.manage — not any more.
    assert client.put(f"/api/v1/notifications/settings/{rid}",
                      json={"enabled": False}, headers=manager).status_code == 404
    assert client.delete(f"/api/v1/notifications/settings/{rid}",
                         headers=manager).status_code == 404
    # The owner can still toggle their own row.
    r = client.put(f"/api/v1/notifications/settings/{rid}",
                   json={"enabled": False}, headers=senior_a)
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is False


# --- Telegram isolation ------------------------------------------------------

def test_telegram_chat_change_does_not_affect_other_user(client, auth_headers):
    client.put("/api/v1/settings", json={"telegram_bot_token": "SYSBOT"},
               headers=auth_headers)
    _, user_a = _make_user(client, auth_headers, "pus_telA", "senior")
    _, user_b = _make_user(client, auth_headers, "pus_telB", "senior")
    client.put("/api/v1/my-settings", json={"telegram_chat_id": "111"},
               headers=user_a)
    client.put("/api/v1/my-settings", json={"telegram_chat_id": "222"},
               headers=user_b)
    _make_notif_row(client, user_a, "telegram", config={})
    _make_notif_row(client, user_b, "telegram", config={})
    db = _db()
    try:
        out, post = _deliver(db)
    finally:
        db.close()
    assert out == {"delivered": 2, "event": "scan_completed"}, out
    chats = sorted(c["json"]["chat_id"] for c in
                   ({"json": kw["json"]} for _, kw in post.call_args_list))
    assert chats == ["111", "222"], chats
    assert all(call[0][0] == "https://api.telegram.org/botSYSBOT/sendMessage"
               for call in post.call_args_list)
    # A changes their chat id: only A's messages move.
    client.put("/api/v1/my-settings", json={"telegram_chat_id": "333"},
               headers=user_a)
    assert client.get("/api/v1/my-settings", headers=user_b).json()[
        "telegram_chat_id"] == "222"
    db = _db()
    try:
        out, post = _deliver(db)
    finally:
        db.close()
    assert out == {"delivered": 2, "event": "scan_completed"}, out
    chats = sorted(kw["json"]["chat_id"] for _, kw in post.call_args_list)
    assert chats == ["222", "333"], chats


def test_per_user_notifications_kill_switch(client, auth_headers):
    client.put("/api/v1/settings", json={"telegram_bot_token": "SYSBOT"},
               headers=auth_headers)
    _, user_a = _make_user(client, auth_headers, "pus_killA", "senior")
    client.put("/api/v1/my-settings", json={"telegram_chat_id": "111"},
               headers=user_a)
    _make_notif_row(client, user_a, "telegram", config={})
    client.put("/api/v1/my-settings", json={"notifications_enabled": False},
               headers=user_a)
    db = _db()
    try:
        out, post = _deliver(db)
    finally:
        db.close()
    assert out == {"delivered": 0, "event": "scan_completed"}, out
    post.assert_not_called()
    client.put("/api/v1/my-settings", json={"notifications_enabled": True},
               headers=user_a)
    db = _db()
    try:
        out, post = _deliver(db)
    finally:
        db.close()
    assert out == {"delivered": 1, "event": "scan_completed"}, out


# --- Scheduled reports: per-owner -------------------------------------------

def test_scheduled_reports_scoped_per_owner(client, auth_headers):
    _, senior_a = _make_user(client, auth_headers, "pus_repA", "senior")
    _, senior_b = _make_user(client, auth_headers, "pus_repB", "senior")
    rep_a = _make_sched_report(client, senior_a, "A weekly")
    rep_b = _make_sched_report(client, senior_b, "B weekly")
    assert [r["id"] for r in client.get(
        "/api/v1/scheduled-reports", headers=senior_a).json()] == [rep_a["id"]]
    assert [r["id"] for r in client.get(
        "/api/v1/scheduled-reports", headers=senior_b).json()] == [rep_b["id"]]
    # The admin's own list is empty — and the admin cannot open A's.
    assert client.get("/api/v1/scheduled-reports",
                      headers=auth_headers).json() == []
    assert client.get(f"/api/v1/scheduled-reports/{rep_a['id']}",
                      headers=auth_headers).status_code == 404
    assert client.get(f"/api/v1/scheduled-reports/{rep_a['id']}",
                      headers=senior_b).status_code == 404
    assert client.put(f"/api/v1/scheduled-reports/{rep_a['id']}",
                      json={"name": "hijacked"}, headers=senior_b).status_code == 404
    assert client.delete(f"/api/v1/scheduled-reports/{rep_a['id']}",
                         headers=senior_b).status_code == 404
    assert client.get(f"/api/v1/scheduled-reports/{rep_a['id']}/deliveries",
                      headers=senior_b).status_code == 404
    # Owner still sees theirs, with created_by set.
    r = client.get(f"/api/v1/scheduled-reports/{rep_a['id']}", headers=senior_a)
    assert r.status_code == 200 and r.json()["name"] == "A weekly"
    assert r.json()["created_by"] is not None
    # Junior cannot create at all (no reports.schedule permission).
    _, junior = _make_user(client, auth_headers, "pus_repJ", "junior")
    r = client.post("/api/v1/scheduled-reports",
                    json={"name": "J", "report_type": "inventory",
                          "schedule_type": "weekly", "day_of_week": 0,
                          "recipients": ["j@example.com"]}, headers=junior)
    assert r.status_code == 403, r.text


def test_scheduled_report_defaults_from_owner_settings(client, auth_headers):
    _, senior = _make_user(client, auth_headers, "pus_repDef", "senior")
    client.put("/api/v1/my-settings", json={
        "report_email": "senior-def@home.example",
        "report_default_tier": "executive",
        "report_default_sections": ["summary", "risks"]}, headers=senior)
    # No tier / recipients / sections passed: the owner's defaults win.
    r = client.post("/api/v1/scheduled-reports",
                    json={"name": "Defaults", "report_type": "inventory",
                          "schedule_type": "weekly", "day_of_week": 1},
                    headers=senior)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["tier"] == "executive"
    assert body["recipients"] == ["senior-def@home.example"]
    assert body["sections"] == ["summary", "risks"]
    # Explicit values always beat the defaults.
    r = client.post("/api/v1/scheduled-reports",
                    json={"name": "Explicit", "report_type": "inventory",
                          "tier": "junior", "schedule_type": "weekly",
                          "day_of_week": 1, "recipients": ["other@example.com"],
                          "sections": ["summary"]}, headers=senior)
    assert r.status_code == 201, r.text
    assert r.json()["tier"] == "junior"
    assert r.json()["recipients"] == ["other@example.com"]
    assert r.json()["sections"] == ["summary"]


# --- NetBox: per-user first, system default second ---------------------------

def test_netbox_per_user_overrides_system_default(client, auth_headers):
    client.put("/api/v1/settings", json={
        "netbox_url": "http://192.168.1.17:8000",
        "netbox_token": "GLOBALTOKEN"}, headers=auth_headers)
    _, user_a = _make_user(client, auth_headers, "pus_nbA", "senior")
    _, user_b = _make_user(client, auth_headers, "pus_nbB", "senior")
    client.put("/api/v1/my-settings", json={
        "netbox_url": "http://10.0.0.9:8000",
        "netbox_token": "OWNTOKEN-A"}, headers=user_a)
    status_a = client.get("/api/v1/netbox/status", headers=user_a).json()
    assert status_a == {"configured": True, "url": "http://10.0.0.9:8000",
                        "has_token": True, "source": "mine",
                        "lookup_enabled": True}, status_a
    status_b = client.get("/api/v1/netbox/status", headers=user_b).json()
    assert status_b == {"configured": True, "url": "http://192.168.1.17:8000",
                        "has_token": True, "source": "system_default",
                        "lookup_enabled": True}, status_b
    # No token anywhere in any response.
    assert "GLOBALTOKEN" not in json.dumps(status_a)
    assert "OWNTOKEN-A" not in json.dumps(status_a)
    assert "GLOBALTOKEN" not in json.dumps(status_b)
    # A user with only their own URL keeps the system token.
    _, user_c = _make_user(client, auth_headers, "pus_nbC", "senior")
    client.put("/api/v1/my-settings", json={
        "netbox_url": "http://10.0.0.10:8000"}, headers=user_c)
    status_c = client.get("/api/v1/netbox/status", headers=user_c).json()
    assert status_c["url"] == "http://10.0.0.10:8000"
    assert status_c["has_token"] is True and status_c["source"] == "mine"


def test_netbox_status_unconfigured(client, auth_headers):
    _, junior = _make_user(client, auth_headers, "pus_nbJ", "junior")
    status = client.get("/api/v1/netbox/status", headers=junior).json()
    assert status == {"configured": False, "url": None,
                      "has_token": False, "source": "none",
                      "lookup_enabled": True}, status


# --- Migration 0025 up/down/up on a scratch DB -------------------------------

def _load_migration(name):
    path = VERSIONS / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _minimal_schema(engine):
    """Only the tables 0025 touches, with the pre-0025 shape."""
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE roles (id CHAR(32) PRIMARY KEY, name VARCHAR(100))"))
        conn.execute(text(
            "CREATE TABLE users (id CHAR(32) PRIMARY KEY, "
            "role_id CHAR(32), created_at DATETIME)"))
        conn.execute(text(
            "CREATE TABLE settings (key VARCHAR(100) PRIMARY KEY, "
            "value TEXT, updated_at DATETIME)"))
        conn.execute(text(
            "CREATE TABLE notification_settings (id CHAR(32) PRIMARY KEY, "
            "user_id CHAR(32), channel VARCHAR(50), config JSON)"))
        conn.execute(text(
            "CREATE TABLE scheduled_reports (id CHAR(32) PRIMARY KEY, "
            "created_by CHAR(32))"))


def _run(mod, direction, engine):
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def test_migration_0025_up_down_up_preserves_rows():
    """Seed the LIVE shape (2026-11-28 ~19:42): two telegram rows for
    the admin with one shared bot token and chat id, two scheduled
    reports owned by deleted temp users, one global netbox row.
    Upgrade: token -> system setting, chat id -> admin's per-user
    setting, row configs stripped, orphan reports -> the superadmin,
    netbox row untouched. Downgrade: everything restored, new table
    and column gone."""
    mod = _load_migration("0025_per_user_settings.py")
    assert mod.revision == "0025" and mod.down_revision == "0024"
    engine = create_engine("sqlite://")
    _minimal_schema(engine)
    admin_id = uuid.UUID("1975e743-fa7e-4e95-84d7-a4d7ff2621fe")
    role_id = uuid.uuid4()
    ghost1, ghost2 = uuid.uuid4(), uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO roles (id, name) VALUES (:id, 'superadmin')"),
            {"id": role_id.hex})
        conn.execute(text(
            "INSERT INTO users (id, role_id, created_at) "
            "VALUES (:id, :role, '2026-11-27 00:00:00')"),
            {"id": admin_id.hex, "role": role_id.hex})
        for event in ("scan_completed", "rogue_device"):
            conn.execute(text(
                "INSERT INTO notification_settings (id, user_id, channel, config) "
                "VALUES (:id, :uid, 'telegram', :cfg)"),
                {"id": uuid.uuid4().hex, "uid": admin_id.hex,
                 "cfg": json.dumps({"bot_token": "LIVEBOTTOKEN",
                                    "chat_id": "1537591525"})})
        for name, owner in (("feat9-weekly", ghost1), ("pass2-weekly", ghost2)):
            conn.execute(text(
                "INSERT INTO scheduled_reports (id, created_by) "
                "VALUES (:id, :owner)"),
                {"id": uuid.uuid4().hex, "owner": owner.hex})
        conn.execute(text(
            "INSERT INTO settings (key, value) VALUES ('netbox_url', "
            "'http://192.168.1.17:8000')"))

    _run(mod, "upgrade", engine)
    with engine.connect() as conn:
        assert "user_settings" in inspect(engine).get_table_names()
        assert "sections" in {c["name"] for c in
                              inspect(engine).get_columns("scheduled_reports")}
        token = conn.execute(text(
            "SELECT value FROM settings WHERE key='telegram_bot_token'")).scalar()
        assert token == "LIVEBOTTOKEN"
        chat = conn.execute(text(
            "SELECT value FROM user_settings WHERE user_id=:uid "
            "AND key='telegram_chat_id'"), {"uid": admin_id.hex}).scalar()
        assert chat == "1537591525"
        for (cfg,) in conn.execute(text(
                "SELECT config FROM notification_settings")).all():
            parsed = json.loads(cfg) if isinstance(cfg, str) else cfg
            assert "bot_token" not in parsed and "chat_id" not in parsed, parsed
        owners = {r[0] for r in conn.execute(text(
            "SELECT created_by FROM scheduled_reports")).all()}
        assert owners == {admin_id.hex}  # orphans re-assigned to the admin
        assert conn.execute(text(
            "SELECT value FROM settings WHERE key='netbox_url'")).scalar() \
            == "http://192.168.1.17:8000"  # system default untouched

    _run(mod, "downgrade", engine)
    with engine.connect() as conn:
        assert "user_settings" not in inspect(engine).get_table_names()
        assert "sections" not in {c["name"] for c in
                                  inspect(engine).get_columns("scheduled_reports")}
        assert conn.execute(text(
            "SELECT COUNT(*) FROM settings "
            "WHERE key='telegram_bot_token'")).scalar() == 0
        for (cfg,) in conn.execute(text(
                "SELECT config FROM notification_settings")).all():
            parsed = json.loads(cfg) if isinstance(cfg, str) else cfg
            assert parsed.get("bot_token") == "LIVEBOTTOKEN"
            assert parsed.get("chat_id") == "1537591525"
        # The orphan re-assignment is NOT reversed (documented: the
        # original owners no longer exist as users).
        owners = {r[0] for r in conn.execute(text(
            "SELECT created_by FROM scheduled_reports")).all()}
        assert owners == {admin_id.hex}

    _run(mod, "upgrade", engine)  # re-runnable after a downgrade
    with engine.connect() as conn:
        assert conn.execute(text(
            "SELECT value FROM settings WHERE key='telegram_bot_token'")).scalar() \
            == "LIVEBOTTOKEN"


def test_migration_0025_multiple_bot_tokens_move_nothing():
    """Two telegram rows with DIFFERENT bot tokens: the migration must
    not guess which one becomes the system token — it moves nothing
    and the dispatcher keeps using each row's own token."""
    mod = _load_migration("0025_per_user_settings.py")
    engine = create_engine("sqlite://")
    _minimal_schema(engine)
    admin_id, other_id = uuid.uuid4(), uuid.uuid4()
    role_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO roles (id, name) VALUES (:id, 'superadmin')"),
            {"id": role_id.hex})
        for uid in (admin_id, other_id):
            conn.execute(text(
                "INSERT INTO users (id, role_id, created_at) "
                "VALUES (:id, :role, '2026-11-27 00:00:00')"),
                {"id": uid.hex, "role": role_id.hex})
        for uid, token in ((admin_id, "TOKEN-ONE"), (other_id, "TOKEN-TWO")):
            conn.execute(text(
                "INSERT INTO notification_settings (id, user_id, channel, config) "
                "VALUES (:id, :uid, 'telegram', :cfg)"),
                {"id": uuid.uuid4().hex, "uid": uid.hex,
                 "cfg": json.dumps({"bot_token": token, "chat_id": "7"})})
    _run(mod, "upgrade", engine)
    with engine.connect() as conn:
        assert conn.execute(text(
            "SELECT COUNT(*) FROM settings "
            "WHERE key='telegram_bot_token'")).scalar() == 0
        assert conn.execute(text(
            "SELECT COUNT(*) FROM user_settings")).scalar() == 0
        for (cfg,) in conn.execute(text(
                "SELECT config FROM notification_settings")).all():
            parsed = json.loads(cfg) if isinstance(cfg, str) else cfg
            assert parsed.get("bot_token") in ("TOKEN-ONE", "TOKEN-TWO")

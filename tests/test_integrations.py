"""WS-C (Alembic 0013): scheduled emailed reports, webhooks, API keys.

Run ONLY this file (other coordinators share the test DB):
    /tmp/nnic-venv/bin/python -m pytest tests/test_integrations.py -q

NOTE (2026-11-28): this file is self-contained — it builds its own
FastAPI app mounting ONLY the three WS-C routers, with its own
fixtures — instead of using tests/conftest.py. (The RBAC refactor has
landed, so main imports fine; this file stays self-contained because
the WS-C routers are exercised in isolation.) The admin user is
created directly in the DB (superadmin role) and the JWT minted with
create_access_token, so no setup/auth router is needed.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

os.environ["DATABASE_URL"] = (
    f"sqlite:////tmp/mosnic-test-integrations-{os.getpid()}.db")
os.environ["REDIS_URL"] = "redis://localhost:6379/15"
os.environ["CELERY_BROKER_URL"] = "redis://localhost:6379/15"
os.environ["SECRET_KEY"] = "test-secret-key-for-mosnic-tests-only"

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend.app.auth import (  # noqa: E402
    api_key_prefix, create_access_token, generate_api_key, hash_api_key, hash_password,
)
from backend.app.database import Base, SessionLocal, engine  # noqa: E402
from backend.app.models import ApiKey, Role, User  # noqa: E402
from backend.app.permissions import ensure_builtin_roles  # noqa: E402
from backend.app.services.mail import SmtpNotConfigured  # noqa: E402
from backend.app.services.scheduled_reports import (  # noqa: E402
    is_due, last_scheduled_occurrence,
)
from backend.app.services.webhooks import (  # noqa: E402
    build_webhook_request, post_webhook, verify_signature,
)

from backend.app.api.v1 import api_keys, scheduled_reports, webhooks  # noqa: E402


def _build_app() -> FastAPI:
    app = FastAPI()
    app.include_router(api_keys.router, prefix="/api/v1", tags=["api_keys"])
    app.include_router(scheduled_reports.router, prefix="/api/v1",
                       tags=["scheduled_reports"])
    app.include_router(webhooks.router, prefix="/api/v1", tags=["webhooks"])
    return app


@pytest.fixture()
def db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    ensure_builtin_roles(SessionLocal())
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def client(db):
    with TestClient(_build_app()) as c:
        yield c


@pytest.fixture()
def admin_token(db):
    s = SessionLocal()
    try:
        role = s.query(Role).filter(Role.name == "superadmin").first()
        assert role is not None
        s.add(User(username="admin", email="admin@example.com",
                   hashed_password=hash_password("Str0ngPass!"),
                   role_id=role.id, is_active=True))
        s.commit()
    finally:
        s.close()
    return create_access_token("admin")


@pytest.fixture()
def auth_headers(admin_token):
    return {"Authorization": f"Bearer {admin_token}"}


def _make_key(client, auth_headers, scopes=None, name="test-key"):
    body = {"name": name}
    if scopes is not None:
        body["scopes"] = scopes
    r = client.post("/api/v1/api-keys", json=body, headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()


# --- API keys ---------------------------------------------------------------

def test_api_key_create_returns_full_key_once(client, auth_headers):
    created = _make_key(client, auth_headers)
    assert created["api_key"].startswith("mosnic_")
    assert len(created["api_key"]) == len("mosnic_") + 64
    assert "key_hash" not in created
    # GET never returns the full key or the hash — only the prefix.
    r = client.get("/api/v1/api-keys", headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = r.json()
    assert len(rows) == 1
    assert rows[0]["prefix"] == api_key_prefix(created["api_key"])
    assert "api_key" not in rows[0] and "key_hash" not in rows[0]


def test_api_key_authenticates_as_owner(client, auth_headers):
    created = _make_key(client, auth_headers)
    key_headers = {"Authorization": f"Bearer {created['api_key']}"}
    # An API-key call to a protected endpoint succeeds (proves the key
    # authenticates as its owner).
    r = client.get("/api/v1/api-keys", headers=key_headers)
    assert r.status_code == 200, r.text
    assert len(r.json()) == 1
    # last_used_at is updated on use.
    r = client.get("/api/v1/api-keys", headers=auth_headers)
    assert r.json()[0]["last_used_at"] is not None


def test_api_key_unknown_rejected(client):
    r = client.get("/api/v1/api-keys",
                   headers={"Authorization": "Bearer mosnic_" + "0" * 64})
    assert r.status_code == 401


def test_api_key_revoked_rejected(client, auth_headers):
    created = _make_key(client, auth_headers)
    key_headers = {"Authorization": f"Bearer {created['api_key']}"}
    r = client.delete(f"/api/v1/api-keys/{created['id']}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "revoked"
    r = client.get("/api/v1/api-keys", headers=key_headers)
    assert r.status_code == 401


def test_api_key_expired_rejected(client, auth_headers):
    db = SessionLocal()
    try:
        admin = db.query(User).filter(User.username == "admin").first()
        full, key_hash = generate_api_key()
        db.add(ApiKey(user_id=admin.id, name="expired", key_hash=key_hash,
                      prefix=api_key_prefix(full), scopes=[],
                      expires_at=datetime.utcnow() - timedelta(hours=1)))
        db.commit()
    finally:
        db.close()
    r = client.get("/api/v1/api-keys",
                   headers={"Authorization": f"Bearer {full}"})
    assert r.status_code == 401


def test_api_key_create_with_aware_expiry(client, auth_headers):
    """Regression (2026-11-28): creating a key WITH an expiry 500'd —
    the frontend sends an aware ISO string (``...+00:00``) and the
    create handler compared it with naive ``datetime.utcnow()``
    (``TypeError: can't compare offset-naive and offset-aware
    datetimes``). An aware future expiry must return 201, the key must
    authenticate afterwards, and a past expiry must be a clean 400."""
    from datetime import datetime, timezone
    future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    r = client.post("/api/v1/api-keys",
                    json={"name": "aware-future", "expires_at": future},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    created = r.json()
    key_headers = {"Authorization": f"Bearer {created['api_key']}"}
    r = client.get("/api/v1/api-keys", headers=key_headers)
    assert r.status_code == 200, r.text
    # Naive ISO expiry (no offset) works the same way — treated as UTC.
    naive = (datetime.utcnow() + timedelta(days=1)).isoformat()
    r = client.post("/api/v1/api-keys",
                    json={"name": "naive-future", "expires_at": naive},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    # Past expiry (aware or naive) is a 400, not a 500.
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    r = client.post("/api/v1/api-keys",
                    json={"name": "aware-past", "expires_at": past},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "in the future" in r.text


def test_api_key_bad_scope_rejected_on_create(client, auth_headers):
    r = client.post("/api/v1/api-keys",
                    json={"name": "bad", "scopes": ["not.a.real.scope"]},
                    headers=auth_headers)
    assert r.status_code == 400
    assert "unknown scopes" in r.text


def test_api_key_hash_matches_stored_hash(client, auth_headers):
    """The stored value is the SHA-256 of the full key, never the key."""
    created = _make_key(client, auth_headers)
    db = SessionLocal()
    try:
        row = db.query(ApiKey).filter(ApiKey.prefix == api_key_prefix(created["api_key"])).first()
        assert row is not None
        assert row.key_hash == hashlib.sha256(created["api_key"].encode()).hexdigest()
        assert row.key_hash == hash_api_key(created["api_key"])
        assert row.key_hash != created["api_key"]
    finally:
        db.close()


def test_api_key_without_scope_cannot_manage(client, auth_headers):
    """An API key whose scopes omit reports.generate gets 403 on the
    scheduled-reports manage endpoints, even though its owner could."""
    created = _make_key(client, auth_headers, scopes=["reports.view"])
    key_headers = {"Authorization": f"Bearer {created['api_key']}"}
    r = client.post("/api/v1/scheduled-reports",
                    json={"name": "x", "report_type": "inventory", "tier": "senior",
                          "schedule_type": "weekly", "day_of_week": 0,
                          "recipients": ["a@example.com"], "format": "pdf"},
                    headers=key_headers)
    assert r.status_code == 403, r.text
    # ...but the same key CAN read (reports.view is in its scopes).
    r = client.get("/api/v1/scheduled-reports", headers=key_headers)
    assert r.status_code == 200, r.text


# --- Webhooks: HMAC + dispatch ----------------------------------------------

def test_webhook_hmac_signature_correct():
    secret = "s3cr3t"
    body, headers = build_webhook_request(secret, "scan_completed",
                                          {"scan_id": "abc", "hosts": 2})
    assert headers["X-NNIC-Event"] == "scan_completed"
    assert headers["Content-Type"] == "application/json"
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert headers["X-NNIC-Signature"] == expected
    assert verify_signature(secret, body, expected) is True
    assert verify_signature(secret, body, "0" * 64) is False
    assert verify_signature(secret, body + b"x", expected) is False
    assert json.loads(body)["event"] == "scan_completed"


def test_webhook_dispatch_enqueues_only_subscribers(client, auth_headers, monkeypatch):
    # Two webhooks: one subscribed to scan_completed, one to rogue_device.
    for name, events in (("scan-hook", ["scan_completed"]),
                         ("rogue-hook", ["rogue_device"])):
        r = client.post("/api/v1/webhooks",
                        json={"name": name, "url": "https://example.invalid/hook",
                              "events": events},
                        headers=auth_headers)
        assert r.status_code == 201, r.text
    calls = []
    import worker.celery_app as celery_mod
    monkeypatch.setattr(celery_mod.celery_app, "send_task",
                        lambda *a, **k: calls.append((a, k)))
    db = SessionLocal()
    try:
        from backend.app.services.notifications import deliver_event_notifications
        deliver_event_notifications(db, "scan_completed",
                                    {"scan_id": "x", "targets": ["127.0.0.1"]})
    finally:
        db.close()
    assert len(calls) == 1, calls
    args, kwargs = calls[0]
    assert args[0] == "worker.celery_app.deliver_webhook"
    assert kwargs["args"][1] == "scan_completed"
    # A critical vulnerability_found also fans out to critical_finding.
    calls.clear()
    r = client.post("/api/v1/webhooks",
                    json={"name": "crit-hook", "url": "https://example.invalid/crit",
                          "events": ["critical_finding"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    db = SessionLocal()
    try:
        from backend.app.services.notifications import deliver_event_notifications
        deliver_event_notifications(db, "vulnerability_found",
                                    {"severity": "critical", "name": "CVE-1"})
    finally:
        db.close()
    assert len(calls) == 1, calls
    assert calls[0][1]["args"][1] == "critical_finding"


def test_webhook_post_logs_delivery_and_reports_real_status(client, auth_headers, monkeypatch):
    r = client.post("/api/v1/webhooks",
                    json={"name": "t", "url": "https://example.invalid/hook",
                          "events": ["scan_completed"]},
                    headers=auth_headers)
    hook_id = r.json()["id"]
    db = SessionLocal()
    try:
        from backend.app.models import Webhook, WebhookDelivery
        # UUID(as_uuid=True) columns need a uuid.UUID object to bind on
        # SQLite (a plain str raises "'str' object has no attribute
        # 'hex'") — same trap as worker/tasks.py _notify_scan_completed.
        hook = db.query(Webhook).filter(Webhook.id == uuid.UUID(hook_id)).first()
        # Fake a 200 from the endpoint.
        class Resp:
            status_code = 200
            text = "ok"
        import httpx
        monkeypatch.setattr(httpx, "post", lambda *a, **k: Resp())
        result = post_webhook(db, hook, "scan_completed", {"scan_id": "x"}, attempt=1)
        assert result["status"] == "sent" and result["status_code"] == 200
        rows = db.query(WebhookDelivery).filter(
            WebhookDelivery.webhook_id == hook.id).all()
        assert len(rows) == 1 and rows[0].status_code == 200
        # Unreachable endpoint: failed, status_code None, logged, never "sent".
        monkeypatch.setattr(httpx, "post", lambda *a, **k: (_ for _ in ()).throw(
            httpx.ConnectError("unreachable", request=None)))
        result = post_webhook(db, hook, "scan_completed", {"scan_id": "x"}, attempt=1)
        assert result["status"] == "failed" and result["status_code"] is None
        rows = db.query(WebhookDelivery).filter(
            WebhookDelivery.webhook_id == hook.id).all()
        assert len(rows) == 2 and rows[1].status_code is None
    finally:
        db.close()


def test_webhook_create_returns_secret_once_only(client, auth_headers):
    r = client.post("/api/v1/webhooks",
                    json={"name": "s", "url": "https://example.invalid/h",
                          "events": ["scan_completed"]},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    created = r.json()
    assert len(created["secret"]) == 64
    assert created["secret_prefix"].startswith(created["secret"][:4])
    r = client.get(f"/api/v1/webhooks/{created['id']}", headers=auth_headers)
    assert r.status_code == 200
    assert "secret" not in r.json()
    assert r.json()["secret_prefix"].endswith("…")


# --- Scheduled reports: due calculation --------------------------------------

def _sched(**kw):
    base = {"schedule_type": "weekly", "day_of_week": 5, "day_of_month": None,
            "enabled": True, "last_run": None,
            "created_at": datetime(2026, 11, 1, 0, 0)}
    base.update(kw)
    return SimpleNamespace(**base)


def test_scheduled_report_due_weekly():
    # 2026-11-28 is a Saturday (weekday 5).
    now = datetime(2026, 11, 28, 9, 0)
    assert last_scheduled_occurrence(_sched(), now) == datetime(2026, 11, 28, 8, 0)
    assert is_due(_sched(), now) is True
    # Before 08:00 on the day it is not due yet.
    assert is_due(_sched(), datetime(2026, 11, 28, 7, 59)) is False
    # Already ran for this occurrence -> not due again.
    assert is_due(_sched(last_run=datetime(2026, 11, 28, 8, 30)), now) is False
    # Ran last week -> due again.
    assert is_due(_sched(last_run=datetime(2026, 11, 21, 8, 30)), now) is True
    # Disabled -> never due.
    assert is_due(_sched(enabled=False), now) is False
    # A Monday schedule is not due on a Saturday (last occurrence was Monday).
    assert is_due(_sched(day_of_week=0, last_run=datetime(2026, 11, 23, 8, 30)),
                  now) is False
    # Created after today's 08:00 occurrence -> waits for next week.
    assert is_due(_sched(created_at=datetime(2026, 11, 28, 9, 0)), now) is False


def test_scheduled_report_due_monthly_clamps_to_month_end():
    # day 31 in November (30 days) fires on the 30th at 08:00.
    sched = _sched(schedule_type="monthly", day_of_week=None, day_of_month=31)
    assert last_scheduled_occurrence(sched, datetime(2026, 11, 30, 9, 0)) == datetime(2026, 11, 30, 8, 0)
    assert is_due(sched, datetime(2026, 11, 30, 9, 0)) is True
    # On the 29th the day-31 occurrence has not happened yet this month.
    assert is_due(sched, datetime(2026, 11, 29, 9, 0)) is False


def test_scheduled_report_crud_validation(client, auth_headers):
    # Weekly without a weekday -> 422.
    r = client.post("/api/v1/scheduled-reports",
                    json={"name": "bad", "report_type": "inventory", "tier": "senior",
                          "schedule_type": "weekly", "recipients": ["a@example.com"],
                          "format": "pdf"},
                    headers=auth_headers)
    assert r.status_code == 422, r.text
    # Bad tier -> 422.
    r = client.post("/api/v1/scheduled-reports",
                    json={"name": "bad", "report_type": "inventory", "tier": "boss",
                          "schedule_type": "weekly", "day_of_week": 0,
                          "recipients": ["a@example.com"], "format": "pdf"},
                    headers=auth_headers)
    assert r.status_code == 422, r.text


# --- Scheduled reports: send-now ----------------------------------------------

def _make_scheduled(client, auth_headers):
    r = client.post("/api/v1/scheduled-reports",
                    json={"name": "Weekly inventory", "report_type": "inventory",
                          "tier": "senior", "schedule_type": "weekly", "day_of_week": 5,
                          "recipients": ["noc@example.com"], "format": "csv"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()


def test_send_now_with_fake_mailer(client, auth_headers, monkeypatch):
    sched = _make_scheduled(client, auth_headers)
    sent = {}
    import backend.app.services.scheduled_reports as sr_mod
    def fake_mail(to, subject, body_text, db=None, attachments=None, **kw):
        sent["to"] = to
        sent["subject"] = subject
        sent["attachments"] = attachments or []
        return {"status": "sent", "to": to}
    monkeypatch.setattr(sr_mod, "send_mail", fake_mail)
    r = client.post(f"/api/v1/scheduled-reports/{sched['id']}/send-now",
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["status"] == "sent", result
    assert sent["to"] == ["noc@example.com"]
    assert len(sent["attachments"]) == 1
    assert sent["attachments"][0][0].endswith(".csv")
    assert sent["attachments"][0][2] == "text/csv"
    # Delivery log shows the sent row.
    r = client.get(f"/api/v1/scheduled-reports/{sched['id']}/deliveries",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = r.json()
    assert len(rows) == 1 and rows[0]["status"] == "sent" and rows[0]["error"] is None
    # last_status updated on the schedule.
    r = client.get(f"/api/v1/scheduled-reports/{sched['id']}", headers=auth_headers)
    assert r.json()["last_status"] == "sent"


def test_send_now_smtp_missing_fails_honestly(client, auth_headers, monkeypatch):
    sched = _make_scheduled(client, auth_headers)
    import backend.app.services.scheduled_reports as sr_mod
    def failing_mail(*a, **kw):
        raise SmtpNotConfigured("SMTP is not configured: set an SMTP host — no email was sent")
    monkeypatch.setattr(sr_mod, "send_mail", failing_mail)
    r = client.post(f"/api/v1/scheduled-reports/{sched['id']}/send-now",
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    result = r.json()
    assert result["status"] == "failed", result
    assert "SMTP is not configured" in (result.get("error") or "")
    r = client.get(f"/api/v1/scheduled-reports/{sched['id']}/deliveries",
                   headers=auth_headers)
    rows = r.json()
    assert len(rows) == 1 and rows[0]["status"] == "failed"
    assert "SMTP is not configured" in (rows[0]["error"] or "")
    r = client.get(f"/api/v1/scheduled-reports/{sched['id']}", headers=auth_headers)
    assert r.json()["last_status"] == "failed"

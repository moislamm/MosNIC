"""Regression tests for the user-reported bug (2026-11-28 02:13):
"Telegram Test works, but no Telegram message arrives after a scan
completes."

Root cause: the Telegram test endpoint (POST /notifications/test)
calls the Bot API directly over httpx, but NOTHING ever enqueued the
``send_notification`` Celery task on scan completion — no code path in
backend/, scanner/ or scheduler/ dispatched it (the task existed, was
routed to the `notifications` queue, and the worker service consumes
that queue, but it was dead code for events). The fix is the dispatch
in worker.tasks.run_scan: on success it enqueues ``scan_completed``
(plus one ``vulnerability_found`` per critical/high finding) via
``send_notification.delay``; the shared dispatcher
(backend.app.services.notifications.deliver_event_notifications)
then delivers to every enabled row for that event, Telegram included.

These tests prove, per channel, that the scan-completion code path
invokes the dispatcher — and that the email channel shares no such
defect (same wrapper, same event, same dispatcher).
"""
from unittest.mock import MagicMock, patch

from backend.app.database import SessionLocal
from backend.app.models import Scan, ScanStatus
from backend.app.services.notifications import deliver_event_notifications


def _db():
    return SessionLocal()


def _make_row(client, auth_headers, channel, event="scan_completed", config=None, enabled=True):
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": channel, "event_type": event,
                          "config": config if config is not None else {},
                          "enabled": enabled}, headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()


def _make_completed_scan_row():
    db = _db()
    try:
        scan = Scan(scan_type="standard", targets=["192.168.1.0/24"],
                    status=ScanStatus.PENDING, hosts_discovered=0, ports_found=0)
        db.add(scan)
        db.commit()
        return str(scan.id)
    finally:
        db.close()


def test_scan_completion_wrapper_dispatches_notification_task(client, auth_headers):
    """The actual scan-completion code path (Celery run_scan) must
    enqueue send_notification with scan_completed. Proved by running
    the task synchronously (.apply(), no broker) with nmap mocked."""
    import worker.tasks as wt
    scan_id = _make_completed_scan_row()
    calls = []
    with (patch("scanner.nmap_runner.run_scan",
                return_value={"hosts": 1, "ports": 2, "new_hosts": 1}),
          patch.object(wt.send_notification, "delay",
                       side_effect=lambda *a, **k: calls.append((a[0], a[1])))):
        result = wt.run_scan.apply(args=[scan_id])
    assert result.get() == {"hosts": 1, "ports": 2, "new_hosts": 1}
    assert len(calls) == 1, calls
    event, payload = calls[0]
    assert event == "scan_completed"
    assert payload["scan_id"] == scan_id
    assert payload["targets"] == ["192.168.1.0/24"]
    assert payload["hosts"] == 1 and payload["ports"] == 2


def _set_system_bot_token(client, auth_headers, token="TESTTOKEN123"):
    """The system Telegram bot token (Alembic 0025): set via PUT
    /settings as the admin. Rows carry only a chat_id now."""
    r = client.put("/api/v1/settings", json={"telegram_bot_token": token},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def test_dispatcher_sends_telegram_on_scan_completed(client, auth_headers, caplog):
    """The event the wrapper emits must actually reach Telegram: an
    enabled telegram row for scan_completed triggers a real Bot API
    POST (mocked httpx) with the row's chat_id and the SYSTEM bot
    token — and the token never appears in any log line."""
    _set_system_bot_token(client, auth_headers)
    _make_row(client, auth_headers, "telegram", config={"chat_id": "-100123"})
    resp = MagicMock()
    resp.status_code = 200
    db = _db()
    try:
        with caplog.at_level("INFO", logger="mosnic.notifications"):
            with patch("httpx.post", return_value=resp) as post:
                out = deliver_event_notifications(
                    db, "scan_completed",
                    {"scan_id": "abc", "targets": ["192.168.1.0/24"],
                     "hosts": 1, "ports": 2, "scan_url": "/scans/abc"})
    finally:
        db.close()
    assert out == {"delivered": 1, "event": "scan_completed"}
    post.assert_called_once()
    url, kwargs = post.call_args[0][0], post.call_args[1]
    assert url == "https://api.telegram.org/botTESTTOKEN123/sendMessage", url
    assert kwargs["json"]["chat_id"] == "-100123"
    assert "scan_completed" in kwargs["json"]["text"]
    assert "TESTTOKEN123" not in caplog.text


def test_telegram_row_with_bot_token_rejected(client, auth_headers):
    """Alembic 0025: the bot token is a system setting — storing one
    in a notification row's config is a 400 now."""
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "telegram", "event_type": "scan_completed",
                          "config": {"bot_token": "TESTTOKEN123", "chat_id": "-100123"},
                          "enabled": True}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "bot_token" in r.text


def test_dispatcher_legacy_row_token_fallback(client, auth_headers):
    """Rows written before 0025 still carry their own bot_token in
    config (the migration only strips it when there is exactly one
    distinct token). The dispatcher must still honour such a legacy
    row token when no system token is set — otherwise pre-migration
    alerts would silently stop."""
    from backend.app.models import NotificationSetting, User
    db = _db()
    try:
        admin = db.query(User).filter(User.username == "admin").first()
        assert admin is not None
        row = NotificationSetting(user_id=admin.id, channel="telegram",
                                  event_type="scan_completed", enabled=True,
                                  config={"bot_token": "LEGACYTOKEN9",
                                          "chat_id": "-100999"})
        db.add(row)
        db.commit()
    finally:
        db.close()
    resp = MagicMock()
    resp.status_code = 200
    db = _db()
    try:
        with patch("httpx.post", return_value=resp) as post:
            out = deliver_event_notifications(db, "scan_completed",
                                              {"targets": ["192.168.1.0/24"]})
    finally:
        db.close()
    assert out == {"delivered": 1, "event": "scan_completed"}
    post.assert_called_once()
    assert post.call_args[0][0] == "https://api.telegram.org/botLEGACYTOKEN9/sendMessage"
    assert post.call_args[1]["json"]["chat_id"] == "-100999"


def test_dispatcher_telegram_chat_falls_back_to_owner_setting(client, auth_headers):
    """A telegram row with no chat_id of its own delivers to the
    OWNER's per-user telegram_chat_id (My settings) with the system
    bot token — the 0025 fallback that lets a user set their chat id
    once instead of once per row."""
    from backend.app.models import User, UserSetting
    _set_system_bot_token(client, auth_headers)
    _make_row(client, auth_headers, "telegram", config={})
    db = _db()
    try:
        admin = db.query(User).filter(User.username == "admin").first()
        db.add(UserSetting(user_id=admin.id, key="telegram_chat_id",
                           value="555000111"))
        db.commit()
    finally:
        db.close()
    resp = MagicMock()
    resp.status_code = 200
    db = _db()
    try:
        with patch("httpx.post", return_value=resp) as post:
            out = deliver_event_notifications(db, "scan_completed",
                                              {"targets": ["192.168.1.0/24"]})
    finally:
        db.close()
    assert out == {"delivered": 1, "event": "scan_completed"}
    post.assert_called_once()
    assert post.call_args[0][0] == "https://api.telegram.org/botTESTTOKEN123/sendMessage"
    assert post.call_args[1]["json"]["chat_id"] == "555000111"


def test_dispatcher_skips_disabled_or_wrong_event_telegram_rows(client, auth_headers):
    _make_row(client, auth_headers, "telegram",
              config={"chat_id": "1"}, enabled=False)
    _make_row(client, auth_headers, "telegram", event="new_host",
              config={"chat_id": "1"})
    db = _db()
    try:
        with patch("httpx.post") as post:
            out = deliver_event_notifications(db, "scan_completed",
                                              {"targets": ["192.168.1.0/24"]})
    finally:
        db.close()
    assert out == {"delivered": 0, "event": "scan_completed"}
    post.assert_not_called()


def test_dispatcher_telegram_row_without_credentials_skips(client, auth_headers):
    # No system bot token set and no chat anywhere: nothing to send to.
    _make_row(client, auth_headers, "telegram", config={})
    db = _db()
    try:
        with patch("httpx.post") as post:
            out = deliver_event_notifications(db, "scan_completed", {"targets": ["x"]})
    finally:
        db.close()
    assert out == {"delivered": 0, "event": "scan_completed"}
    post.assert_not_called()


def test_wrapper_event_reaches_both_telegram_and_email(client, auth_headers):
    """Full chain, both channels: the exact event the scan-completion
    wrapper emits is delivered by the dispatcher to a telegram row
    (Bot API POST) and an email row (mail sender) — proving neither
    channel has the dead-dispatch defect."""
    import worker.tasks as wt
    _set_system_bot_token(client, auth_headers)
    _make_row(client, auth_headers, "telegram", config={"chat_id": "-100123"})
    _make_row(client, auth_headers, "email", config={"recipients": "noc@example.com"})
    scan_id = _make_completed_scan_row()
    calls = []
    with (patch("scanner.nmap_runner.run_scan",
                return_value={"hosts": 2, "ports": 5, "new_hosts": 1}),
          patch.object(wt.send_notification, "delay",
                       side_effect=lambda *a, **k: calls.append((a[0], a[1])))):
        wt.run_scan.apply(args=[scan_id])
    assert len(calls) == 1 and calls[0][0] == "scan_completed", calls
    event, payload = calls[0]
    sent_mail = []

    def fake_sender(**kw):
        sent_mail.append(kw)
        return {"status": "sent", "to": kw["to"]}

    resp = MagicMock()
    resp.status_code = 200
    db = _db()
    try:
        with patch("httpx.post", return_value=resp) as post:
            out = deliver_event_notifications(db, event, payload, mail_sender=fake_sender)
    finally:
        db.close()
    assert out == {"delivered": 2, "event": "scan_completed"}, out
    post.assert_called_once()
    assert "sendMessage" in post.call_args[0][0]
    assert len(sent_mail) == 1 and sent_mail[0]["to"] == ["noc@example.com"]
    assert "192.168.1.0/24" in sent_mail[0]["body_text"]

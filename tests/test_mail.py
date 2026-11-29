"""Tests for settings-backed SMTP mail (backend/app/services/mail.py)
and the notification-event email delivery
(backend/app/services/notifications.py).

No real SMTP server or credential is used: smtplib is mocked for the
unit tests, and a tiny socket-level fake SMTP server (no TLS, no AUTH)
proves send_mail speaks real SMTP against a live socket. The fake
app-password values below are invented test strings, never real.
"""
import socketserver
import threading
from unittest.mock import MagicMock, patch

import pytest

from backend.app.config import get_settings
from backend.app.database import SessionLocal
from backend.app.models import Setting
from backend.app.services.mail import (
    SmtpConfig, SmtpNotConfigured, load_smtp_config, send_mail,
)
from backend.app.services.notifications import (
    build_event_email, deliver_event_notifications,
)


# --- Minimal fake SMTP server (plain TCP, no TLS/AUTH) ---------------------

class _FakeSmtpHandler(socketserver.StreamRequestHandler):
    def _send(self, data: bytes):
        self.wfile.write(data)
        self.wfile.flush()

    def handle(self):
        self._send(b"220 localhost fake smtp\r\n")
        buf = b""
        in_data = False
        while True:
            line = self.rfile.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            upper = cmd.upper()
            if in_data:
                if cmd == ".":
                    in_data = False
                    self.server.messages.append(bytes(buf))
                    buf = b""
                    self._send(b"250 OK queued\r\n")
                else:
                    buf += line
                continue
            if upper.startswith(("EHLO", "HELO")):
                self._send(b"250-localhost\r\n250 OK\r\n")
            elif upper.startswith("MAIL FROM"):
                self._send(b"250 OK\r\n")
            elif upper.startswith("RCPT TO"):
                self._send(b"250 OK\r\n")
            elif upper == "DATA":
                in_data = True
                self._send(b"354 Go ahead\r\n")
            elif upper == "QUIT":
                self._send(b"221 Bye\r\n")
                break
            else:
                self._send(b"250 OK\r\n")


@pytest.fixture()
def fake_smtp():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _FakeSmtpHandler)
    server.messages = []
    server.daemon_threads = True
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield server
    server.shutdown()
    server.server_close()


def _db():
    return SessionLocal()


def _put_smtp(client, auth_headers, **overrides):
    payload = {"smtp_provider": "custom", "smtp_host": "127.0.0.1",
               "smtp_port": "2525", "smtp_use_tls": "false",
               "smtp_user": "", "smtp_password": "", "smtp_from": "mosnic@example.com"}
    payload.update(overrides)
    r = client.put("/api/v1/settings", json=payload, headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()


def test_settings_override_env_and_empty_host_not_configured(client, auth_headers, monkeypatch):
    # Env fallback first: with no settings rows, env values win.
    monkeypatch.setenv("SMTP_HOST", "smtp.env.example")
    monkeypatch.setenv("SMTP_PORT", "2526")
    monkeypatch.setenv("SMTP_USER", "envuser@example.com")
    monkeypatch.setenv("SMTP_FROM", "env@example.com")
    get_settings.cache_clear()
    try:
        cfg = load_smtp_config(None)
        assert cfg.host == "smtp.env.example" and cfg.port == 2526
        assert cfg.user == "envuser@example.com" and cfg.from_addr == "env@example.com"
        # A stored settings row overrides the env value.
        _put_smtp(client, auth_headers, smtp_host="smtp.local.test", smtp_port="2525")
        db = _db()
        try:
            cfg = load_smtp_config(db)
        finally:
            db.close()
        assert cfg.host == "smtp.local.test" and cfg.port == 2525
        # An explicitly empty stored host means "not configured".
        _put_smtp(client, auth_headers, smtp_host="")
        db = _db()
        try:
            assert load_smtp_config(db).host == ""
            with pytest.raises(SmtpNotConfigured):
                send_mail(to="noc@example.com", subject="t", body_text="b", db=db)
        finally:
            db.close()
    finally:
        get_settings.cache_clear()


def test_smtp_password_masked_and_preserved(client, auth_headers):
    _put_smtp(client, auth_headers, smtp_password="app-pass-xyz-123")
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["smtp_password"] == "********"
    assert "app-pass-xyz-123" not in r.text
    db = _db()
    try:
        assert db.query(Setting).filter(Setting.key == "smtp_password").first().value == "app-pass-xyz-123"
    finally:
        db.close()
    # Sending the mask (or "") keeps the stored password.
    for keep in ("********", ""):
        r = client.put("/api/v1/settings", json={"smtp_password": keep}, headers=auth_headers)
        assert r.status_code == 200, r.text
        assert r.json()["smtp_password"] == "********"
        db = _db()
        try:
            assert db.query(Setting).filter(Setting.key == "smtp_password").first().value == "app-pass-xyz-123"
        finally:
            db.close()
    # A real new value overwrites it.
    client.put("/api/v1/settings", json={"smtp_password": "new-pass-456"}, headers=auth_headers)
    db = _db()
    try:
        assert db.query(Setting).filter(Setting.key == "smtp_password").first().value == "new-pass-456"
    finally:
        db.close()


def test_provider_preset_prefills_host_port_tls(client, auth_headers):
    r = client.put("/api/v1/settings", json={"smtp_provider": "gmail"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["smtp_provider"] == "gmail"
    assert r.json()["smtp_host"] == "smtp.gmail.com"
    assert r.json()["smtp_port"] == "587" and r.json()["smtp_use_tls"] == "true"
    r = client.put("/api/v1/settings", json={"smtp_provider": "yahoo"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["smtp_host"] == "smtp.mail.yahoo.com"
    # Bad provider / port / from are rejected, never stored.
    for bad in ({"smtp_provider": "outlook"}, {"smtp_port": 0},
                {"smtp_port": 70000}, {"smtp_from": "not-an-email"}):
        assert client.put("/api/v1/settings", json=bad, headers=auth_headers).status_code == 400


def test_provider_switch_keeps_stored_password(client, auth_headers):
    """Switching provider pre-fills host/port/TLS but must never wipe
    a password the user already entered (regression: the provider
    picker only changes the preset fields)."""
    _put_smtp(client, auth_headers, smtp_provider="yahoo",
              smtp_host="smtp.mail.yahoo.com",
              smtp_user="user@example.com",
              smtp_from="user@example.com",
              smtp_password="app-pass-keep-me-123")
    # Switch to Gmail sending ONLY the provider key (as the picker does
    # when the user has not typed a new password).
    r = client.put("/api/v1/settings", json={"smtp_provider": "gmail"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["smtp_host"] == "smtp.gmail.com"
    assert r.json()["smtp_port"] == "587" and r.json()["smtp_use_tls"] == "true"
    assert r.json()["smtp_password"] == "********"
    # User/from are NOT reset by the switch (user edits them if needed).
    assert r.json()["smtp_user"] == "user@example.com"
    db = _db()
    try:
        stored = db.query(Setting).filter(Setting.key == "smtp_password").first().value
    finally:
        db.close()
    assert stored == "app-pass-keep-me-123"
    # And back to Yahoo: still the same stored password.
    r = client.put("/api/v1/settings", json={"smtp_provider": "yahoo"}, headers=auth_headers)
    assert r.json()["smtp_host"] == "smtp.mail.yahoo.com"
    db = _db()
    try:
        stored = db.query(Setting).filter(Setting.key == "smtp_password").first().value
    finally:
        db.close()
    assert stored == "app-pass-keep-me-123"


def test_settings_round_trip_all_smtp_keys(client, auth_headers):
    """Write every SMTP key, read it back: persistence round-trip."""
    sent = {"smtp_provider": "custom", "smtp_host": "mail.example.com",
            "smtp_port": "2525", "smtp_use_tls": "false",
            "smtp_user": "sender@example.com", "smtp_from": "sender@example.com"}
    r = client.put("/api/v1/settings", json=sent, headers=auth_headers)
    assert r.status_code == 200, r.text
    got = client.get("/api/v1/settings", headers=auth_headers).json()
    for k, v in sent.items():
        assert got[k] == v, (k, got[k])
    assert got["smtp_password"] == ""  # nothing stored yet


def test_test_email_endpoint_unresolvable_host_returns_real_error(client, auth_headers):
    """A placeholder/unresolvable host must surface the real error as
    a 502 — never a silent success, never a misleading 400."""
    import socket
    _put_smtp(client, auth_headers, smtp_host="smtp.invalid.example")
    with patch("smtplib.SMTP", side_effect=socket.gaierror("Name or service not known")):
        r = client.post("/api/v1/notifications/test",
                        json={"channel": "email", "config": {"to": "noc@example.com"}},
                        headers=auth_headers)
    assert r.status_code == 502, r.text
    assert "Email test failed" in r.text and "Name or service not known" in r.text


def test_worker_scan_completed_hook_dispatches_with_string_id(client, auth_headers):
    """Regression test (found in Pass 2, not Pass 1): _notify_scan_completed
    queried Scan.id with a plain str scan_id, which raises StatementError
    ("'str' object has no attribute 'hex'") on SQLite — UUID(as_uuid=True)
    columns need a uuid.UUID object to bind. The hook must convert the id
    before querying, so scan_completed + vulnerability_found actually fire."""
    import worker.tasks as wt
    from backend.app.models import Scan, ScanStatus, VulnerabilityFinding
    db = _db()
    try:
        scan = Scan(scan_type="standard", targets=["192.168.1.0/24"],
                    status=ScanStatus.COMPLETED, hosts_discovered=1, ports_found=2)
        db.add(scan)
        db.flush()
        db.add(VulnerabilityFinding(scan_id=scan.id, host="192.168.1.10", port=22,
                                    template_id="ssh/test", name="SSH test",
                                    severity="high"))
        db.commit()
        scan_id = str(scan.id)
    finally:
        db.close()
    calls = []
    with patch.object(wt.send_notification, "delay",
                      side_effect=lambda *a, **k: calls.append(a[0])):
        wt._notify_scan_completed(scan_id, {"hosts": 1, "ports": 2})
    assert "scan_completed" in calls, calls
    assert "vulnerability_found" in calls, calls


def test_worker_scheduled_scan_failed_helper_marks_schedule(client, auth_headers):
    import worker.tasks as wt
    from backend.app.models import Scan, ScanStatus, ScheduledScan
    db = _db()
    try:
        sched = ScheduledScan(name="nightly", targets=["192.168.1.0/24"],
                              schedule_type="interval", interval_minutes=60,
                              enabled=True, last_status="queued")
        db.add(sched)
        scan = Scan(scan_type="standard", targets=["192.168.1.0/24"],
                    status=ScanStatus.FAILED, error="nmap boom")
        db.add(scan)
        db.commit()
        sched_id = sched.id
    finally:
        db.close()
    calls = []
    db = _db()
    try:
        scan = db.query(Scan).filter(Scan.status == ScanStatus.FAILED).first()
        with patch.object(wt.send_notification, "delay",
                          side_effect=lambda *a, **k: calls.append((a[0], a[1]))):
            wt._notify_scheduled_scan_failed(db, scan, "nmap boom")
        sched = db.query(ScheduledScan).filter(ScheduledScan.id == sched_id).first()
        assert sched.last_status == "failed"
    finally:
        db.close()
    assert calls and calls[0][0] == "scheduled_scan_failed"
    assert calls[0][1]["schedule_name"] == "nightly"
    assert "nmap boom" in calls[0][1]["error"]


def test_yahoo_is_default_provider(client, auth_headers):
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["smtp_provider"] == "yahoo"
    assert r.json()["smtp_host"] == "smtp.mail.yahoo.com"
    assert r.json()["smtp_from"] == ""


def test_send_mail_mock_smtp_uses_tls_and_login_and_never_logs_password(caplog):
    cfg = SmtpConfig(provider="custom", host="smtp.test.invalid", port=2525,
                     use_tls=True, user="u@test", password="secret-pass-123",
                     from_addr="from@test")
    mock_smtp = MagicMock()
    mock_smtp.__enter__.return_value = mock_smtp
    with caplog.at_level("INFO", logger="mosnic.mail"):
        with patch("smtplib.SMTP", return_value=mock_smtp) as smtp_cls:
            out = send_mail(to="noc@example.com", subject="Hello",
                            body_text="plain body", smtp_config=cfg)
    assert out == {"status": "sent", "to": ["noc@example.com"]}
    smtp_cls.assert_called_once_with("smtp.test.invalid", 2525, timeout=15)
    mock_smtp.starttls.assert_called_once()
    mock_smtp.login.assert_called_once_with("u@test", "secret-pass-123")
    sent = mock_smtp.send_message.call_args[0][0]
    assert sent["Subject"] == "Hello" and sent["From"] == "from@test"
    assert sent["To"] == "noc@example.com"
    assert "plain body" in sent.get_body(preferencelist=("plain",)).get_content()
    assert "secret-pass-123" not in caplog.text


def test_send_mail_mock_smtp_no_tls_no_login_when_anonymous():
    cfg = SmtpConfig(provider="custom", host="smtp.test.invalid", port=25,
                     use_tls=False, user="", password="", from_addr="from@test")
    mock_smtp = MagicMock()
    mock_smtp.__enter__.return_value = mock_smtp
    with patch("smtplib.SMTP", return_value=mock_smtp):
        send_mail(to="a@example.com, b@example.com", subject="t",
                  body_text="b", smtp_config=cfg)
    mock_smtp.starttls.assert_not_called()
    mock_smtp.login.assert_not_called()


def test_send_mail_unresolvable_host_surfaces_real_error():
    cfg = SmtpConfig(provider="custom", host="smtp.invalid.example", port=587,
                     use_tls=False, user="", password="", from_addr="from@test")
    with pytest.raises(Exception) as ei:
        send_mail(to="noc@example.com", subject="t", body_text="b", smtp_config=cfg)
    # A DNS/connect failure — never a fake success, and never a
    # "not configured" masking of the real problem.
    assert not isinstance(ei.value, SmtpNotConfigured)


def test_send_mail_against_real_local_smtp_server(client, auth_headers, fake_smtp):
    port = fake_smtp.server_address[1]
    _put_smtp(client, auth_headers, smtp_port=str(port))
    db = _db()
    try:
        out = send_mail(to="noc@example.com", subject="MosNIC test",
                        body_text="hello from the test server", db=db)
    finally:
        db.close()
    assert out["status"] == "sent"
    assert len(fake_smtp.messages) == 1
    raw = fake_smtp.messages[0].decode("utf-8", "replace")
    assert "MosNIC test" in raw and "hello from the test server" in raw
    assert "noc@example.com" in raw


def test_notifications_test_endpoint_uses_settings_mail(client, auth_headers, fake_smtp):
    port = fake_smtp.server_address[1]
    _put_smtp(client, auth_headers, smtp_port=str(port))
    r = client.post("/api/v1/notifications/test",
                    json={"channel": "email", "config": {"recipients": "noc@example.com"}},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "sent"
    assert len(fake_smtp.messages) == 1
    # No recipient: honest 400.
    r = client.post("/api/v1/notifications/test",
                    json={"channel": "email", "config": {}}, headers=auth_headers)
    assert r.status_code == 400
    # Yahoo provider with no app password: honest 400, never an attempt.
    _put_smtp(client, auth_headers, smtp_provider="yahoo",
              smtp_host="smtp.mail.yahoo.com", smtp_user="user@example.com",
              smtp_password="")
    r = client.post("/api/v1/notifications/test",
                    json={"channel": "email", "config": {"to": "noc@example.com"}},
                    headers=auth_headers)
    assert r.status_code == 400 and "SMTP" in r.text, r.text


def _make_email_row(client, auth_headers, event="scan_completed", config=None, enabled=True):
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "email", "event_type": event,
                          "config": config if config is not None else {"recipients": "noc@example.com"},
                          "enabled": enabled}, headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()


def test_scan_completed_hook_fires_email_sender_when_row_enabled(client, auth_headers):
    _make_email_row(client, auth_headers)
    _make_email_row(client, auth_headers, config={})  # no recipient: skipped
    _make_email_row(client, auth_headers, config={"to": "off@example.com"}, enabled=False)
    sent = []

    def fake_sender(**kwargs):
        sent.append(kwargs)
        return {"status": "sent", "to": kwargs["to"]}

    db = _db()
    try:
        out = deliver_event_notifications(
            db, "scan_completed",
            {"targets": ["192.168.1.0/24"], "hosts": 2, "ports": 5,
             "scan_url": "/scans/abc"}, mail_sender=fake_sender)
    finally:
        db.close()
    assert out == {"delivered": 1, "event": "scan_completed"}
    assert len(sent) == 1
    call = sent[0]
    assert call["to"] == ["noc@example.com"]
    assert "192.168.1.0/24" in call["subject"] or "192.168.1.0/24" in call["body_text"]
    assert "2" in call["body_text"] and "5" in call["body_text"]


def test_email_delivery_failure_never_fails_the_event(client, auth_headers):
    _make_email_row(client, auth_headers)

    def failing_sender(**kwargs):
        raise SmtpNotConfigured("SMTP is not configured")

    db = _db()
    try:
        # Must not raise: a mail failure never fails the scan itself.
        out = deliver_event_notifications(
            db, "scan_completed", {"targets": ["192.168.1.0/24"]},
            mail_sender=failing_sender)
    finally:
        db.close()
    assert out == {"delivered": 0, "event": "scan_completed"}


def test_vulnerability_found_email_copy():
    subject, body = build_event_email("vulnerability_found", {
        "name": "Exposed admin panel", "severity": "critical",
        "host": "192.168.1.10", "port": 8080,
        "template_id": "http/exposed-panels/admin", "reference": "CVE-2024-1234",
        "description": "Admin panel reachable without auth.",
        "scan_url": "/scans/abc"})
    assert "critical" in subject and "Exposed admin panel" in subject
    assert "192.168.1.10" in body and "8080" in body
    assert "CVE-2024-1234" in body and "http/exposed-panels/admin" in body


def test_scheduled_scan_failed_email_copy():
    subject, body = build_event_email("scheduled_scan_failed", {
        "schedule_name": "nightly", "targets": ["192.168.1.0/24"],
        "error": "could not enqueue scan: boom"})
    assert "nightly" in subject
    assert "192.168.1.0/24" in body and "boom" in body

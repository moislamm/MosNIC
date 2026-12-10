"""Syslog / SIEM streaming (1.12.0, Alembic 0032).

Formatters are tested against the brief §2.1 examples verbatim;
the sender against loopback sockets (UDP datagram, TCP octet
counting, TLS with a generated self-signed CA); dispatch against a
mocked Celery broker; the API through the TestClient; the
migration up/down on a scratch SQLite DB. Live verification
against a real SIEM is out of scope here (no SIEM was supplied) —
the live pass uses a local listener on the MosNIC host instead.
"""
import json
import re
import socket
import ssl
import threading
import uuid
from pathlib import Path
from datetime import datetime, timezone

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    AuditLog, Role, Setting, SyslogDelivery, SyslogDestination, User,
)
from backend.app.services.syslog import (
    audit_category, build_event, format_3164, format_5424, format_cef,
    format_json, load_syslog_settings, scrub_message, syslog_severity,
)

# The brief §2.1 example event: scan_completed, 12 hosts, 34 ports,
# 2 new hosts, 61 s, user admin, hostname mosnic, version 1.12.0,
# 2026-11-29T19:45:00.123Z, facility local0 (16), severity info (6)
# -> priority 134.
EXAMPLE_TS = datetime(2026, 11, 29, 19, 45, 0, 123000, tzinfo=timezone.utc)
EXAMPLE_PAYLOAD = {
    "scan_id": "a1b2c3d4", "targets": ["192.168.1.0/24"],
    "hosts": 12, "ports": 34, "new_hosts": 2, "duration_s": 61,
    "user": "admin", "outcome": "success",
}


def _example_event():
    return build_event("scan_completed", EXAMPLE_PAYLOAD,
                       hostname="mosnic", version="1.12.0",
                       timestamp=EXAMPLE_TS)


# ------------------------------------------------------------------
# Formatters — brief §2.1 examples verbatim
# ------------------------------------------------------------------

def test_3164_matches_brief_example():
    out = format_3164(_example_event(), 16).decode()
    assert out == ("<134>Nov 29 19:45:00 mosnic MosNIC: scan_completed "
                   "scan=a1b2c3d4 targets=192.168.1.0/24 hosts=12 "
                   "ports=34 new_hosts=2 duration_s=61 user=admin "
                   "outcome=success")
    assert len(out.encode()) <= 1024


def test_5424_with_pen_matches_brief_example():
    out = format_5424(_example_event(), 16, pen="32473").decode()
    assert out == (
        "<134>1 2026-11-29T19:45:00.123Z mosnic MosNIC - scan_completed "
        "[mosnic@32473 event=\"scan_completed\" category=\"event\" "
        "severity=\"info\" user=\"admin\" scan_id=\"a1b2c3d4\" "
        "targets=\"192.168.1.0/24\" hosts=\"12\" ports=\"34\" "
        "new_hosts=\"2\" duration_s=\"61\" outcome=\"success\" "
        "version=\"1.12.0\"] Scan completed: 12 hosts, 34 open ports")


def test_5424_without_pen_is_json_msg():
    out = format_5424(_example_event(), 16).decode()
    m = re.fullmatch(
        r"<134>1 2026-11-29T19:45:00\.123Z mosnic MosNIC - scan_completed - (\{.*\})",
        out)
    assert m, out
    data = json.loads(m.group(1))
    assert data == {
        "event": "scan_completed", "category": "event",
        "severity": "info", "user": "admin", "scan_id": "a1b2c3d4",
        "targets": ["192.168.1.0/24"], "hosts": 12, "ports": 34,
        "new_hosts": 2, "duration_s": 61, "outcome": "success",
        "version": "1.12.0",
        "message": "Scan completed: 12 hosts, 34 open ports",
    }


def test_json_format_matches_brief_example():
    out = format_json(_example_event(), 16).decode()
    assert out.startswith(
        "<134>1 2026-11-29T19:45:00.123Z mosnic MosNIC - scan_completed - ")
    data = json.loads(out.split(" - ", 2)[2])
    assert data["event"] == "scan_completed"
    assert data["severity"] == "info"
    assert data["hosts"] == 12 and data["ports"] == 34


def test_cef_matches_brief_example():
    out = format_cef(_example_event(), 16).decode()
    assert out == (
        "<134>1 2026-11-29T19:45:00.123Z mosnic MosNIC - scan_completed - "
        "CEF:0|MosNIC|MosNIC|1.12.0|scan_completed|"
        "Scan completed: 12 hosts, 34 open ports|1|"
        "src=192.168.1.0/24 duser=admin "
        "msg=Scan completed: 12 hosts, 34 open ports cnt=12 "
        "cn1=34 cn1Label=Open ports cs1=a1b2c3d4 cs1Label=Scan ID "
        "outcome=success")


def test_3164_truncates_to_1024_bytes():
    ev = build_event("scan_completed", {
        **EXAMPLE_PAYLOAD,
        "targets": ["192.168.1.0/24"] * 200,
        "error": "x" * 3000,
    }, hostname="mosnic", version="1.12.0", timestamp=EXAMPLE_TS)
    out = format_3164(ev, 16)
    assert len(out) <= 1024
    assert out.decode(errors="replace").endswith("[truncated]")
    # The event token and the header survive truncation.
    assert out.decode(errors="replace").startswith(
        "<134>Nov 29 19:45:00 mosnic MosNIC: scan_completed")


def test_5424_caps_at_8k():
    ev = build_event("vulnerability_found", {
        "scan_id": "a1b2c3d4", "host": "192.168.1.10", "port": 443,
        "name": "big finding", "severity": "critical",
        "template_id": "t", "description": "y" * 20000,
    }, hostname="mosnic", version="1.12.0", timestamp=EXAMPLE_TS)
    out = format_5424(ev, 16)
    assert len(out) <= 8192


# ------------------------------------------------------------------
# Severity + category mapping (brief §2.4 / §1.2)
# ------------------------------------------------------------------

@pytest.mark.parametrize("event,payload,audit_sev,want", [
    ("vulnerability_found", {"severity": "critical"}, None, (2, 10)),
    ("vulnerability_found", {"severity": "high"}, None, (3, 8)),
    ("vulnerability_found", {"severity": "low"}, None, (6, 1)),
    ("critical_finding", {}, None, (2, 10)),
    ("pentest_finding", {"severity": "critical"}, None, (2, 10)),
    ("pentest_finding", {"severity": "medium"}, None, (4, 5)),
    ("scan_failed", {}, None, (3, 8)),
    ("scheduled_scan_failed", {}, None, (3, 8)),
    ("engine_run_failed", {}, None, (3, 8)),
    ("rogue_device", {}, None, (4, 5)),
    ("login_failed", {}, None, (4, 5)),
    ("login_locked", {}, None, (3, 8)),
    ("scan_completed", {}, None, (6, 1)),
    ("engine_run_completed", {}, None, (6, 1)),
    ("login", {}, None, (6, 1)),
    ("settings_updated", {}, "info", (6, 1)),
    ("settings_updated", {}, "error", (3, 8)),
    ("settings_updated", {}, "warning", (4, 5)),
    ("scans_bulk_deleted", {}, "info", (4, 5)),
    ("unknown_event", {}, None, (6, 1)),
])
def test_severity_mapping(event, payload, audit_sev, want):
    assert syslog_severity(event, payload, audit_sev) == want


@pytest.mark.parametrize("action,want", [
    ("login", "auth"), ("login_failed", "auth"),
    ("login_totp_failed", "auth"), ("logout", "auth"),
    ("change_password", "auth"), ("totp_enabled", "auth"),
    ("settings_updated", "config"), ("branding_updated", "config"),
    ("webhook_created", "config"), ("syslog_created", "config"),
    ("scan_created", "scans"), ("scan_deleted", "scans"),
    ("scans_bulk_deleted", "scans"), ("scans_purged", "scans"),
    ("device_trusted", "inventory"), ("devices_purged", "inventory"),
    ("report_deleted", "inventory"), ("user_created", "users"),
    ("role_deleted", "users"), ("api_key_created", "users"),
    ("upgrade_succeeded", "system"), ("snapshot_created", "system"),
    ("logs_purged", "system"), ("setup_completed", "system"),
    ("something_entirely_new", "system"),
])
def test_audit_category(action, want):
    assert audit_category(action) == want


# ------------------------------------------------------------------
# Scrubber (brief §6)
# ------------------------------------------------------------------

def test_scrubber_shapes():
    text = ("token abcdefghijklmnopqrstuvwxyz0123456789 and "
            "bot123456:AAEabcdefghijklmnopqrstuvwxyz0123456789 and "
            "password=hunter2 and Bearer abcdefghijklmnopqrstuvwxyz.0123456789")
    out = scrub_message(text)
    assert "hunter2" not in out
    assert "bot123456:" not in out
    assert "Bearer abcdefghijklmnopqrstuvwxyz" not in out
    assert out.count("[redacted]") >= 3


def test_scrubber_json_form_keeps_json_valid():
    text = '{"event": "x", "password": "hunter2-secret", "name": "ok"}'
    out = scrub_message(text)
    assert "hunter2-secret" not in out
    data = json.loads(out)
    assert data["password"] == "[redacted]"
    assert data["name"] == "ok"


def test_scrubber_literal_values():
    out = scrub_message("the token is s3cr3t-value-1234 here",
                        ["s3cr3t-value-1234"])
    assert "s3cr3t-value-1234" not in out
    assert "[redacted]" in out
    # Short values (< 8 chars) are NOT replaced literally — replacing
    # e.g. "public" would mangle ordinary words.
    out2 = scrub_message("the public community", ["public"])
    assert out2 == "the public community"


def test_scrubber_never_raises():
    assert scrub_message(None) == "None"


# ------------------------------------------------------------------
# Sender — loopback sockets (brief §3.1)
# ------------------------------------------------------------------

class _Dest:
    def __init__(self, host="127.0.0.1", port=514, protocol="udp",
                 fmt="rfc5424", facility=16, tls_verify="verify",
                 tls_ca_cert=None, name="test"):
        self.host = host
        self.port = port
        self.protocol = protocol
        self.format = fmt
        self.facility = facility
        self.tls_verify = tls_verify
        self.tls_ca_cert = tls_ca_cert
        self.name = name


def _free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _free_tcp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_udp_send_arrives_as_one_datagram(monkeypatch):
    """UDP is blocked on this VM (EPERM even on loopback — the same
    reason 1.10.7 stub-verified SNMP at MIB level), so the datagram
    path is proven here with a fake socket and for real against the
    loopback listener on the MosNIC host in live verification."""
    from backend.app.services.syslog import send_bytes
    sent: list[tuple[bytes, tuple]] = []

    class _FakeSocket:
        def __init__(self, *a, **kw):
            pass

        def settimeout(self, *a, **kw):
            pass

        def sendto(self, data, addr):
            sent.append((data, addr))
            return len(data)

        def close(self):
            pass

    monkeypatch.setattr(socket, "socket", _FakeSocket)
    monkeypatch.setattr(socket, "getaddrinfo",
                        lambda *a, **kw: [(socket.AF_INET, socket.SOCK_DGRAM,
                                            0, "", ("127.0.0.1", 514))])
    ok, error = send_bytes(_Dest(port=514, protocol="udp"), b"<134>test udp")
    assert ok, error
    assert sent == [(b"<134>test udp", ("127.0.0.1", 514))]


def test_tcp_send_uses_octet_counting():
    from backend.app.services.syslog import send_bytes
    port = _free_tcp_port()
    received: list[bytes] = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(1)

    def _accept():
        conn, _ = server.accept()
        buf = b""
        conn.settimeout(5)
        try:
            while True:
                chunk = conn.recv(65535)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        received.append(buf)
        conn.close()
        server.close()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    ok, error = send_bytes(_Dest(port=port, protocol="tcp"), b"<134>test tcp")
    assert ok, error
    t.join(timeout=6)
    # RFC 6587 octet counting: "<len> <message>", no trailing newline.
    assert received and received[0] == b"13 <134>test tcp"


def test_tcp_unreachable_is_a_clean_failure():
    from backend.app.services.syslog import send_bytes
    ok, error = send_bytes(_Dest(port=1, protocol="tcp"), b"<134>x")
    assert not ok
    assert error


def _make_self_signed_cert(tmp_path, suffix=""):
    """A self-signed cert (CN=localhost, SAN localhost + 127.0.0.1)
    used as both the server cert and the CA for verify_custom_ca.
    `suffix` keeps two certs in one tmp dir from overwriting each
    other (the verify-failure test needs two distinct certs)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime(2036, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
            ]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()).decode()
    cert_path = tmp_path / f"cert{suffix}.pem"
    key_path = tmp_path / f"key{suffix}.pem"
    cert_path.write_text(cert_pem)
    key_path.write_text(key_pem)
    return str(cert_path), str(key_path), cert_pem


def _tls_server(cert_path, key_path, received, ready):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    ready.append(port)
    server.listen(1)
    server.settimeout(10)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    conn, _ = server.accept()
    try:
        wrapped = ctx.wrap_socket(conn, server_side=True)
        buf = b""
        wrapped.settimeout(5)
        try:
            while True:
                chunk = wrapped.recv(65535)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        received.append(buf)
        wrapped.close()
    finally:
        server.close()


def test_tls_verify_custom_ca_delivers(tmp_path):
    from backend.app.services.syslog import send_bytes
    cert_path, key_path, cert_pem = _make_self_signed_cert(tmp_path)
    received: list[bytes] = []
    ready: list[int] = []
    t = threading.Thread(target=_tls_server,
                         args=(cert_path, key_path, received, ready),
                         daemon=True)
    t.start()
    for _ in range(50):
        if ready:
            break
        import time; time.sleep(0.1)
    assert ready, "TLS server did not start"
    ok, error = send_bytes(
        _Dest(port=ready[0], protocol="tls", tls_verify="verify_custom_ca",
              tls_ca_cert=cert_pem),
        b"<134>test tls")
    assert ok, error
    t.join(timeout=6)
    assert received and received[0] == b"13 <134>test tls"


def test_tls_verify_failure_is_distinct_and_never_downgrades(tmp_path):
    from backend.app.services.syslog import send_bytes
    cert_path, key_path, _cert_pem = _make_self_signed_cert(tmp_path)
    # A DIFFERENT self-signed cert as the "CA": verification must fail.
    _c2, _k2, wrong_pem = _make_self_signed_cert(tmp_path, suffix="-wrong")
    received: list[bytes] = []
    ready: list[int] = []
    t = threading.Thread(target=_tls_server,
                         args=(cert_path, key_path, received, ready),
                         daemon=True)
    t.start()
    for _ in range(50):
        if ready:
            break
        import time; time.sleep(0.1)
    assert ready, "TLS server did not start"
    ok, error = send_bytes(
        _Dest(port=ready[0], protocol="tls", tls_verify="verify_custom_ca",
              tls_ca_cert=wrong_pem),
        b"<134>test tls")
    assert not ok
    assert error and error.startswith("tls_verify_failed")
    # Nothing arrived in plaintext: the server got no application data.
    t.join(timeout=6)
    assert not received or not received[0]
    # Plain verify against a self-signed cert also fails (system CAs
    # do not trust it) — same distinct error, never a silent fallback.
    received2: list[bytes] = []
    ready2: list[int] = []
    t2 = threading.Thread(target=_tls_server,
                          args=(cert_path, key_path, received2, ready2),
                          daemon=True)
    t2.start()
    for _ in range(50):
        if ready2:
            break
        import time; time.sleep(0.1)
    ok2, error2 = send_bytes(_Dest(port=ready2[0], protocol="tls",
                                   tls_verify="verify"), b"<134>test tls")
    assert not ok2
    assert error2 and error2.startswith("tls_verify_failed")
    t2.join(timeout=6)


def test_tls_insecure_delivers_with_no_verification(tmp_path):
    from backend.app.services.syslog import send_bytes
    cert_path, key_path, _cert_pem = _make_self_signed_cert(tmp_path)
    received: list[bytes] = []
    ready: list[int] = []
    t = threading.Thread(target=_tls_server,
                         args=(cert_path, key_path, received, ready),
                         daemon=True)
    t.start()
    for _ in range(50):
        if ready:
            break
        import time; time.sleep(0.1)
    assert ready, "TLS server did not start"
    ok, error = send_bytes(
        _Dest(port=ready[0], protocol="tls", tls_verify="insecure"),
        b"<134>test tls")
    assert ok, error
    t.join(timeout=6)
    assert received and received[0] == b"13 <134>test tls"


# ------------------------------------------------------------------
# Dispatch — mocked Celery broker
# ------------------------------------------------------------------

def _enable_syslog(db, max_queued="10000", hostname="mosnic"):
    db.query(Setting).filter(
        Setting.key.in_(("syslog_enabled", "syslog_hostname",
                         "syslog_pen", "syslog_max_queued"))).delete(
        synchronize_session=False)
    db.add_all([
        Setting(key="syslog_enabled", value="true"),
        Setting(key="syslog_hostname", value=hostname),
        Setting(key="syslog_max_queued", value=max_queued),
    ])
    db.commit()


def _make_dest(db, name="Splunk lab", protocol="udp", fmt="rfc5424",
               channels=None, categories=None, enabled=True, port=514):
    row = SyslogDestination(
        name=name, host="127.0.0.1", port=port, protocol=protocol,
        format=fmt, facility=16, tls_verify="verify",
        channels=channels if channels is not None else ["events", "audit"],
        categories=categories if categories is not None else [],
        enabled=enabled)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


@pytest.fixture()
def mock_celery(monkeypatch):
    """Record celery_app.send_task calls instead of hitting Redis."""
    calls: list[dict] = []

    def _fake_send_task(self, name, args=None, kwargs=None, queue=None, **kw):
        calls.append({"name": name, "args": list(args or []), "queue": queue})
        return None

    import worker.celery_app as _celery_mod
    monkeypatch.setattr(_celery_mod.celery_app, "send_task",
                        _fake_send_task.__get__(_celery_mod.celery_app,
                                               type(_celery_mod.celery_app)))
    return calls


def test_dispatch_event_channel_enqueues_one_task_per_destination(db, mock_celery):
    from backend.app.services.syslog import dispatch_syslog
    s = SessionLocal()
    try:
        _enable_syslog(s)
        d1 = _make_dest(s, name="d1")
        _make_dest(s, name="d2-audit-only", channels=["audit"])
        _make_dest(s, name="d3-auth-only", categories=["auth"])
        _make_dest(s, name="d4-disabled", enabled=False)
        result = dispatch_syslog(s, "scan_completed", dict(EXAMPLE_PAYLOAD),
                                 channel="events")
    finally:
        s.close()
    # Only d1 matches (events channel, all categories, enabled).
    assert len(result["dispatched"]) == 1
    assert len(mock_celery) == 1
    call = mock_celery[0]
    assert call["name"] == "worker.celery_app.deliver_syslog"
    assert call["queue"] == "notifications"
    assert call["args"][0] == str(d1.id)
    assert call["args"][2] == "scan_completed"
    rows = SessionLocal().query(SyslogDelivery).all()
    assert len(rows) == 1
    assert rows[0].status == "queued"
    assert rows[0].destination_id == d1.id
    SessionLocal().close()


def test_dispatch_off_sends_nothing(db, mock_celery):
    from backend.app.services.syslog import dispatch_syslog
    s = SessionLocal()
    try:
        _make_dest(s)
        result = dispatch_syslog(s, "scan_completed", dict(EXAMPLE_PAYLOAD),
                                 channel="events")
    finally:
        s.close()
    assert result == {"dispatched": [], "event": "scan_completed"}
    assert mock_celery == []
    assert SessionLocal().query(SyslogDelivery).count() == 0
    SessionLocal().close()


def test_dispatch_queue_cap_drops_and_audits(db, mock_celery):
    from backend.app.services.syslog import dispatch_syslog
    s = SessionLocal()
    try:
        _enable_syslog(s, max_queued="2")
        dest = _make_dest(s)
        dest_id = dest.id
        for _ in range(2):
            s.add(SyslogDelivery(destination_id=dest.id, event="scan_completed",
                                 format="rfc5424", transport="udp",
                                 status="queued", attempts=0))
        s.commit()
        result = dispatch_syslog(s, "scan_completed", dict(EXAMPLE_PAYLOAD),
                                 channel="events")
    finally:
        s.close()
    # At the cap: dropped, no task, one overflow audit row.
    assert result == {"dispatched": [], "event": "scan_completed"}
    assert mock_celery == []
    s2 = SessionLocal()
    try:
        assert s2.query(SyslogDelivery).filter(
            SyslogDelivery.destination_id == dest_id).count() == 2
        overflow = s2.query(AuditLog).filter(
            AuditLog.action == "syslog_queue_overflow").all()
        assert len(overflow) == 1
        assert "2 messages already queued" in overflow[0].description
        # The overflow row itself did NOT fan out to syslog (no
        # recursion): still exactly 2 queued delivery rows.
        assert s2.query(SyslogDelivery).count() == 2
    finally:
        s2.close()


def test_audit_hook_streams_write_audit_rows(db, mock_celery):
    from backend.app.services.audit import write_audit
    s = SessionLocal()
    try:
        _enable_syslog(s)
        dest = _make_dest(s, channels=["audit"])
        dest_id = dest.id
        write_audit(s, action="login", component="auth",
                    description="User admin logged in", username="admin",
                    ip_address="192.168.1.5")
    finally:
        s.close()
    assert len(mock_celery) == 1
    call = mock_celery[0]
    assert call["args"][2] == "login"
    assert call["args"][4] == "audit"  # channel
    assert call["args"][5] == "auth"   # category
    s2 = SessionLocal()
    try:
        rows = s2.query(SyslogDelivery).filter(
            SyslogDelivery.destination_id == dest_id).all()
        assert len(rows) == 1
        assert rows[0].event == "login"
    finally:
        s2.close()


def test_event_fanout_via_notifications(db, mock_celery):
    from backend.app.services.notifications import deliver_event_notifications
    s = SessionLocal()
    try:
        _enable_syslog(s)
        _make_dest(s)
        result = deliver_event_notifications(s, "scan_failed", {
            "scan_id": str(uuid.uuid4()), "targets": ["192.168.1.10"],
            "error": "boom"})
    finally:
        s.close()
    assert result["event"] == "scan_failed"
    assert len(mock_celery) == 1
    assert mock_celery[0]["args"][2] == "scan_failed"


def test_no_secrets_in_any_format(db, mock_celery):
    """Populate every secret-bearing setting, then format an event
    whose description echoes them — nothing may survive."""
    from backend.app.services.syslog import deliver_to_destination
    _ = db  # schema comes from the conftest fixture; sessions are ours
    secrets = {
        "telegram_bot_token": "123456:AAEabcdefghijklmnopqrstuvwxyz0123456789",
        "smtp_password": "smtp-secret-value-1234",
        "radius_secret": "radius-secret-value-1234",
        "snmp_community": "community-secret-value-1234",
        "wmi_password": "wmi-secret-value-1234",
        "netbox_token": "netbox-secret-value-1234",
        "nvd_api_key": "nvd-secret-value-1234",
    }
    s = SessionLocal()
    try:
        for key, value in secrets.items():
            s.add(Setting(key=key, value=value))
        s.commit()
        from backend.app.services.syslog import load_secret_values
        loaded = load_secret_values(s)
        for value in secrets.values():
            assert value in loaded
        # An event whose description contains every secret verbatim.
        description = " ".join(secrets.values())
        for fmt in ("rfc3164", "rfc5424", "cef", "json"):
            from backend.app.services.syslog import format_message
            ev = build_event("scan_failed", {
                "scan_id": "a1b2c3d4", "targets": ["192.168.1.10"],
                "error": description}, hostname="mosnic", version="1.12.0")
            text = format_message(ev, fmt, 16).decode()
            scrubbed = scrub_message(text, loaded)
            for value in secrets.values():
                assert value not in scrubbed, fmt
    finally:
        s.close()


# ------------------------------------------------------------------
# API — CRUD, validation, RBAC, test endpoint, bulk delete
# Uses the conftest `client` / `auth_headers` (superadmin) fixtures;
# role users are created via POST /api/v1/users and logged in.
# ------------------------------------------------------------------

from backend.app.models import User  # noqa: E402


def _headers_for_role(client, auth_headers, role):
    username = f"syslog_{role}"
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _dest_body(**over):
    body = {
        "name": "Splunk lab", "host": "127.0.0.1", "port": 1514,
        "protocol": "udp", "format": "rfc5424", "facility": 16,
        "tls_verify": "verify", "channels": ["events", "audit"],
        "categories": [], "enabled": True,
    }
    body.update(over)
    return body


def test_api_create_and_list(client, auth_headers):
    resp = client.post("/api/v1/syslog/destinations", json=_dest_body(),
                       headers=auth_headers)
    assert resp.status_code in (200, 201), resp.text
    row = resp.json()
    assert row["name"] == "Splunk lab"
    assert row["host"] == "127.0.0.1"
    assert "tls_ca_cert" not in row or row.get("tls_ca_cert") is None
    resp = client.get("/api/v1/syslog/destinations", headers=auth_headers)
    assert resp.status_code == 200
    assert len(resp.json()) == 1
    # Status endpoint exists and reports the global flag.
    resp = client.get("/api/v1/syslog/status", headers=auth_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["enabled"] is False
    assert isinstance(body["destinations"], list)
    assert len(body["destinations"]) == 1
    assert body["destinations"][0]["name"] == "Splunk lab"


def test_api_create_rejects_bad_host(client, auth_headers):
    # A hostname that fails the shape check is refused for real.
    resp = client.post("/api/v1/syslog/destinations",
                       json=_dest_body(host="bad host!"),
                       headers=auth_headers)
    assert resp.status_code == 400
    # A well-shaped but unresolvable host is refused too. This VM's
    # DNS is a wildcard (it resolves .invalid to 198.18.103.84), so
    # the resolver is stubbed to raise for this one call; the real
    # DNS path is proven live on the MosNIC host.
    import socket as _socket
    from backend.app.api.v1 import syslog as _syslog_api
    real_getaddrinfo = _socket.getaddrinfo

    def _raise(*a, **kw):
        raise _socket.gaierror("Name or service not known")

    _syslog_api.socket.getaddrinfo = _raise
    try:
        resp = client.post(
            "/api/v1/syslog/destinations",
            json=_dest_body(host="definitely-not-a-host-xyz.invalid"),
            headers=auth_headers)
    finally:
        _syslog_api.socket.getaddrinfo = real_getaddrinfo
    assert resp.status_code == 400
    assert "resolve" in resp.json()["detail"].lower()


def test_api_create_rejects_bad_protocol_and_format(client, auth_headers):
    for body in (_dest_body(protocol="carrier-pigeon"),
                 _dest_body(format="leef"),
                 _dest_body(port=0),
                 _dest_body(facility=24),
                 _dest_body(tls_verify="maybe")):
        resp = client.post("/api/v1/syslog/destinations", json=body,
                           headers=auth_headers)
        assert resp.status_code in (400, 422), body


def test_api_rbac_junior_reads_but_cannot_write(client, auth_headers):
    junior = _headers_for_role(client, auth_headers, "junior")
    resp = client.get("/api/v1/syslog/destinations", headers=junior)
    assert resp.status_code == 200
    resp = client.post("/api/v1/syslog/destinations", json=_dest_body(),
                       headers=junior)
    assert resp.status_code == 403
    resp = client.get("/api/v1/syslog/status", headers=junior)
    assert resp.status_code == 200


def test_api_rbac_manager_can_write(client, auth_headers):
    mgr = _headers_for_role(client, auth_headers, "manager")
    resp = client.post("/api/v1/syslog/destinations", json=_dest_body(),
                       headers=mgr)
    assert resp.status_code in (200, 201), resp.text


def test_api_test_endpoint_requires_enabled_and_reaches_listener(client, auth_headers):
    # Listener on loopback TCP.
    port = _free_tcp_port()
    received: list[bytes] = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(1)

    def _accept():
        conn, _ = server.accept()
        buf = b""
        conn.settimeout(5)
        try:
            while True:
                chunk = conn.recv(65535)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        received.append(buf)
        conn.close()
        server.close()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    resp = client.post("/api/v1/syslog/destinations",
                       json=_dest_body(protocol="tcp", port=port),
                       headers=auth_headers)
    assert resp.status_code in (200, 201), resp.text
    dest_id = resp.json()["id"]
    # syslog_enabled is still false: the test must refuse (off means
    # nothing is sent — brief §7 safety rule).
    resp = client.post(f"/api/v1/syslog/destinations/{dest_id}/test",
                       headers=auth_headers)
    assert resp.status_code == 400
    assert "off" in resp.json()["detail"].lower()
    # Enable it, then the test event must arrive on the listener.
    s = SessionLocal()
    try:
        s.add(Setting(key="syslog_enabled", value="true"))
        s.commit()
    finally:
        s.close()
    resp = client.post(f"/api/v1/syslog/destinations/{dest_id}/test",
                       headers=auth_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["status"] == "sent"
    assert body["event"] == "syslog_test"
    t.join(timeout=6)
    assert received and b"syslog_test" in received[0]
    assert b"MosNIC syslog test event" in received[0]
    # The test delivery is recorded.
    resp = client.get(f"/api/v1/syslog/destinations/{dest_id}/deliveries",
                      headers=auth_headers)
    assert resp.status_code == 200
    rows = [r for r in resp.json() if r["event"] == "syslog_test"]
    assert len(rows) == 1
    assert rows[0]["status"] == "sent"
    # The endpoint's own audit row (syslog_tested) also fanned out to
    # the audit channel — that is the second delivery row, by design.


def test_api_test_endpoint_dead_listener_fails_cleanly(client, auth_headers):
    s = SessionLocal()
    try:
        s.add(Setting(key="syslog_enabled", value="true"))
        s.commit()
    finally:
        s.close()
    resp = client.post("/api/v1/syslog/destinations",
                       json=_dest_body(protocol="tcp", port=1),
                       headers=auth_headers)
    assert resp.status_code in (200, 201), resp.text
    dest_id = resp.json()["id"]
    resp = client.post(f"/api/v1/syslog/destinations/{dest_id}/test",
                       headers=auth_headers)
    assert resp.status_code == 502
    assert "failed" in resp.json()["detail"].lower()


def test_api_bulk_delete_superadmin_only(client, auth_headers):
    ids = []
    for name in ("a", "b"):
        resp = client.post("/api/v1/syslog/destinations",
                           json=_dest_body(name=name), headers=auth_headers)
        assert resp.status_code in (200, 201), resp.text
        ids.append(resp.json()["id"])
    # Manager (not superadmin) is refused.
    mgr = _headers_for_role(client, auth_headers, "manager")
    resp = client.post("/api/v1/syslog/destinations/bulk-delete",
                       json={"ids": ids}, headers=mgr)
    assert resp.status_code == 403
    # Superadmin deletes both; deliveries history survives.
    resp = client.post("/api/v1/syslog/destinations/bulk-delete",
                       json={"ids": ids}, headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json()["deleted"] == 2
    resp = client.get("/api/v1/syslog/destinations", headers=auth_headers)
    assert resp.json() == []


def test_api_ca_bundle_masked_on_read(client, auth_headers):
    resp = client.post(
        "/api/v1/syslog/destinations",
        json=_dest_body(protocol="tls", tls_verify="verify_custom_ca",
                        tls_ca_cert="-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"),
        headers=auth_headers)
    assert resp.status_code in (200, 201), resp.text
    row = resp.json()
    assert row.get("has_ca_cert") is True
    assert "abc" not in json.dumps(row)
    dest_id = row["id"]
    # Updating with the masked sentinel does not clear the CA.
    resp = client.put(f"/api/v1/syslog/destinations/{dest_id}",
                      json=_dest_body(protocol="tls",
                                      tls_verify="verify_custom_ca",
                                      name="Splunk lab 2",
                                      tls_ca_cert="********"),
                      headers=auth_headers)
    assert resp.status_code == 200
    assert resp.json().get("has_ca_cert") is True


# ------------------------------------------------------------------
# Settings round-trip + RBAC catalogue
# ------------------------------------------------------------------

def test_settings_syslog_keys_round_trip(client, auth_headers):
    s = SessionLocal()
    try:
        s.add_all([
            Setting(key="syslog_enabled", value="true"),
            Setting(key="syslog_hostname", value="mosnic-lab"),
            Setting(key="syslog_pen", value="32473"),
            Setting(key="syslog_max_queued", value="2500"),
        ])
        s.commit()
    finally:
        s.close()
    resp = client.get("/api/v1/settings", headers=auth_headers)
    assert resp.status_code == 200, resp.text
    effective = resp.json()
    assert effective["syslog_enabled"] == "true"
    assert effective["syslog_hostname"] == "mosnic-lab"
    assert effective["syslog_pen"] == "32473"
    assert effective["syslog_max_queued"] == "2500"


def test_settings_validation_rejects_bad_values(db):
    from backend.app.api.v1.settings import DEFAULT_SETTINGS, _validate
    for key, value in (("syslog_hostname", "bad host!"),
                       ("syslog_pen", "abc"),
                       ("syslog_pen", "32473x"),
                       ("syslog_max_queued", "0"),
                       ("syslog_max_queued", "-5"),
                       ("syslog_max_queued", "ten")):
        with pytest.raises(Exception):
            _validate(key, value, DEFAULT_SETTINGS)
    # Valid values pass.
    _validate("syslog_hostname", "mosnic-lab-1", DEFAULT_SETTINGS)
    _validate("syslog_pen", "32473", DEFAULT_SETTINGS)
    _validate("syslog_max_queued", "10000", DEFAULT_SETTINGS)


def test_rbac_catalogue_has_syslog_group_and_137_keys(db):
    from backend.app.permissions import (
        ALL_PERMISSIONS, BASE_ROLES, PERMISSION_GROUPS)
    # 209 = 106 at 1.13.1 + 21 (Prowler/massdns/subfinder, 1.14.0)
    # + 1 inventory.customise (1.17.12) + 9 syslog ingest (1.18.0)
    # + 56 Deep Discovery (1.27.0) + 7 ssh (1.28.0)
    # + 1 patch.view (1.28.0, parallel matching-engine build)
    # + 8 config drift (1.29.0) + 1 updates.manage (1.30.0)
    # + 2 traffic (1.30.5) + 7 Master Scan (1.30.11: masterscan.view
    # granted + 6 new keys, 212 -> 219).
    # 38 groups = 34 at 1.27.0 + the 1.28.0 "Deep Discovery — SSH"
    # group + the 1.29.0 "Config drift" group + the 1.30.0 "Updates"
    # and "Master Scan" groups.
    assert len(ALL_PERMISSIONS) == 263, len(ALL_PERMISSIONS)
    assert len(PERMISSION_GROUPS) == 45  # + BloodHound (1.33.0) + RADIUS server (1.37.0) + TACACS+ server (1.38.0)
    syslog_groups = [g for g in PERMISSION_GROUPS
                     if g["group"] == "SIEM / syslog"]
    assert len(syslog_groups) == 1
    keys = sorted(p["key"] for p in syslog_groups[0]["permissions"])
    assert keys == ["syslog.manage", "syslog.view"]
    assert "syslog.view" in BASE_ROLES["junior"]["permissions"]
    assert "syslog.manage" not in BASE_ROLES["junior"]["permissions"]
    assert "syslog.manage" in BASE_ROLES["senior"]["permissions"]
    assert "syslog.manage" in BASE_ROLES["manager"]["permissions"]
    assert "syslog.manage" in BASE_ROLES["superadmin"]["permissions"]


# ------------------------------------------------------------------
# Migration 0032 up/down on a scratch SQLite DB
# ------------------------------------------------------------------

def test_migration_0032_up_down(tmp_path):
    """Run the 0032 module directly (the test_migrations_downgrade.py
    pattern): a whole-chain upgrade on SQLite fails at 0017's
    drop_constraint — a pre-existing SQLite limitation, not a 0032
    problem. The schema is every table except the two syslog ones,
    plus seeded built-in roles for the backfill."""
    import importlib.util
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import create_engine, inspect, text
    from backend.app.database import Base
    from backend.app.models import Role

    root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "mig_0032", root / "backend" / "alembic" / "versions"
        / "0032_syslog_siem_1_12.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0032"
    assert mod.down_revision == "0031"

    engine = create_engine("sqlite://")
    tables = [t for t in Base.metadata.tables.values()
              if t.name not in ("syslog_destinations", "syslog_deliveries")]
    Base.metadata.create_all(engine, tables=tables)
    s = SessionLocal(bind=engine) if False else None
    from backend.app.database import SessionLocal as _SL
    session = _SL(bind=engine)
    try:
        for name, perms in (("junior", ["dashboard.view"]),
                            ("senior", ["dashboard.view", "scans.delete"]),
                            ("manager", ["dashboard.view"]),
                            ("superadmin", ["dashboard.view"]),
                            ("custom-ops", ["dashboard.view"])):
            # permissions is a JSON column — pass the list, not a
            # dumped string (a dumped string double-encodes and the
            # migration's list(perms) would shred it into characters).
            session.add(Role(name=name, permissions=perms))
        session.commit()
    finally:
        session.close()

    def _run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    _run("upgrade")
    assert "syslog_destinations" in inspect(engine).get_table_names()
    assert "syslog_deliveries" in inspect(engine).get_table_names()
    cols = {c["name"] for c in inspect(engine).get_columns("syslog_destinations")}
    assert {"name", "host", "port", "protocol", "format", "facility",
            "tls_verify", "channels", "categories", "enabled"} <= cols
    dcols = {c["name"] for c in inspect(engine).get_columns("syslog_deliveries")}
    assert {"destination_id", "event", "format", "transport",
            "status", "attempts", "error"} <= dcols
    # RBAC backfill: built-in roles gained the keys, custom untouched.
    # (The permissions column re-serialises, so parse until a list.)
    def _perms(v):
        while isinstance(v, str):
            v = json.loads(v)
        return v
    with engine.connect() as conn:
        roles = {r[0]: _perms(r[1]) for r in conn.execute(
            text("SELECT name, permissions FROM roles"))}
    assert "syslog.view" in roles["junior"]
    assert "syslog.manage" not in roles["junior"]
    assert roles["senior"] == ["dashboard.view", "scans.delete",
                               "syslog.view", "syslog.manage"]
    assert roles["custom-ops"] == ["dashboard.view"]
    # Re-running upgrade must be idempotent-safe to call downgrade
    # first: downgrade drops the tables and strips the keys.
    _run("downgrade")
    assert "syslog_destinations" not in inspect(engine).get_table_names()
    assert "syslog_deliveries" not in inspect(engine).get_table_names()
    with engine.connect() as conn:
        roles = {r[0]: _perms(r[1]) for r in conn.execute(
            text("SELECT name, permissions FROM roles"))}
    assert "syslog.view" not in roles["junior"]
    assert "syslog.manage" not in roles["senior"]
    # And upgrade again after downgrade — the chain is re-runnable.
    _run("upgrade")
    assert "syslog_destinations" in inspect(engine).get_table_names()


# ------------------------------------------------------------------
# Producers — scan_failed, engine_run, pentest_finding
# ------------------------------------------------------------------

def test_scan_failed_producer_dispatches(db, mock_celery):
    """The run_scan failure path (worker/tasks.py) must emit
    scan_failed — previously there was email copy but no producer."""
    import inspect
    from worker import tasks as _tasks
    src = inspect.getsource(_tasks.run_scan)
    assert "scan_failed" in src
    assert "send_notification.delay" in src
    # And the notifications fan-out actually reaches syslog.
    s = SessionLocal()
    try:
        _enable_syslog(s)
        _make_dest(s)
        from backend.app.services.notifications import deliver_event_notifications
        deliver_event_notifications(s, "scan_failed", {
            "scan_id": str(uuid.uuid4()), "targets": ["192.168.1.10"],
            "error": "nmap timed out"})
    finally:
        s.close()
    assert len(mock_celery) == 1
    assert mock_celery[0]["args"][2] == "scan_failed"


def test_engine_run_producer_wired(db, mock_celery):
    import inspect
    from worker import tasks as _tasks
    src_run = inspect.getsource(_tasks.run_engine_run)
    src_scan = inspect.getsource(_tasks.run_scan_engine)
    assert "_notify_engine_run" in src_run
    assert "_notify_engine_run" in src_scan
    assert "engine_run_completed" in inspect.getsource(_tasks._notify_engine_run)
    assert "engine_run_failed" in inspect.getsource(_tasks._notify_engine_run)


def test_pentest_finding_producer_wired(db, mock_celery):
    import inspect
    from worker import tasks as _tasks
    src = inspect.getsource(_tasks._notify_scan_completed)
    assert "pentest_finding" in src
    assert "vulnerability_found" in src
    # Live fan-out: a critical ZAP finding fans out once via syslog.
    s = SessionLocal()
    try:
        _enable_syslog(s)
        _make_dest(s)
        from backend.app.services.notifications import deliver_event_notifications
        deliver_event_notifications(s, "pentest_finding", {
            "scan_id": str(uuid.uuid4()), "target": "192.168.1.18",
            "engine": "zap", "severity": "critical",
            "name": "SQL Injection", "url": "https://192.168.1.18/login"})
    finally:
        s.close()
    assert len(mock_celery) == 1
    assert mock_celery[0]["args"][2] == "pentest_finding"


# ------------------------------------------------------------------
# Regression (found live 2026-11-30, pass 2): a failed attempt must
# NOT flip the delivery row to "failed" until the final attempt, or
# the queue cap (which counts queued rows) can never engage.
# ------------------------------------------------------------------

def test_deliver_row_stays_queued_until_final_attempt(db):
    from backend.app.services.syslog import deliver_to_destination
    s = SessionLocal()
    try:
        _enable_syslog(s)
        dest = _make_dest(s, protocol="tcp", port=1)  # dead port: refused
        row = SyslogDelivery(destination_id=dest.id, event="scan_completed",
                             format="rfc5424", transport="tcp",
                             status="queued", attempts=0)
        s.add(row)
        s.commit()
        s.refresh(row)
        # Attempt 1 of 3: still queued, error recorded.
        result = deliver_to_destination(
            s, dest, "scan_completed", dict(EXAMPLE_PAYLOAD),
            channel="events", delivery=row, attempt=1)
        assert result["status"] == "failed"
        s.refresh(row)
        assert row.status == "queued", row.status
        assert row.attempts == 1
        assert row.error
        # Attempt 2 of 3: still queued.
        result = deliver_to_destination(
            s, dest, "scan_completed", dict(EXAMPLE_PAYLOAD),
            channel="events", delivery=row, attempt=2)
        s.refresh(row)
        assert row.status == "queued", row.status
        assert row.attempts == 2
        # Attempt 3 of 3 (final): failed.
        result = deliver_to_destination(
            s, dest, "scan_completed", dict(EXAMPLE_PAYLOAD),
            channel="events", delivery=row, attempt=3)
        s.refresh(row)
        assert row.status == "failed", row.status
        assert row.attempts == 3
        assert "Connection refused" in (row.error or "")
    finally:
        s.close()


def test_deliver_row_sync_attempt_is_final(db):
    """The synchronous test endpoint passes no attempt number: its
    single attempt IS final, so a failed test still records failed."""
    from backend.app.services.syslog import deliver_to_destination
    s = SessionLocal()
    try:
        _enable_syslog(s)
        dest = _make_dest(s, protocol="tcp", port=1)
        row = SyslogDelivery(destination_id=dest.id, event="syslog_test",
                             format="rfc5424", transport="tcp",
                             status="queued", attempts=0)
        s.add(row)
        s.commit()
        s.refresh(row)
        result = deliver_to_destination(
            s, dest, "syslog_test", {"message": "MosNIC syslog test event"},
            channel="events", delivery=row)
        assert result["status"] == "failed"
        s.refresh(row)
        assert row.status == "failed"
        assert row.attempts == 1
    finally:
        s.close()


def test_deliver_row_success_after_failed_attempts(db):
    """A retry that succeeds flips a queued row to sent (attempts keep
    counting) — the recovery path the live SIEM-down test relies on."""
    from backend.app.services.syslog import deliver_to_destination
    port = _free_tcp_port()
    received: list[bytes] = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(1)

    def _accept():
        conn, _ = server.accept()
        buf = b""
        conn.settimeout(5)
        try:
            while True:
                chunk = conn.recv(65535)
                if not chunk:
                    break
                buf += chunk
        except socket.timeout:
            pass
        received.append(buf)
        conn.close()
        server.close()

    s = SessionLocal()
    try:
        _enable_syslog(s)
        dest = _make_dest(s, protocol="tcp", port=port)
        row = SyslogDelivery(destination_id=dest.id, event="scan_completed",
                             format="rfc5424", transport="tcp",
                             status="queued", attempts=1)
        s.add(row)
        s.commit()
        s.refresh(row)
        t = threading.Thread(target=_accept, daemon=True)
        t.start()
        result = deliver_to_destination(
            s, dest, "scan_completed", dict(EXAMPLE_PAYLOAD),
            channel="events", delivery=row, attempt=2)
        assert result["status"] == "sent"
        s.refresh(row)
        assert row.status == "sent"
        assert row.attempts == 2
        assert row.error is None
        t.join(timeout=6)
        assert received and b"scan_completed" in received[0]
    finally:
        s.close()

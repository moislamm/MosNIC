"""Manual endpoint guards (1.30.9 — backend memory fix).

The two manual aggregate endpoints dispatch to Celery (202
queued) instead of running a batch in-process, and the syslog
import streams in 64 KiB chunks / 5,000-line batches instead of
reading the whole file into memory three times over.
"""
import io
import json
import types

import pytest

from backend.app.database import SessionLocal
from backend.app.models import AuditLog, SyslogIngestSource


def _role_headers(client, admin_headers, role):
    username = f"me_{role}"
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _fake_send_task(monkeypatch):
    """Fake Celery dispatch (the Deep Discovery pattern — no
    broker in the test env). Returns the recorded calls."""
    from worker.celery_app import celery_app
    sent = []

    class _Result:
        id = "test-task-123"

    def _fake(name, *args, **kwargs):
        sent.append({"name": name, "args": args, "kwargs": kwargs})
        return _Result()

    monkeypatch.setattr(celery_app, "send_task", _fake)
    return sent


def _make_source(client, auth_headers):
    r = client.post("/api/v1/syslog-ingest/sources", json={
        "name": "import-src", "kind": "generic",
        "host": "192.168.1.5", "allowed_sender": "192.168.1.5",
        "protocol": "udp", "format": "auto"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_traffic_aggregate_dispatches_not_runs(client, auth_headers,
                                              monkeypatch):
    sent = _fake_send_task(monkeypatch)
    r = client.post("/api/v1/traffic/aggregate", headers=auth_headers)
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["status"] == "queued"
    assert body["task_id"] == "test-task-123"
    assert len(sent) == 1
    assert sent[0]["name"] == "worker.celery_app.aggregate_traffic"
    assert sent[0]["kwargs"]["kwargs"] == {"force": True}
    assert sent[0]["kwargs"]["queue"] == "notifications"
    # The service aggregate never ran: no watermark, no rollups.
    from backend.app.services import traffic as svc
    s = SessionLocal()
    try:
        assert svc.get_meta(s, "watermark") is None
        assert svc.get_meta(s, "last_run") is None
    finally:
        s.close()


def test_syslog_aggregate_dispatches_not_runs(client, auth_headers,
                                             monkeypatch):
    sent = _fake_send_task(monkeypatch)
    r = client.post("/api/v1/syslog-ingest/aggregate-now",
                    headers=auth_headers)
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["status"] == "queued"
    assert body["task_id"] == "test-task-123"
    assert len(sent) == 1
    assert sent[0]["name"] == "worker.celery_app.aggregate_syslog_minutes"
    assert sent[0]["kwargs"]["kwargs"] == {"force": True}
    assert sent[0]["kwargs"]["queue"] == "notifications"
    from backend.app.services import syslog_ingest as si
    s = SessionLocal()
    try:
        assert si.get_meta(s, "watermark") is None
    finally:
        s.close()


def test_aggregate_worker_unreachable_is_503(client, auth_headers,
                                            monkeypatch):
    """send_task raising -> 503 'could not be queued', and no audit
    row claims a run happened."""
    from worker.celery_app import celery_app

    def _boom(*a, **k):
        raise ConnectionError("broker down")

    monkeypatch.setattr(celery_app, "send_task", _boom)
    for path in ("/api/v1/traffic/aggregate",
                 "/api/v1/syslog-ingest/aggregate-now"):
        r = client.post(path, headers=auth_headers)
        assert r.status_code == 503, (path, r.text)
        assert "could not be queued" in r.text
    s = SessionLocal()
    try:
        rows = s.query(AuditLog).filter(
            AuditLog.action.in_(
                ["traffic_aggregated", "syslog_ingest_aggregate_now"])
        ).all()
        assert rows == []
    finally:
        s.close()


def test_aggregate_permissions_unchanged(client, auth_headers):
    """Permissions are unchanged by the dispatch change: junior
    and senior still 403 on both endpoints."""
    junior = _role_headers(client, auth_headers, "junior")
    senior = _role_headers(client, auth_headers, "senior")
    for h in (junior, senior):
        r = client.post("/api/v1/traffic/aggregate", headers=h)
        assert r.status_code == 403, r.text
        assert "traffic.manage" in r.text
    r = client.post("/api/v1/syslog-ingest/aggregate-now", headers=junior)
    assert r.status_code == 403, r.text


def test_import_streams_and_keeps_shape(client, auth_headers):
    """A ~1 MB file imports with the same response shape as
    before, and the rollups match a direct import_syslog_lines
    call on the same lines."""
    from backend.app.services import syslog_ingest as si
    sid = _make_source(client, auth_headers)
    lines = [
        "<134>1 2026-12-01T12:00:00Z h app 1 - - hello world",
        "CEF:0|V|P|1|1|E|5|src=192.168.1.5 dst=8.8.8.8 dpt=53 "
        "proto=udp act=allow",
    ] * 20000  # 40,000 lines, ~1 MB
    body = ("\n".join(lines) + "\n").encode()
    assert len(body) > 500_000
    files = {"file": ("logs.txt", io.BytesIO(body))}
    r = client.post(f"/api/v1/syslog-ingest/import?source_id={sid}",
                    files=files, headers=auth_headers)
    assert r.status_code == 200, r.text
    got = r.json()
    assert set(got) == {"source_id", "filename", "lines", "parsed",
                        "rollups", "parse_failures"}
    assert got["lines"] == 40000
    assert got["parsed"] == 40000
    assert got["parse_failures"] == 0
    # Same lines through the service directly: same rollup count.
    import uuid as _uuid
    s = SessionLocal()
    try:
        direct = si.import_syslog_lines(
            s, source_id=_uuid.UUID(sid), lines=lines)
    finally:
        s.close()
    assert direct["rollups"] == got["rollups"]


def test_import_batches_in_5000_line_calls(client, auth_headers,
                                           monkeypatch):
    """12,000 lines reach import_syslog_lines in 3 calls (5,000 /
    5,000 / 2,000) — the endpoint no longer passes the whole file
    at once."""
    from backend.app.services import syslog_ingest as si
    sid = _make_source(client, auth_headers)
    calls = []
    orig = si.import_syslog_lines

    def _counting(db, *, source_id, lines, now=None):
        calls.append(len(lines))
        return {"lines": len(lines), "parsed": len(lines),
                "rollups": 0, "parse_failures": 0}

    monkeypatch.setattr(si, "import_syslog_lines", _counting)
    lines = ["<134>1 2026-12-01T12:00:00Z h app 1 - - hello"] * 12000
    body = ("\n".join(lines) + "\n").encode()
    files = {"file": ("logs.txt", io.BytesIO(body))}
    r = client.post(f"/api/v1/syslog-ingest/import?source_id={sid}",
                    files=files, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert calls == [5000, 5000, 2000]
    assert r.json()["lines"] == 12000


def test_import_over_cap_is_400_before_any_import(client, auth_headers,
                                                   monkeypatch):
    """A file whose Content-Length exceeds the cap is rejected
    before any import (no rollups created)."""
    import backend.app.api.v1.syslog_ingest as api_mod
    from backend.app.models import SyslogMinuteRollup
    sid = _make_source(client, auth_headers)
    monkeypatch.setattr(api_mod, "MAX_IMPORT_BYTES", 1000)
    body = b"<134>1 2026-12-01T12:00:00Z h app 1 - - hello\n" * 100
    assert len(body) > 1000
    files = {"file": ("logs.txt", io.BytesIO(body))}
    r = client.post(f"/api/v1/syslog-ingest/import?source_id={sid}",
                    files=files, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "too large" in r.text.lower()
    s = SessionLocal()
    try:
        assert s.query(SyslogMinuteRollup).count() == 0
    finally:
        s.close()

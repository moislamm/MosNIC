"""G19 (1.30.1): listening flow sessions auto-resume when the worker
restarts, and POST /flow/sessions no longer 409s on a stale row
without a remedy.

Coverage:
- staleness derivation from flow_records (no schema change — the
  window is the session's own lifetime, records before
  session.started_at never count);
- a listener killed mid-run (simulated worker death) leaves the row
  "listening", and the resume sweep re-binds the SAME session row
  (records_received preserved, no duplicate session) so records
  flow again;
- double-binding is safe: a second listener for the same session
  exits "already_bound" without touching the row, and the sweep
  skips a live listener;
- POST /flow/sessions with a stale listening row resumes it (200,
  resumed=true) instead of 409ing, and with a live row still 409s
  — but with the last-record time and the remedy in the message.

NOTE on the environment: UDP sendto is blocked in this sandbox
(PermissionError EPERM), so no test here can put a real datagram on
the wire. The resumed listener binds the REAL ports (proven by the
bind probe) and the record path is driven with real parsed v5
records through that bound listener; the deploy-phase verification
should send a real datagram live, as the 1.30.0 G8 proof did.
"""
from __future__ import annotations

import socket
import struct
import threading
import time
import types
from datetime import datetime, timedelta

import pytest

from scanner import flow_listener as flow


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _netflow_v5_packet() -> bytes:
    """One NetFlow v5 datagram, 192.168.1.10:1234 -> 8.8.8.8:80
    (same shape as the 1.27.0 tests)."""
    header = struct.pack(">HHIIIIBBH", 5, 1, 1000, 1700000000, 0, 42, 0, 0, 0)
    rec = struct.pack(">IIIHHIIIIHHBBBBHHBBH",
                      0, 0, 0, 0, 0, 10, 1500, 900, 1000,
                      1234, 80, 0, 0x02, 6, 0, 0, 0, 0, 0, 0)
    src = bytes([192, 168, 12, 10])
    dst = bytes([8, 8, 8, 8])
    nxt = bytes([192, 168, 12, 1])
    return header + src + dst + nxt + rec[12:]


def _free_udp_ports(n: int) -> list[int]:
    """Ephemeral UDP ports, claimed one at a time so the test never
    collides with the live 2055/6343/4739 listener or another run."""
    ports = []
    for _ in range(n):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        ports.append(sock.getsockname()[1])
        sock.close()
    return ports


def _wait_for(predicate, timeout: float = 5.0, interval: float = 0.1) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _flip_session_status(session_id, status: str) -> None:
    """Flip a session row from a fresh connection (the way POST
    /flow/stop does). Retried — the listener thread may hold the
    SQLite write lock for a moment."""
    import uuid as _uuid
    from backend.app.database import SessionLocal as _SL
    from backend.app.models import FlowSession as _FS
    last_exc = None
    for _ in range(10):
        s = _SL()
        try:
            row = s.query(_FS).filter(_FS.id == _uuid.UUID(str(session_id))).first()
            assert row is not None
            row.status = status
            row.stopped_at = datetime.utcnow()
            s.commit()
            return
        except Exception as exc:  # noqa: BLE001 — SQLite lock, retry
            last_exc = exc
            s.rollback()
            time.sleep(0.2)
        finally:
            s.close()
    raise AssertionError(f"could not flip session {session_id}: {last_exc}")


def _read_session(session_id):
    import uuid as _uuid
    from backend.app.database import SessionLocal as _SL
    from backend.app.models import FlowSession as _FS
    s = _SL()
    try:
        row = s.query(_FS).filter(_FS.id == _uuid.UUID(str(session_id))).first()
        return (row.status, row.records_received) if row else None
    finally:
        s.close()


def _record_count() -> int:
    from backend.app.database import SessionLocal as _SL
    from backend.app.models import FlowRecord as _FR
    s = _SL()
    try:
        return s.query(_FR).count()
    finally:
        s.close()


# ---------------------------------------------------------------------------
# 1. staleness derivation
# ---------------------------------------------------------------------------

def test_flow_session_staleness_derivation(db):
    """Stale = no record in the session's window for >10 min; a
    session younger than the threshold is never stale; a record
    from BEFORE the session started never counts. FlowRecord has
    no session_id, so the window is started_at..now — records are
    cleared between sub-cases so each case reads only its own."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowRecord, FlowSession
    Base.metadata.create_all(bind=engine)
    now = datetime.utcnow()
    s = SessionLocal()

    # Listening 30 min, no records at all -> stale, last=None.
    old_quiet = FlowSession(status="listening", ports={"ports": [2055]},
                            started_at=now - timedelta(minutes=30),
                            records_received=0)
    s.add(old_quiet)
    # Listening 30 min, record 5 min ago -> fresh.
    old_live = FlowSession(status="listening", ports={"ports": [2055]},
                           started_at=now - timedelta(minutes=30),
                           records_received=9)
    s.add(old_live)
    # Listening 5 min, no records yet -> fresh (grace period).
    young = FlowSession(status="listening", ports={"ports": [2055]},
                        started_at=now - timedelta(minutes=5),
                        records_received=0)
    s.add(young)
    # Listening 30 min, record 11 min ago -> stale.
    old_stale = FlowSession(status="listening", ports={"ports": [2055]},
                            started_at=now - timedelta(minutes=30),
                            records_received=4)
    s.add(old_stale)
    # Listening 11 min, only a record from BEFORE it started -> stale
    # (the old record is outside this session's window).
    windowed = FlowSession(status="listening", ports={"ports": [2055]},
                           started_at=now - timedelta(minutes=11),
                           records_received=0)
    s.add(windowed)
    s.commit()

    def _add_record(minutes_ago: int) -> None:
        s.add(FlowRecord(src_ip="192.168.1.10", dst_ip="8.8.8.8",
                         exporter_ip="192.168.1.1", flow_version="netflow5",
                         created_at=now - timedelta(minutes=minutes_ago)))
        s.commit()

    def _clear_records() -> None:
        s.query(FlowRecord).delete()
        s.commit()

    # No records anywhere: old_quiet stale, young in its grace
    # period, windowed stale (nothing in its window either).
    assert flow.flow_session_staleness(s, old_quiet)["stale"] is True
    assert flow.flow_session_staleness(s, old_quiet)["last_record_at"] is None
    assert flow.flow_session_staleness(s, young)["stale"] is False
    assert flow.flow_session_staleness(s, windowed)["stale"] is True

    # One record 5 min ago: every session whose window covers it
    # is fresh, with the last-record time reported.
    _add_record(5)
    live = flow.flow_session_staleness(s, old_live)
    assert live["stale"] is False, live
    assert live["last_record_at"] is not None
    assert live["minutes_since_last_record"] < 10
    assert flow.flow_session_staleness(s, old_quiet)["stale"] is False

    # Only a record 11 min ago: old_quiet and old_stale are stale,
    # and the threshold reported is the 10-minute constant.
    _clear_records()
    _add_record(11)
    stale = flow.flow_session_staleness(s, old_stale)
    assert stale["stale"] is True, stale
    assert stale["minutes_since_last_record"] >= 10
    assert stale["threshold_minutes"] == flow.FLOW_STALE_AFTER_MINUTES == 10
    assert flow.flow_session_staleness(s, old_quiet)["stale"] is True

    # Only a record 60 min ago: it predates every session's window
    # (oldest start is 30 min ago), so it counts for NO session —
    # windowed stays stale with last_record_at None.
    _clear_records()
    _add_record(60)
    windowed_out = flow.flow_session_staleness(s, windowed)
    assert windowed_out["stale"] is True, windowed_out
    assert windowed_out["last_record_at"] is None, windowed_out
    s.close()


# ---------------------------------------------------------------------------
# 2. partial-bind cleanup
# ---------------------------------------------------------------------------

def test_flow_listener_enter_closes_partial_sockets_on_bind_failure():
    """Binding (A, B) with B already held must not leave A bound —
    a failed resume would otherwise hold ports and block every
    later resume."""
    ports = _free_udp_ports(2)
    holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    holder.bind(("0.0.0.0", ports[1]))
    try:
        listener = flow.FlowListener(tuple(ports))
        with pytest.raises(OSError):
            listener.__enter__()
        # Port A must be free again: a fresh socket binds it.
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.bind(("0.0.0.0", ports[0]))
        finally:
            probe.close()
    finally:
        holder.close()


# ---------------------------------------------------------------------------
# 3. crash -> resume re-binds the SAME session row
# ---------------------------------------------------------------------------

class _CrashAfterFirstPollListener:
    """Test double: dies with SystemExit on the first poll — the
    BaseException a worker restart inflicts on the task. It is NOT
    caught by run_flow_listener's `except Exception`, so the session
    row is left "listening", exactly like the 03:49 outage."""

    def __init__(self, ports):
        self.ports = tuple(ports)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def poll_once(self, timeout=0.5):
        raise SystemExit("simulated worker death")


class _BoundRecordListener:
    """Resume-phase listener: binds the REAL ports (proves the
    resumed listener binds), then yields one batch of real parsed
    v5 records, then flips the row to stopped the way POST
    /flow/stop would. The datagram is parsed, not sent — UDP
    sendto is blocked in this sandbox (PermissionError EPERM), so
    no test here can put a real datagram on the wire; the parse +
    store path is the same code the socket path feeds."""
    constructed_ports = None
    # Set by the test before the resume: fired from __enter__ once
    # the real bind has succeeded, so the test can observe the
    # (brief) bound window deterministically instead of racing a
    # probe against a listener that stores its batch and exits in
    # well under a second.
    bound_event = None

    def __init__(self, ports):
        self._real = flow.FlowListener(tuple(ports))
        _BoundRecordListener.constructed_ports = tuple(ports)
        self.calls = 0

    def __enter__(self):
        self._real.__enter__()
        if _BoundRecordListener.bound_event is not None:
            _BoundRecordListener.bound_event.set()
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def poll_once(self, timeout=0.5):
        self.calls += 1
        if self.calls == 1:
            return flow.parse_netflow_v5(_netflow_v5_packet(), "192.168.1.1")
        from backend.app.database import SessionLocal as _SL
        from backend.app.models import FlowSession as _FS
        s = _SL()
        try:
            row = s.query(_FS).filter(_FS.status == "listening").first()
            if row is not None:
                row.status = "stopped"
                row.stopped_at = datetime.utcnow()
                s.commit()
        finally:
            s.close()
        return []


def test_resume_after_listener_crash_rebinds_same_session(db):
    """Kill the listener mid-run, then resume: the sweep re-binds
    the ports and records flow again under the SAME session id,
    with records_received preserved (7 pre-crash + 1 new = 8)."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowSession
    Base.metadata.create_all(bind=engine)
    ports = _free_udp_ports(3)
    s = SessionLocal()
    live = FlowSession(status="listening", ports={"ports": ports},
                       started_at=datetime.utcnow(),
                       records_received=7)
    s.add(live)
    s.commit()
    session_id = str(live.id)
    s.close()

    # The "worker restart": run the listener, let it die mid-poll.
    crashed = threading.Thread(
        target=flow.run_flow_listener,
        args=(session_id,),
        kwargs={"db_factory": SessionLocal,
                "listener_factory": _CrashAfterFirstPollListener},
        daemon=True)
    crashed.start()
    crashed.join(timeout=10)
    assert not crashed.is_alive()
    assert _read_session(session_id) == ("listening", 7)
    assert _record_count() == 0

    # The resume sweep (real bind probe — the ports are free now):
    # it must re-enqueue this session, and only this session.
    enqueued: list[str] = []
    resumed_threads: list[threading.Thread] = []
    _BoundRecordListener.bound_event = threading.Event()

    def _enqueue(sid: str) -> None:
        enqueued.append(sid)
        t = threading.Thread(
            target=flow.run_flow_listener, args=(sid,),
            kwargs={"db_factory": SessionLocal,
                    "listener_factory": _BoundRecordListener},
            daemon=True)
        resumed_threads.append(t)
        t.start()

    s = SessionLocal()
    try:
        out = flow.resume_stale_flow_listeners(s, enqueue=_enqueue)
    finally:
        s.close()
    assert out["resumed"] == [session_id], out
    assert out["checked"] == 1 and out["skipped"] == [], out
    assert enqueued == [session_id]

    # The resumed listener really bound the ports (its __enter__
    # only returns once all three binds succeed — a failed bind
    # never fires the event) and records flow again under the same
    # session row.
    assert _BoundRecordListener.bound_event.wait(timeout=5)
    assert _BoundRecordListener.constructed_ports == tuple(ports)
    for t in resumed_threads:
        t.join(timeout=10)
        assert not t.is_alive()
    assert _record_count() == 1
    assert _read_session(session_id) == ("stopped", 8)


# ---------------------------------------------------------------------------
# 4. double-bind safety
# ---------------------------------------------------------------------------

def test_double_bind_returns_already_bound_and_row_survives(db):
    """A second listener for a session that is already bound exits
    "already_bound" WITHOUT marking the row stopped, and the sweep
    skips the live session. (Record flow under the live listener
    is proven by test_resume_after_listener_crash_rebinds_same_
    session; UDP sendto is blocked in this sandbox, so no test
    here can put a real datagram on the wire.)"""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowSession
    Base.metadata.create_all(bind=engine)
    ports = _free_udp_ports(3)
    s = SessionLocal()
    live = FlowSession(status="listening", ports={"ports": ports},
                       started_at=datetime.utcnow(),
                       records_received=0)
    s.add(live)
    s.commit()
    session_id = str(live.id)
    s.close()

    t = threading.Thread(
        target=flow.run_flow_listener, args=(session_id,),
        kwargs={"db_factory": SessionLocal}, daemon=True)
    t.start()
    try:
        # The first listener really bound the ports.
        assert _wait_for(lambda: flow._port_bound(ports[0]), timeout=5)

        # Second listener, same session: must not bind, must not
        # touch the row.
        out = flow.run_flow_listener(session_id, db_factory=SessionLocal)
        assert out["status"] == "already_bound", out
        assert out["records_received"] == 0, out
        assert _read_session(session_id) == ("listening", 0)

        # The sweep sees the bound ports and skips the session.
        enqueued: list[str] = []
        s = SessionLocal()
        try:
            sweep = flow.resume_stale_flow_listeners(
                s, enqueue=enqueued.append)
        finally:
            s.close()
        assert sweep["resumed"] == [] and enqueued == [], sweep
        assert sweep["skipped"] == [
            {"session_id": session_id, "reason": "listener_bound"}], sweep

        # The first listener is still alive and holding the ports.
        assert flow._port_bound(ports[0]) is True
        assert t.is_alive()
    finally:
        _flip_session_status(session_id, "stopped")
        t.join(timeout=10)
        assert not t.is_alive()


# ---------------------------------------------------------------------------
# 5. POST /flow/sessions: stale resumes, live 409s with a remedy
# ---------------------------------------------------------------------------

def _enable_flow(client, auth_headers):
    # 1.30.5: the flow engine's toggle is traffic_enabled (the
    # one-toggle reconciliation); flow_enabled is dormant history
    # and PUT /settings rejects it as an unknown key.
    r = client.put("/api/v1/settings", json={"traffic_enabled": "true"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text


def test_post_flow_sessions_stale_row_resumes_not_409(client, auth_headers,
                                                      monkeypatch):
    """A stale "listening" row is resumed in place: 200, same
    session id, resumed=true, no duplicate session created."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowSession
    Base.metadata.create_all(bind=engine)
    _enable_flow(client, auth_headers)
    now = datetime.utcnow()
    s = SessionLocal()
    live = FlowSession(status="listening", ports={"ports": ["2055"]},
                       started_at=now - timedelta(minutes=30),
                       records_received=42)
    s.add(live)
    s.commit()
    session_id = str(live.id)
    s.close()

    sent: list[dict] = []

    def _fake_send_task(name, args=None, queue=None, **kwargs):
        sent.append({"name": name, "args": list(args or []), "queue": queue})
        return types.SimpleNamespace(id="fake-task-1")

    from worker.celery_app import celery_app
    monkeypatch.setattr(celery_app, "send_task", _fake_send_task)

    r = client.post("/api/v1/flow/sessions", json={}, headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["id"] == session_id, body
    assert body["resumed"] is True, body
    assert body["task_id"] == "fake-task-1", body
    assert body["stale"] is True, body
    assert sent == [{"name": "worker.celery_app.run_flow_listener",
                     "args": [session_id], "queue": "scans"}], sent
    s = SessionLocal()
    try:
        rows = s.query(FlowSession).filter(
            FlowSession.status == "listening").all()
        assert [str(r.id) for r in rows] == [session_id]
        assert rows[0].records_received == 42  # preserved, not reset
    finally:
        s.close()


def test_post_flow_sessions_live_row_409s_with_remedy(client, auth_headers,
                                                     monkeypatch):
    """A genuinely live row still 409s — but the error now names
    the last record and tells the user to stop it first."""
    from backend.app.database import Base, SessionLocal, engine
    from backend.app.models import FlowRecord, FlowSession
    Base.metadata.create_all(bind=engine)
    _enable_flow(client, auth_headers)
    now = datetime.utcnow()
    s = SessionLocal()
    live = FlowSession(status="listening", ports={"ports": ["2055"]},
                       started_at=now - timedelta(minutes=5),
                       records_received=3)
    s.add(live)
    s.commit()
    session_id = str(live.id)
    s.add(FlowRecord(src_ip="192.168.1.10", dst_ip="8.8.8.8",
                     exporter_ip="192.168.1.1", flow_version="netflow5",
                     created_at=now))
    s.commit()
    s.close()

    def _must_not_enqueue(*args, **kwargs):
        raise AssertionError("a live session must not be re-enqueued")

    from worker.celery_app import celery_app
    monkeypatch.setattr(celery_app, "send_task", _must_not_enqueue)

    r = client.post("/api/v1/flow/sessions", json={}, headers=auth_headers)
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert "already running" in detail, detail
    assert session_id in detail, detail
    assert "stop it first" in detail, detail

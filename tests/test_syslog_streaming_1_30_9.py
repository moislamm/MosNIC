"""Chunked syslog aggregation (1.30.9 — backend memory fix).

The aggregator reads staging rows in keyset-paginated chunks of
Core column tuples (no ORM objects, no identity map) with one
transaction per chunk (upsert + mark-processed + watermark commit
together). These tests prove chunking changes nothing observable
and that a crash mid-tick is idempotent on re-run — including the
quarantined-source and orphan-source edge cases.
"""
import uuid
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Setting, SyslogEventRaw, SyslogIngestMeta, SyslogIngestSource,
    SyslogMinuteRollup,
)
from backend.app.services import syslog_ingest as si


@pytest.fixture()
def s(db):
    session = SessionLocal()
    yield session
    session.close()


def _session():
    return SessionLocal()


def _make_source(db, **overrides):
    row = SyslogIngestSource(
        name=overrides.get("name", "opnsense-fw"),
        kind=overrides.get("kind", "opnsense"),
        host=overrides.get("host", "192.168.1.1"),
        allowed_sender=overrides.get("allowed_sender", "192.168.1.1"),
        protocol=overrides.get("protocol", "udp"),
        format=overrides.get("format", "auto"),
        enabled=overrides.get("enabled", True),
        status=overrides.get("status", "ok"),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def _set_setting(db, key, value):
    row = db.query(Setting).filter(Setting.key == key).first()
    if row is None:
        db.add(Setting(key=key, value=value))
    else:
        row.value = value
    db.commit()


def _filterlog_msg(minute, ip, dst="8.8.8.8"):
    ts = minute.strftime("%Y-%m-%dT%H:%M:%SZ")
    return (f"<134>1 {ts} fw filterlog 1234 - - "
            f"filterlog: 12,0,0,1,em0,match,pass,in,4,0x0,64,1,6,60,"
            f"{ip},{dst},40000,443,S")


def _seed_rows(s, src, base, n=2000, quarantined=None, orphans=()):
    """2,000 staged rows with UNIQUE received_at (one per second —
    the watermark is a max-received_at, so ties at a chunk boundary
    would be skipped by a re-run after a mid-tick crash). Returns
    (total_rows, quarantined_count)."""
    rows = []
    for i in range(n):
        ip = f"192.168.1.{(i % 200) + 1}"
        minute = base + timedelta(seconds=i)
        rows.append({
            "id": uuid.uuid4(), "source_id": src.id,
            "received_at": minute, "sender_ip": ip,
            "facility": 16, "severity": 6, "program": "filterlog",
            "message": _filterlog_msg(minute, ip),
            "parsed": False, "processed": False,
        })
    q_count = 0
    if quarantined is not None:
        # Quarantined rows sit at the END of the range (latest
        # received_at) so the watermark passes them in a late chunk.
        for j in range(10):
            minute = base + timedelta(seconds=n + j)
            rows.append({
                "id": uuid.uuid4(), "source_id": quarantined.id,
                "received_at": minute, "sender_ip": "192.168.1.9",
                "facility": 16, "severity": 6, "program": "filterlog",
                "message": _filterlog_msg(minute, "192.168.1.9"),
                "parsed": False, "processed": False,
            })
            q_count += 1
    for orphan_id, received_at in orphans:
        rows.append({
            "id": uuid.uuid4(), "source_id": orphan_id,
            "received_at": received_at, "sender_ip": "192.168.1.8",
            "facility": 16, "severity": 6, "program": "filterlog",
            "message": _filterlog_msg(received_at, "192.168.1.8"),
            "parsed": False, "processed": False,
        })
    # One unparseable line.
    rows.append({
        "id": uuid.uuid4(), "source_id": src.id,
        "received_at": base + timedelta(seconds=n + 100),
        "sender_ip": "192.168.1.5", "facility": 16, "severity": 6,
        "program": "app", "message": "this is not a syslog line",
        "parsed": False, "processed": False,
    })
    s.bulk_insert_mappings(SyslogEventRaw, rows)
    s.commit()
    return len(rows), q_count


def _snapshot_rollups(s):
    rows = s.query(SyslogMinuteRollup).all()
    return sorted((
        str(r.source_id), r.minute, r.src_ip, r.dst_ip, r.dst_port,
        r.action, r.protocol, r.ownership, str(r.device_id),
        int(r.count), r.first_seen, r.last_seen,
    ) for r in rows)


def _wipe_syslog(s):
    s.query(SyslogMinuteRollup).delete(synchronize_session=False)
    s.query(SyslogEventRaw).delete(synchronize_session=False)
    for key in ("watermark", "aggregation_lock", "last_aggregation"):
        row = s.query(SyslogIngestMeta).filter(
            SyslogIngestMeta.key == key).first()
        if row is not None:
            s.delete(row)
    s.commit()


def _enable(s):
    _set_setting(s, "syslog_ingest_enabled", "true")
    _set_setting(s, "syslog_ingest_owned_networks", "192.168.1.0/24")


def test_chunked_equals_single_pass(s, monkeypatch):
    """2,000 rows: chunk size 500 vs a huge chunk — identical
    rollup rows (all columns), identical rows_read /
    rows_aggregated / parse_failures, identical watermark, and
    identical processed flags."""
    _enable(s)
    src = _make_source(s)
    base = datetime(2026, 12, 1, 12, 0, 0)
    now = base + timedelta(hours=2)
    _seed_rows(s, src, base)
    monkeypatch.setattr(si, "_AGGREGATE_CHUNK_ROWS", 500)
    out_chunked = si.aggregate_syslog_minutes(s, now=now, force=True)
    snap = _snapshot_rollups(s)
    watermark = si.get_meta(s, "watermark")
    processed = s.query(SyslogEventRaw).filter(
        SyslogEventRaw.processed == True).count()  # noqa: E712

    _wipe_syslog(s)
    _seed_rows(s, src, base)
    monkeypatch.setattr(si, "_AGGREGATE_CHUNK_ROWS", 10 ** 9)
    out_single = si.aggregate_syslog_minutes(s, now=now, force=True)
    assert out_single["rows_read"] == out_chunked["rows_read"] == 2001
    assert out_single["rows_aggregated"] == out_chunked["rows_aggregated"]
    assert out_single["parse_failures"] == out_chunked["parse_failures"] == 1
    assert _snapshot_rollups(s) == snap
    assert si.get_meta(s, "watermark") == watermark
    assert s.query(SyslogEventRaw).filter(
        SyslogEventRaw.processed == True).count() == processed  # noqa: E712


def test_no_orm_objects_in_hot_loop(s, monkeypatch):
    """A multi-chunk tick materialises no SyslogEventRaw ORM
    objects in the session identity map (the old .all() loaded
    up to 500k of them)."""
    _enable(s)
    src = _make_source(s)
    base = datetime(2026, 12, 1, 12, 0, 0)
    _seed_rows(s, src, base)
    monkeypatch.setattr(si, "_AGGREGATE_CHUNK_ROWS", 500)
    si.aggregate_syslog_minutes(s, now=base + timedelta(hours=2), force=True)
    assert not any(k[0] is SyslogEventRaw for k in s.identity_map), (
        "SyslogEventRaw objects in the identity map — the hot loop "
        "is loading ORM objects again")


def test_crash_mid_tick_is_idempotent(s, monkeypatch):
    """Upsert raises on the 3rd chunk: the watermark advanced
    exactly past chunks 1-2, rows from failed chunks are still
    processed=False, and a clean re-run finishes with totals equal
    to the single-pass control (no double-count)."""
    _enable(s)
    src = _make_source(s)
    base = datetime(2026, 12, 1, 12, 0, 0)
    now = base + timedelta(hours=2)
    total, _ = _seed_rows(s, src, base)
    monkeypatch.setattr(si, "_AGGREGATE_CHUNK_ROWS", 500)
    calls = {"n": 0}
    orig = si.upsert_minute_rollups

    def _flaky(db, values, commit=True):
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("boom mid-tick")
        return orig(db, values, commit=commit)

    monkeypatch.setattr(si, "upsert_minute_rollups", _flaky)
    with pytest.raises(RuntimeError, match="boom mid-tick"):
        si.aggregate_syslog_minutes(s, now=now, force=True)
    assert calls["n"] == 3
    # Chunks 1-2 (1000 rows) committed with the watermark; the rest
    # is still unprocessed.
    wm = si.get_meta(s, "watermark")
    assert wm is not None
    assert wm["at"] == (base + timedelta(seconds=999)).isoformat()
    assert s.query(SyslogEventRaw).filter(
        SyslogEventRaw.processed == True).count() == 1000  # noqa: E712
    # Clean re-run: every row counted exactly once.
    monkeypatch.setattr(si, "upsert_minute_rollups", orig)
    out = si.aggregate_syslog_minutes(s, now=now, force=True)
    assert out["rows_read"] == total - 1000
    assert s.query(SyslogEventRaw).filter(
        SyslogEventRaw.processed == True).count() == total  # noqa: E712
    total_count = sum(r[0] for r in s.query(
        SyslogMinuteRollup.count).all())
    # All 2000 parsed rows + the 1 unparseable line are counted in
    # rollups (the unparseable line still groups by sender).
    assert total_count == total


def test_syslog_quarantine_and_orphan_preserved(s, monkeypatch):
    """Multi-chunk execution: the quarantined row stays
    processed=False while the watermark still passes it; the old
    orphan (> 5 min, deleted source) is marked processed and
    counted; a fresh orphan (< 5 min) is left alone."""
    _enable(s)
    src = _make_source(s)
    quarantined = _make_source(s, name="quar-src", status="quarantined")
    base = datetime(2026, 12, 1, 12, 0, 0)
    now = base + timedelta(hours=2)
    old_orphan = uuid.uuid4()
    fresh_orphan = uuid.uuid4()
    # Orphans land mid-range so they fall in chunk 2, not chunk 1:
    # chunk 1 covers seconds 0-499, chunk 2 covers 500-999.
    total, q_count = _seed_rows(
        s, src, base, quarantined=quarantined,
        orphans=[(old_orphan, base + timedelta(seconds=600)),
                 (fresh_orphan, now - timedelta(minutes=1))])
    monkeypatch.setattr(si, "_AGGREGATE_CHUNK_ROWS", 500)
    out = si.aggregate_syslog_minutes(s, now=now, force=True)
    assert out["orphaned_rows_skipped"] == 1
    assert out["rows_read"] == total
    # Quarantined rows: unprocessed, but the watermark passed them.
    assert s.query(SyslogEventRaw).filter(
        SyslogEventRaw.source_id == quarantined.id,
        SyslogEventRaw.processed == False).count() == q_count  # noqa: E712
    wm = si.get_meta(s, "watermark")
    assert wm is not None
    assert datetime.fromisoformat(wm["at"]) > base + timedelta(seconds=2000)
    # Old orphan: marked processed (dead data, purged by age).
    assert s.query(SyslogEventRaw).filter(
        SyslogEventRaw.source_id == old_orphan,
        SyslogEventRaw.processed == True).count() == 1  # noqa: E712
    # Fresh orphan: left alone.
    assert s.query(SyslogEventRaw).filter(
        SyslogEventRaw.source_id == fresh_orphan,
        SyslogEventRaw.processed == False).count() == 1  # noqa: E712
    # No rollup was ever written under the deleted source ids.
    assert s.query(SyslogMinuteRollup).filter(
        SyslogMinuteRollup.source_id.in_(
            [old_orphan, fresh_orphan])).count() == 0

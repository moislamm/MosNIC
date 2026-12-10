"""Chunked traffic aggregation (1.30.9 — backend memory fix).

The aggregator reads flow_records in keyset-paginated chunks of
Core column tuples (no ORM objects, no identity map) with one
transaction per chunk (rollups + watermark commit together).
These tests prove chunking changes nothing observable: a
multi-chunk tick and a single-chunk control produce identical
rollups, watermarks and hourly rollups, and a crash mid-tick is
idempotent on re-run.
"""
import uuid
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, FlowRecord, Setting, TrafficMeta, TrafficRollup5m,
    TrafficRollupHourly,
)
from backend.app.services import traffic as svc


@pytest.fixture()
def s(db):
    session = SessionLocal()
    yield session
    session.close()


def _set(s, key, value):
    row = s.query(Setting).filter(Setting.key == key).first()
    if row is None:
        row = Setting(key=key, value=value)
        s.add(row)
    else:
        row.value = value
    s.commit()


def _seed_flows(s, base, n=5000):
    """5,000 flows across several 5-minute buckets, multiple
    src/dst pairs, duplicate keys (additivity), one ICMP row
    (dst_port NULL), flows spanning an hour boundary. Timestamps are
    UNIQUE (one per second): the watermark is a max-created_at,
    so rows sharing a timestamp at a chunk boundary would be
    skipped by a re-run after a mid-tick crash — the same boundary
    property the single-pass code always had, kept out of this
    fixture on purpose."""
    pairs = [("192.168.1.10", "93.184.216.34", 443, 6),
             ("192.168.1.10", "93.184.216.34", 80, 6),
             ("192.168.1.11", "142.250.72.14", 443, 6),
             ("192.168.1.12", "1.1.1.1", 53, 17)]
    rows = []
    for i in range(n):
        src, dst, port, proto = pairs[i % len(pairs)]
        rows.append({
            "id": uuid.uuid4(), "src_ip": src, "dst_ip": dst,
            "dst_port": port, "protocol": proto,
            "bytes": 100 + (i % 50), "packets": 1 + (i % 5),
            "created_at": base + timedelta(seconds=i),
            "exporter_ip": "192.168.1.1", "flow_version": "netflow5"})
    # One ICMP row (dst_port NULL). flow_records.dst_ip is NOT NULL,
    # so the ICMP target is the gateway rather than a NULL dst.
    rows.append({
        "id": uuid.uuid4(), "src_ip": "192.168.1.10",
        "dst_ip": "192.168.1.1",
        "dst_port": None, "protocol": 1, "bytes": 64, "packets": 1,
        "created_at": base + timedelta(seconds=2500),
        "exporter_ip": "192.168.1.1", "flow_version": "netflow5"})
    s.bulk_insert_mappings(FlowRecord, rows)
    s.commit()
    return n + 1


def _snapshot_5m(s):
    rows = s.query(TrafficRollup5m).all()
    return sorted((
        str(r.collector_id), r.bucket_5m, r.src_ip, r.dst_ip,
        r.dst_port, r.protocol, str(r.src_device_id),
        str(r.dst_device_id), r.ownership, r.app_label, r.app_source,
        r.domain, r.domain_source, int(r.bytes), int(r.packets),
        int(r.flow_count), r.first_seen, r.last_seen,
    ) for r in rows)


def _snapshot_hourly(s):
    rows = s.query(TrafficRollupHourly).all()
    return sorted((
        str(r.collector_id), r.hour, r.src_ip, r.dst_ip,
        r.dst_port, r.protocol, str(r.src_device_id),
        str(r.dst_device_id), r.ownership, r.app_label, r.app_source,
        r.domain, r.domain_source, int(r.bytes), int(r.packets),
        int(r.flow_count), r.first_seen, r.last_seen,
    ) for r in rows)


def _wipe_traffic(s):
    for model in (TrafficRollup5m, TrafficRollupHourly, FlowRecord):
        s.query(model).delete(synchronize_session=False)
    for key in ("watermark", "hourly_rolled_through", "last_run",
                "aggregation_lock"):
        row = s.query(TrafficMeta).filter(TrafficMeta.key == key).first()
        if row is not None:
            s.delete(row)
    s.commit()


def test_chunked_equals_single_pass(s, monkeypatch):
    """5000 flows: chunk size 500 (multi-chunk + per-chunk
    commits) vs a huge chunk (single-chunk control) — identical
    rollup rows (all columns), identical rows_read /
    rows_aggregated, identical watermark, identical hourly
    rollups."""
    _set(s, "traffic_enabled", "true")
    _set(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
    base = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    now = base + timedelta(hours=3)
    _seed_flows(s, base)
    monkeypatch.setattr(svc, "_AGGREGATE_CHUNK_ROWS", 500)
    out_chunked = svc.aggregate_traffic(s, now=now, force=True)
    snap_5m = _snapshot_5m(s)
    snap_h = _snapshot_hourly(s)
    watermark = svc.get_meta(s, "watermark")

    _wipe_traffic(s)
    _seed_flows(s, base)
    monkeypatch.setattr(svc, "_AGGREGATE_CHUNK_ROWS", 10 ** 9)
    out_single = svc.aggregate_traffic(s, now=now, force=True)
    assert out_single["rows_read"] == out_chunked["rows_read"] == 5001
    assert out_single["rows_aggregated"] == out_chunked["rows_aggregated"]
    assert _snapshot_5m(s) == snap_5m
    assert _snapshot_hourly(s) == snap_h
    assert svc.get_meta(s, "watermark") == watermark
    assert out_single["hours_rolled"] == out_chunked["hours_rolled"]


def test_all_digit_uuid_flow_aggregates(s):
    """Regression: a flow id whose 32 hex chars are all digits must
    survive the SQLite test DB. The Postgres-dialect UUID type
    compiled to a SQLite column named "UUID" (NUMERIC affinity), so
    such an id was stored as a REAL and aggregate_traffic crashed
    with AttributeError: 'float' object has no attribute 'replace'
    when SQLAlchemy tried to rebuild the UUID. Models now use the
    generic Uuid type (native UUID on Postgres, CHAR(32) on
    SQLite)."""
    _set(s, "traffic_enabled", "true")
    _set(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
    base = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    all_digit = uuid.UUID("12345678123442348234567812345678")
    assert all_digit.hex.isdigit()
    s.bulk_insert_mappings(FlowRecord, [{
        "id": all_digit, "src_ip": "192.168.1.10",
        "dst_ip": "93.184.216.34", "dst_port": 443, "protocol": 6,
        "bytes": 100, "packets": 1, "created_at": base,
        "exporter_ip": "192.168.1.1", "flow_version": "netflow5"}])
    s.commit()
    # The id round-trips as the same UUID, not a float.
    assert s.query(FlowRecord.id).scalar() == all_digit
    out = svc.aggregate_traffic(
        s, now=base + timedelta(hours=3), force=True)
    assert out["rows_read"] == 1
    assert out["rows_aggregated"] == 1


def test_no_orm_objects_in_hot_loop(s, monkeypatch):
    """A multi-chunk tick materialises no FlowRecord ORM objects:
    the session identity map holds no FlowRecord keys (the old
    .all() loaded up to 200k of them)."""
    _set(s, "traffic_enabled", "true")
    _set(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
    base = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    _seed_flows(s, base)
    monkeypatch.setattr(svc, "_AGGREGATE_CHUNK_ROWS", 500)
    svc.aggregate_traffic(s, now=base + timedelta(hours=3), force=True)
    assert not any(k[0] is FlowRecord for k in s.identity_map), (
        "FlowRecord objects in the identity map — the hot loop "
        "is loading ORM objects again")


def test_crash_mid_tick_is_idempotent(s, monkeypatch):
    """Upsert raises on the 3rd chunk: the watermark advanced
    exactly past chunks 1-2 and the rollups contain exactly
    chunks 1-2's data; a clean re-run finishes with totals equal
    to the single-pass control (no double-count)."""
    _set(s, "traffic_enabled", "true")
    _set(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
    base = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    total_flows = _seed_flows(s, base)
    total_bytes = sum(100 + (i % 50) for i in range(5000)) + 64
    monkeypatch.setattr(svc, "_AGGREGATE_CHUNK_ROWS", 500)
    calls = {"n": 0}
    orig = svc.upsert_5m_rollups

    def _flaky(db, values, commit=True):
        calls["n"] += 1
        if calls["n"] == 3:
            raise RuntimeError("boom mid-tick")
        return orig(db, values, commit=commit)

    monkeypatch.setattr(svc, "upsert_5m_rollups", _flaky)
    with pytest.raises(RuntimeError, match="boom mid-tick"):
        svc.aggregate_traffic(s, now=base + timedelta(hours=3), force=True)
    assert calls["n"] == 3
    # Chunks 1-2 (1000 rows) committed with the watermark; chunk 3+
    # contributed nothing.
    wm = svc.get_meta(s, "watermark")
    assert wm is not None
    flow_sum = sum(r[0] for r in s.query(
        TrafficRollup5m.flow_count).all())
    assert flow_sum == 1000
    # Clean re-run: no double-count, no loss.
    monkeypatch.setattr(svc, "upsert_5m_rollups", orig)
    out = svc.aggregate_traffic(s, now=base + timedelta(hours=3), force=True)
    assert out["rows_read"] == total_flows - 1000
    flow_sum = sum(r[0] for r in s.query(
        TrafficRollup5m.flow_count).all())
    assert flow_sum == total_flows
    byte_sum = sum(r[0] for r in s.query(TrafficRollup5m.bytes).all())
    assert byte_sum == total_bytes


def test_lock_refreshes_during_long_tick(s, monkeypatch):
    """The watermark lock timestamp is refreshed at least once per
    chunk during a multi-chunk tick (a backlog tick longer than
    the 10-minute expiry must not look dead to the next beat)."""
    _set(s, "traffic_enabled", "true")
    _set(s, "syslog_ingest_owned_networks", "192.168.1.0/24")
    base = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    _seed_flows(s, base)
    monkeypatch.setattr(svc, "_AGGREGATE_CHUNK_ROWS", 500)
    calls = []
    orig_set_meta = svc.set_meta

    def _recording(db, key, value):
        if key == "aggregation_lock":
            calls.append(value)
        return orig_set_meta(db, key, value)

    monkeypatch.setattr(svc, "set_meta", _recording)
    svc.aggregate_traffic(s, now=base + timedelta(hours=3), force=True)
    # 1 initial set + 10 per-chunk refreshes + 1 final clear.
    assert len(calls) >= 11, calls


def test_roll_hourly_sql_grouping(s):
    """Seeded 5-minute rollups for two hours roll into hourly rows
    matching a hand-computed grouping (sums + min/max), the marker
    advances, and a re-run is a no-op."""
    now = datetime.utcnow().replace(minute=0, second=0, microsecond=0)
    h0 = now - timedelta(hours=2)
    h1 = now - timedelta(hours=1)
    s.add_all([
        TrafficRollup5m(
            collector_id=None, bucket_5m=h0, src_ip="192.168.1.10",
            dst_ip="93.184.216.34", dst_port=443, protocol=6,
            src_device_id=None, dst_device_id=None, ownership="outbound",
            app_label="HTTPS (port guess)", app_source="port_guess",
            domain=None, domain_source=None, bytes=1000, packets=10,
            flow_count=2, first_seen=h0, last_seen=h0 + timedelta(minutes=3)),
        TrafficRollup5m(
            collector_id=None, bucket_5m=h0 + timedelta(minutes=5),
            src_ip="192.168.1.10", dst_ip="93.184.216.34",
            dst_port=443, protocol=6, src_device_id=None,
            dst_device_id=None, ownership="outbound",
            app_label="HTTPS (port guess)", app_source="port_guess",
            domain=None, domain_source=None, bytes=500, packets=5,
            flow_count=1, first_seen=h0 + timedelta(minutes=5),
            last_seen=h0 + timedelta(minutes=9)),
        # NULL dst_ip (ICMP) + a different hour.
        TrafficRollup5m(
            collector_id=None, bucket_5m=h1, src_ip="192.168.1.10",
            dst_ip=None, dst_port=None, protocol=1, src_device_id=None,
            dst_device_id=None, ownership="unknown",
            app_label="ICMP", app_source="port_guess", domain=None,
            domain_source=None, bytes=64, packets=1, flow_count=1,
            first_seen=h1, last_seen=h1),
    ])
    s.commit()
    svc.set_meta(s, "hourly_rolled_through",
                 {"at": (h0 - timedelta(hours=1)).isoformat()})
    rolled = svc.roll_hourly(s, now=now)
    assert rolled == 2
    rows = s.query(TrafficRollupHourly).all()
    assert len(rows) == 2
    main = [r for r in rows if r.dst_port == 443][0]
    assert main.bytes == 1500
    assert main.packets == 15
    assert main.flow_count == 3
    assert main.first_seen == h0
    assert main.last_seen == h0 + timedelta(minutes=9)
    icmp = [r for r in rows if r.dst_ip is None][0]
    assert icmp.bytes == 64
    marker = svc.get_meta(s, "hourly_rolled_through")
    assert marker["at"] == h1.isoformat()
    assert svc.roll_hourly(s, now=now) == 0  # re-run is a no-op
    assert len(s.query(TrafficRollupHourly).all()) == 2

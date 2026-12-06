"""Traffic rollups (1.30.5, netflow-brief.md Rev. 2 §3.2/§3.3/§3.4/§4.2/§4.3).

The aggregator reads the EXISTING flow_records raw ring and writes
5-minute + hourly rollups with ownership / device match / app label /
domain computed at aggregation and stored. Tests run against the
SQLite test DB via SessionLocal (the conftest `db` fixture resets the
schema per test).
"""
import uuid
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, FlowRecord, Setting, SyslogMinuteRollup, TrafficRollup5m,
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


def _enable(s):
    _set(s, "traffic_enabled", "true")


def _owned(s, networks="192.168.1.0/24"):
    _set(s, "syslog_ingest_owned_networks", networks)


def _flow(s, src, dst, port=443, proto=6, byt=1000, pkts=10,
          created=None, exporter="192.168.1.1"):
    r = FlowRecord(src_ip=src, dst_ip=dst, dst_port=port, protocol=proto,
                   bytes=byt, packets=pkts,
                   created_at=created or datetime.utcnow(),
                   exporter_ip=exporter, flow_version="netflow5")
    s.add(r)
    s.commit()
    return r


def _device(s, ip, hostname="host"):
    d = Device(ip=ip, hostname=hostname, status="active")
    s.add(d)
    s.commit()
    return d


def _syslog_minute(s, src, dst, port, extra, minute=None):
    now = minute or datetime.utcnow()
    r = SyslogMinuteRollup(
        source_id=uuid.uuid4(), minute=now, src_ip=src, dst_ip=dst,
        dst_port=port, action="allow", protocol="udp",
        ownership="unknown", count=1, bytes=100,
        first_seen=now, last_seen=now, extra=extra)
    s.add(r)
    s.commit()
    return r


# --- §3.2: bucketing + upsert -------------------------------------------

def test_aggregation_buckets_and_sums(s):
    """Three flows on the same key sum bytes/packets/flows into ONE
    5-minute rollup; a different port or a different bucket is a
    separate row."""
    _enable(s)
    base = datetime.utcnow().replace(minute=10, second=5, microsecond=0)
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10, base)
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 2000, 5, base + timedelta(minutes=1))
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 500, 1, base + timedelta(minutes=2))
    _flow(s, "192.168.1.10", "93.184.216.34", 80, 6, 700, 7, base + timedelta(minutes=1))
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 900, 9,
          base + timedelta(minutes=6))  # next 5-minute bucket
    out = svc.aggregate_traffic(s, force=True)
    assert out["rows_read"] == 5
    assert out["rows_aggregated"] == 3
    rows = s.query(TrafficRollup5m).all()
    assert len(rows) == 3
    main = [r for r in rows if r.dst_port == 443 and r.bucket_5m.minute == 10][0]
    assert main.bytes == 3500
    assert main.packets == 16
    assert main.flow_count == 3
    assert main.first_seen == base
    assert main.last_seen == base + timedelta(minutes=2)


def test_upsert_adds_on_second_tick(s):
    """A second tick over the same bucket ADDS bytes — the upsert is
    an add, not a replace (the watermark means only new rows are
    read)."""
    _enable(s)
    base = datetime.utcnow().replace(minute=10, second=5, microsecond=0)
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10, base)
    svc.aggregate_traffic(s, force=True)
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 4000, 40,
          base + timedelta(minutes=3))
    out = svc.aggregate_traffic(s, force=True)
    assert out["rows_read"] == 1
    rows = s.query(TrafficRollup5m).all()
    assert len(rows) == 1
    assert rows[0].bytes == 5000
    assert rows[0].flow_count == 2


def test_disabled_without_force(s):
    """traffic_enabled off and no force: the tick does nothing and
    says so (status 'disabled')."""
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10)
    out = svc.aggregate_traffic(s)
    assert out["status"] == "disabled"
    assert s.query(TrafficRollup5m).count() == 0


def test_watermark_lock_skips(s):
    """A fresh aggregation_lock (under 10 minutes old) skips the
    tick — a tick never piles up on a running one."""
    _enable(s)
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10)
    svc.set_meta(s, "aggregation_lock", {"at": datetime.utcnow().isoformat()})
    out = svc.aggregate_traffic(s, force=True)
    assert out["status"] == "skipped"
    assert out["skipped"] is True
    assert s.query(TrafficRollup5m).count() == 0


# --- §3.2: device match + ownership --------------------------------------

def test_device_match_and_unknown_ip_stored(s):
    """A src IP in the inventory is stored with its device id; an
    unknown src IP is stored with NO device id — never dropped."""
    _enable(s)
    dev = _device(s, "192.168.1.10", "laptop")
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10)
    _flow(s, "192.168.1.99", "93.184.216.34", 443, 6, 2000, 20)
    svc.aggregate_traffic(s, force=True)
    rows = {r.src_ip: r for r in s.query(TrafficRollup5m).all()}
    assert rows["192.168.1.10"].src_device_id == dev.id
    assert rows["192.168.1.99"].src_device_id is None


def test_ownership_classification(s):
    """internal (owned->owned), outbound (owned->external), inbound
    (external->owned), unknown (a private address NOT in the owned
    list is never silently called owned or external)."""
    _enable(s)
    _owned(s, "192.168.1.0/24")
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "192.168.1.20", 445, 6, 100, 1, now)   # internal
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 100, 1, now)   # outbound
    _flow(s, "1.1.1.1", "192.168.1.10", 22, 6, 100, 1, now)          # inbound
    _flow(s, "10.9.9.9", "93.184.216.34", 443, 6, 100, 1, now)        # unknown
    svc.aggregate_traffic(s, force=True)
    rows = {(r.src_ip, r.dst_ip): r.ownership
            for r in s.query(TrafficRollup5m).all()}
    assert rows[("192.168.1.10", "192.168.1.20")] == "internal"
    assert rows[("192.168.1.10", "93.184.216.34")] == "outbound"
    assert rows[("1.1.1.1", "192.168.1.10")] == "inbound"
    assert rows[("10.9.9.9", "93.184.216.34")] == "unknown"


# --- §4.2/§4.3: app + domain joins ----------------------------------------

def test_port_guess_labelled_as_guess(s):
    """Tier 1: port 443 is 'HTTPS (port guess)' with app_source
    'port_guess' — the word 'guess' is in the label."""
    _enable(s)
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10)
    _flow(s, "192.168.1.10", "8.8.8.8", 53, 17, 500, 5)
    svc.aggregate_traffic(s, force=True)
    rows = {r.dst_ip: r for r in s.query(TrafficRollup5m).all()}
    assert rows["93.184.216.34"].app_label == "HTTPS (port guess)"
    assert rows["93.184.216.34"].app_source == "port_guess"
    assert rows["8.8.8.8"].app_label == "DNS (port guess)"
    assert rows["8.8.8.8"].domain is None  # no DNS/SNI record: bare IP


def test_suricata_join_overrides_guess_and_gives_domain(s):
    """Tier 2: a Suricata EVE tls record for the same
    (src, dst, port) in the same window wins over the port guess,
    and its SNI names the domain ('via TLS SNI' is stored as
    domain_source 'sni'). A port guess never overrides it."""
    _enable(s)
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10, now)
    _syslog_minute(s, "192.168.1.10", "93.184.216.34", 443,
                   {"suricata_app_proto": "tls",
                    "suricata_sni": "Example.COM"}, minute=now)
    svc.aggregate_traffic(s, force=True)
    row = s.query(TrafficRollup5m).one()
    # "tls" maps to HTTPS in _SURICATA_APP_NAMES — the observed
    # label names the app, not the protocol.
    assert row.app_label == "HTTPS (observed — Suricata)"
    assert row.app_source == "suricata"
    assert row.domain == "example.com"
    assert row.domain_source == "sni"


def test_dns_answer_join_gives_domain(s):
    """A Suricata dns record whose answers include the flow's
    destination names the domain ('via DNS' = domain_source 'dns')."""
    _enable(s)
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 1000, 10, now)
    _syslog_minute(s, "192.168.1.10", "93.184.216.34", 53,
                   {"suricata_qname": "example.com",
                    "suricata_dns_answers": ["93.184.216.34"]},
                   minute=now)
    svc.aggregate_traffic(s, force=True)
    row = s.query(TrafficRollup5m).one()
    assert row.domain == "example.com"
    assert row.domain_source == "dns"


# --- §3.3: retention + hourly roll ----------------------------------------

def test_roll_hourly_idempotent(s):
    """roll_hourly rolls completed hours once; a second call with
    the same clock returns 0 (the marker, not the upsert, makes it
    idempotent)."""
    _enable(s)
    now = datetime.utcnow().replace(minute=30, second=0, microsecond=0)
    bucket = (now - timedelta(hours=2)).replace(minute=0)
    r = TrafficRollup5m(
        bucket_5m=bucket, src_ip="192.168.1.10", dst_ip="93.184.216.34",
        dst_port=443, protocol=6, bytes=5000, packets=50, flow_count=5,
        first_seen=bucket, last_seen=bucket, ownership="outbound",
        app_label="HTTPS (port guess)", app_source="port_guess")
    s.add(r)
    s.commit()
    assert svc.roll_hourly(s, now) >= 1
    assert s.query(TrafficRollupHourly).count() == 1
    assert svc.roll_hourly(s, now) == 0
    assert s.query(TrafficRollupHourly).count() == 1
    assert s.query(TrafficRollupHourly).one().bytes == 5000


def test_purge_traffic_data(s):
    """5-minute rollups past traffic_5m_retention_days go; recent
    ones stay. The raw ring purge fires too (an 8-day-old flow
    record is past the 168h/7d ring)."""
    _enable(s)
    _set(s, "traffic_5m_retention_days", "90")
    _set(s, "traffic_hourly_retention_days", "365")
    _set(s, "traffic_raw_retention_hours", "168")
    _set(s, "traffic_raw_cap_rows", "1000000")
    now = datetime.utcnow()
    old = TrafficRollup5m(
        bucket_5m=now - timedelta(days=100), src_ip="192.168.1.10",
        dst_ip="93.184.216.34", dst_port=443, protocol=6, bytes=1,
        packets=1, flow_count=1, first_seen=now - timedelta(days=100),
        last_seen=now - timedelta(days=100), ownership="outbound",
        app_label="HTTPS (port guess)", app_source="port_guess")
    new = TrafficRollup5m(
        bucket_5m=now, src_ip="192.168.1.10", dst_ip="93.184.216.34",
        dst_port=443, protocol=6, bytes=1, packets=1, flow_count=1,
        first_seen=now, last_seen=now, ownership="outbound",
        app_label="HTTPS (port guess)", app_source="port_guess")
    s.add_all([old, new])
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 100, 1,
          now - timedelta(days=8))
    s.commit()
    out = svc.purge_traffic_data(s, now=now)
    assert out["rollups_5m_deleted"] == 1
    assert s.query(TrafficRollup5m).count() == 1
    assert out["raw_deleted_old"] == 1
    assert s.query(FlowRecord).count() == 0


# --- §3.4: disk guard ------------------------------------------------------

def test_disk_guard_levels():
    """Pure thresholds: <500 MiB = 2 (aggregation stops too),
    <2 GiB = 1 (raw capture stops, rollups continue), else 0."""
    assert svc.disk_guard_level(100 * 1024 ** 2) == 2
    assert svc.disk_guard_level(499 * 1024 ** 2) == 2
    assert svc.disk_guard_level(1024 ** 3) == 1
    assert svc.disk_guard_level(2 * 1024 ** 3) == 0
    assert svc.disk_guard_level(5 * 1024 ** 3) == 0


def test_check_disk_guard_records_level(s):
    """check_disk_guard reads the real disk (this VM has room) and
    records level 0 in traffic_meta."""
    out = svc.check_disk_guard(s)
    assert out["level"] == 0
    assert svc.get_meta(s, "disk_guard") is None or \
        svc.get_meta(s, "disk_guard").get("level") == 0


# --- queries ---------------------------------------------------------------

def test_list_rollups_order_and_filters(s):
    """Deterministic order (bucket desc, bytes desc, src, dst,
    port); filters narrow the rows."""
    _enable(s)
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 5000, 50, now)
    _flow(s, "192.168.1.11", "8.8.8.8", 53, 17, 100, 1, now)
    svc.aggregate_traffic(s, force=True)
    rows, total = svc.list_rollups(s)
    assert total == 2
    assert [r["src_ip"] for r in rows] == ["192.168.1.10", "192.168.1.11"]
    assert svc.list_rollups(s, src_ip="192.168.1.11")[0][0]["dst_ip"] == "8.8.8.8"
    assert svc.list_rollups(s, dst_port=53)[0][0]["src_ip"] == "192.168.1.11"
    # No owned networks are set here, so both rows are "unknown" —
    # an outbound filter matches nothing.
    assert svc.list_rollups(s, ownership="outbound")[0] == []


def test_overview_totals(s):
    """overview sums bytes/packets/flows and ranks talkers/apps/
    domains over the range."""
    _enable(s)
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 5000, 50, now)
    _flow(s, "192.168.1.10", "8.8.8.8", 53, 17, 100, 1, now)
    svc.aggregate_traffic(s, force=True)
    ov = svc.overview(s)
    assert ov["total_bytes"] == 5100
    assert ov["total_packets"] == 51
    assert ov["total_flows"] == 2
    assert ov["top_talkers"][0]["src_ip"] == "192.168.1.10"
    assert ov["top_apps"][0]["app_label"] == "HTTPS (port guess)"


def test_unidentified_devices(s):
    """Unidentified = src IPs with no inventory device, minus the
    ignored list. A known device never appears."""
    _enable(s)
    _device(s, "192.168.1.10", "laptop")
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 100, 1, now)
    _flow(s, "192.168.1.99", "93.184.216.34", 443, 6, 200, 2, now)
    svc.aggregate_traffic(s, force=True)
    found = svc.unidentified_devices(s)
    assert [u["ip"] for u in found] == ["192.168.1.99"]
    assert found[0]["bytes"] == 200
    assert found[0]["top_ports"] == [443]
    svc.set_ignored_ips(s, ["192.168.1.99"])
    assert svc.unidentified_devices(s) == []


def test_device_traffic(s):
    """Per-host view: bytes in/out, top apps, top destinations,
    series — fed by the rollups, not raw rows."""
    _enable(s)
    dev = _device(s, "192.168.1.10", "laptop")
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 5000, 50, now)
    _flow(s, "93.184.216.34", "192.168.1.10", 443, 6, 500, 5, now)
    svc.aggregate_traffic(s, force=True)
    dt = svc.device_traffic(s, dev.id)
    assert dt["total_bytes"] == 5500
    assert dt["bytes_out"] == 5000
    assert dt["bytes_in"] == 500
    assert dt["top_apps"][0]["app_label"] == "HTTPS (port guess)"
    assert dt["top_destinations"][0]["dst_ip"] == "93.184.216.34"


def test_exec_summary(s):
    """Executive one-liner data: busiest device (name + GB), top
    app, IOC flow-match counts (zero here — no IOC data)."""
    _enable(s)
    dev = _device(s, "192.168.1.10", "laptop")
    now = datetime.utcnow()
    _flow(s, "192.168.1.10", "93.184.216.34", 443, 6, 2 * 1024 ** 3, 1, now)
    svc.aggregate_traffic(s, force=True)
    summ = svc.traffic_exec_summary(s)
    assert summ["busiest_device"] == "laptop"
    assert summ["busiest_gb"] == 2.0
    assert summ["top_application"] == "HTTPS (port guess)"
    assert summ["ioc_flow_matches"] == 0
    assert summ["ioc_flow_critical"] == 0

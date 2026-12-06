"""IOC matching on traffic flows (1.30.5, netflow-brief.md Rev. 2 §5.1).

Flow whose destination IP or domain is in the local IOC cache raises
a finding with source="misp-ioc", same as syslog matches — against
Mo's device, never against the IOC's own address. Gates: the IOC
feature (ioc_enabled) AND the traffic toggle (traffic_ioc_matching).
Newest-first, 24h window, CIDR index, dedup one finding per device
per IOC, allowlist respected, private addresses never matched.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    Device, Setting, TrafficRollup5m, VulnerabilityFinding,
)
from backend.app.services import ioc


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("IOC_CACHE_PATH", str(tmp_path / "ioc_cache.json"))
    monkeypatch.setenv("IOC_EXPORT_DIR", str(tmp_path / "exports"))
    monkeypatch.setenv("CVE_WATCH_CACHE_PATH",
                       str(tmp_path / "cve_watch_cache.json"))
    ioc._CACHE = None
    yield
    ioc._CACHE = None


def _indicator(value, ioc_type, feeds=("circl",), first_seen="2026-08-14",
               campaign=None, family=None, c2=False):
    return {"value": value, "type": ioc_type, "feeds": list(feeds),
            "first_seen": first_seen, "last_seen": first_seen,
            "context": {"family": family, "campaign": campaign,
                        "event_info": "Maltrail IOC for 2026-08-14"},
            "c2_or_botnet": c2}


def _cache(indicators, fetched_at=None):
    ts = fetched_at or datetime.now(timezone.utc).isoformat()
    return {
        "version": 1,
        "fetched_at": ts,
        "feeds": {"circl": {"fetched_at": ts, "count": len(indicators),
                            "error": None}},
        "warning_lists": {"fetched_at": None, "ips": [], "cidrs": [],
                          "domains": [], "counts": {}, "errors": {},
                          "note": ""},
        "indicators": {r["value"]: r for r in indicators},
        "suppressed_count": 0, "size_bytes": 0}


def _empty_allowlist():
    return {"ips": set(), "cidrs": [], "domains": set()}


def _seed(db, host="192.168.1.10"):
    s = SessionLocal()
    try:
        s.add(Device(ip=host, hostname="ws-01", status="active"))
        s.commit()
    finally:
        s.close()


def _rollup(db, src, dst, domain=None, byt=5000, bucket=None,
            src_dev=None, dst_dev=None):
    s = SessionLocal()
    try:
        now = bucket or datetime.utcnow()
        s.add(TrafficRollup5m(
            bucket_5m=now, src_ip=src, dst_ip=dst, dst_port=443,
            protocol=6, bytes=byt, packets=50, flow_count=5,
            first_seen=now, last_seen=now, ownership="outbound",
            app_label="HTTPS (port guess)", app_source="port_guess",
            domain=domain, domain_source="sni" if domain else None,
            src_device_id=src_dev, dst_device_id=dst_dev))
        s.commit()
    finally:
        s.close()


def _set(db, key, value):
    s = SessionLocal()
    try:
        row = s.query(Setting).filter(Setting.key == key).first()
        if row is None:
            s.add(Setting(key=key, value=value))
        else:
            row.value = value
        s.commit()
    finally:
        s.close()


def _findings(db, source="misp-ioc"):
    s = SessionLocal()
    try:
        q = s.query(VulnerabilityFinding)
        if source:
            q = q.filter(VulnerabilityFinding.source == source)
        return [{"host": f.host, "name": f.name, "severity": f.severity,
                 "matched_at": f.matched_at, "description": f.description,
                 "template_id": f.template_id, "module": f.module,
                 "archived": f.archived} for f in q.all()]
    finally:
        s.close()


def _run(db, cache):
    s = SessionLocal()
    try:
        return ioc.run_matcher(s, cache, allowlist=_empty_allowlist(),
                               alert=False)
    finally:
        s.close()


# A globally routable address (is_public_ip() uses ip.is_global —
# documentation ranges like 203.0.113.0/24 are NOT public and never
# match, same rule as the syslog matcher tests).
BAD_IP = "176.120.22.24"


def test_traffic_ip_match_creates_finding(db):
    """A flow to a cached bad IP raises ONE finding against the
    device — never against the IOC's own address — with the flow
    summary (bytes, first/last seen) in matched_at, not a scan
    reference."""
    _seed(db)
    _rollup(db, "192.168.1.10", BAD_IP, byt=123456)
    cache = _cache([_indicator(BAD_IP, "ip", campaign="Locky")])
    result = _run(db, cache)
    assert result["findings_created"] == 1
    rows = _findings(db)
    assert len(rows) == 1
    row = rows[0]
    assert row["host"] == "192.168.1.10"
    assert row["name"] == f"Known bad address: {BAD_IP}"
    assert row["template_id"] == "misp-ioc/ip"
    assert row["severity"] == "high"
    assert "traffic flows: 123,456 bytes" in row["matched_at"]
    assert "It was seen in this device's traffic flows." in row["description"]


def test_traffic_match_only_inside_24h_window(db):
    """Newest-first with a 24h window: a rollup 25 hours old does
    NOT match; one from an hour ago does."""
    _seed(db)
    _rollup(db, "192.168.1.10", BAD_IP,
            bucket=datetime.utcnow() - timedelta(hours=25))
    cache = _cache([_indicator(BAD_IP, "ip")])
    assert _run(db, cache)["findings_created"] == 0
    assert _findings(db) == []
    _rollup(db, "192.168.1.10", BAD_IP,
            bucket=datetime.utcnow() - timedelta(hours=1))
    assert _run(db, cache)["findings_created"] == 1


def test_traffic_cidr_match(db):
    """CIDR containment: the destination falls inside a cached
    /24, so it matches with the CIDR template."""
    _seed(db)
    _rollup(db, "192.168.1.10", "176.120.22.99")
    cache = _cache([_indicator("176.120.22.0/24", "cidr")])
    assert _run(db, cache)["findings_created"] == 1
    assert _findings(db)[0]["template_id"] == "misp-ioc/cidr"


def test_traffic_domain_match(db):
    """A rollup whose domain is in the cache matches on the domain
    — the finding is against the device that talked to it."""
    _seed(db)
    _rollup(db, "192.168.1.10", "93.184.216.34",
            domain="evil.example.com")
    cache = _cache([_indicator("evil.example.com", "domain")])
    assert _run(db, cache)["findings_created"] == 1
    row = _findings(db)[0]
    assert row["host"] == "192.168.1.10"
    assert row["template_id"] == "misp-ioc/domain"


def test_traffic_dedup_one_finding_per_device_per_ioc(db):
    """Running the matcher twice does not create a second finding
    for the same device + IOC — the second run updates the note
    ('also seen in traffic flows') instead."""
    _seed(db)
    _rollup(db, "192.168.1.10", BAD_IP)
    cache = _cache([_indicator(BAD_IP, "ip")])
    assert _run(db, cache)["findings_created"] == 1
    result = _run(db, cache)
    assert result["findings_created"] == 0
    assert result["findings_updated"] == 1
    rows = _findings(db)
    assert len(rows) == 1
    assert "Also seen in traffic flows." in rows[0]["description"]


def test_traffic_match_appends_note_to_existing_finding(db):
    """A flow match to an IOC that already has a finding (from a
    richer origin — here the finding's own evidence) still updates
    the note, even though the richer candidate wins dedup."""
    _seed(db)
    s = SessionLocal()
    try:
        s.add(VulnerabilityFinding(
            host="192.168.1.10", template_id="misp-ioc/ip",
            name=f"Known bad address: {BAD_IP}", severity="high",
            source="misp-ioc", reference=f"Hit {BAD_IP} in the logs",
            matched_at=f"{BAD_IP} · first seen 14 August 2026",
            description="Seen in the logs."))
        s.commit()
    finally:
        s.close()
    _rollup(db, "192.168.1.10", BAD_IP)
    cache = _cache([_indicator(BAD_IP, "ip")])
    result = _run(db, cache)
    assert result["findings_created"] == 0
    rows = _findings(db)
    assert len(rows) == 1
    assert "Also seen in traffic flows." in rows[0]["description"]


def test_traffic_allowlisted_ioc_no_finding(db):
    """An IOC on the allowlist produces no finding, even with a
    matching flow."""
    _seed(db)
    _rollup(db, "192.168.1.10", BAD_IP)
    cache = _cache([_indicator(BAD_IP, "ip")])
    s = SessionLocal()
    try:
        result = ioc.run_matcher(
            s, cache, allowlist={"ips": {BAD_IP}, "cidrs": [],
                                 "domains": set()}, alert=False)
    finally:
        s.close()
    assert result["findings_created"] == 0
    assert _findings(db) == []


def test_traffic_private_destination_never_matched(db):
    """A flow to a private address is never matched, even if the
    cache (absurdly) lists that address."""
    _seed(db)
    _rollup(db, "192.168.1.10", "192.168.1.99")
    cache = _cache([_indicator("192.168.1.99", "ip")])
    assert _run(db, cache)["findings_created"] == 0
    assert _findings(db) == []


def test_traffic_clean_ip_no_finding(db):
    """A flow to an address NOT in the cache (and not warning-
    listed) produces no finding — matches should be rare, zero
    most nights."""
    _seed(db)
    _rollup(db, "192.168.1.10", "8.8.8.8")
    cache = _cache([_indicator(BAD_IP, "ip")])
    assert _run(db, cache)["findings_created"] == 0
    assert _findings(db) == []


def test_traffic_ioc_matching_toggle_off(db):
    """traffic_ioc_matching off: the inner gate stops flow matching
    even though the matcher itself runs."""
    _seed(db)
    _rollup(db, "192.168.1.10", BAD_IP)
    _set(db, "traffic_ioc_matching", "false")
    cache = _cache([_indicator(BAD_IP, "ip")])
    assert _run(db, cache)["findings_created"] == 0
    assert _findings(db) == []


def test_ioc_feature_off_is_a_noop(db):
    """ioc_enabled off: run_ioc_step is a no-op 'ok' row — no
    matching, no findings, whatever the traffic toggle says."""
    _seed(db)
    _rollup(db, "192.168.1.10", BAD_IP)
    _set(db, "ioc_enabled", "false")
    s = SessionLocal()
    try:
        out = ioc.run_ioc_step(s)
    finally:
        s.close()
    assert out["enabled"] is False
    assert out["findings_created"] == 0
    assert _findings(db) == []

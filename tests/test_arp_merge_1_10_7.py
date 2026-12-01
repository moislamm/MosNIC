"""1.10.7 ARP-sync merge tests (brief §4.2 rules 1–6) on the scratch
test DB. Test IPs are 192.168.99.x — RFC1918, never the real
inventory. The `db` fixture drops/creates every table per test.

The fetch layer is stubbed at the ``arp_sync.fetch_rows_for_source``
boundary (monkeypatched to return canned ``FetchResult`` rows) so
these tests exercise the merge + run-row + audit behaviour only;
the real clients are covered by test_arp_stubs_1_10_7.py.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import ArpEntry, ArpSource, ArpSyncRun, AuditLog, Device
from backend.app.services.arp_clients import ArpClientError, ArpRow, FetchResult
from backend.app.services import arp_sync
from backend.app.services.arp_sync import (
    list_conflicts,
    resolve_conflict,
    run_sync_for_source,
    sync_all_sources,
)
from backend.app.services.secrets import encrypt_secret

PI_MAC = "B8:27:EB:00:11:22"          # seeded Raspberry Pi prefix (OUI test)
PI_VENDOR = "Raspberry Pi Foundation"
CISCO_MAC = "E8:0A:B9:12:34:56"


def _db():
    return SessionLocal()


def _source(db, name="opnsense-main", kind="opnsense", method="api",
            host="192.168.1.1", priority=0, enabled=True, secret="stub-secret"):
    src = ArpSource(name=name, kind=kind, method=method, host=host,
                    port=443, api_key="stub-key",
                    secret_encrypted=encrypt_secret(secret) if secret else None,
                    enabled=enabled, priority=priority)
    db.add(src)
    db.commit()
    db.refresh(src)
    return src


def _device(db, ip, mac=None, hostname=None):
    dev = Device(ip=ip, mac_address=mac, hostname=hostname, status="active")
    db.add(dev)
    db.commit()
    db.refresh(dev)
    return dev


def _stub_fetch(monkeypatch, rows, skipped=0, note=None):
    result = FetchResult(rows=[ArpRow(**r) if isinstance(r, dict) else r
                               for r in rows],
                         rows_skipped=skipped, note=note)
    monkeypatch.setattr(arp_sync, "fetch_rows_for_source",
                        lambda source, **kw: result)
    return result


def _run(db, source, **kw):
    return run_sync_for_source(db, source, triggered_by=kw.get("by", "test"))


# --- rule 1: fill ------------------------------------------------------------

def test_merge_rule1_fills_mac_and_vendor(db, monkeypatch):
    s = _db()
    src = _source(s)
    dev = _device(s, "192.168.99.10")
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.10", "mac": PI_MAC,
                               "interface": "lan"}])
    run = _run(s, src)
    assert run.status == "completed"
    assert (run.rows_seen, run.rows_new_mac, run.rows_updated,
            run.rows_conflicted) == (1, 1, 0, 0)
    s.refresh(dev)
    assert dev.mac_address == PI_MAC
    assert dev.mac_vendor == PI_VENDOR  # real OUI lookup, not guessed
    entry = s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.10").one()
    assert entry.mac == PI_MAC and entry.interface == "lan"
    assert entry.conflict_status is None
    audit = s.query(AuditLog).filter(AuditLog.action == "arp_sync_completed").all()
    assert len(audit) == 1
    assert "192.168.99.10" not in audit[0].description  # description is counts-only
    s.close()


def test_merge_rule1_unknown_oui_leaves_vendor_null(db, monkeypatch):
    s = _db()
    src = _source(s)
    dev = _device(s, "192.168.99.11")
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.11", "mac": "DE:AD:BE:EF:00:01"}])
    _run(s, src)
    s.refresh(dev)
    assert dev.mac_address == "DE:AD:BE:EF:00:01"
    assert dev.mac_vendor is None  # unknown OUI: NULL, never guessed
    s.close()


def test_merge_hostname_filled_only_where_empty(db, monkeypatch):
    s = _db()
    src = _source(s)
    named = _device(s, "192.168.99.12", hostname="scan-found-name")
    unnamed = _device(s, "192.168.99.13")
    _stub_fetch(monkeypatch, [
        {"ip": "192.168.99.12", "mac": PI_MAC, "hostname": "dhcp-name"},
        {"ip": "192.168.99.13", "mac": CISCO_MAC, "hostname": "dhcp-name-2"},
    ])
    _run(s, src)
    s.refresh(named)
    s.refresh(unnamed)
    assert named.hostname == "scan-found-name"  # DHCP never overwrites a scan hostname
    assert unnamed.hostname == "dhcp-name-2"
    s.close()


# --- rule 2: touch -----------------------------------------------------------

def test_merge_rule2_same_mac_touches_and_fills_vendor(db, monkeypatch):
    s = _db()
    src = _source(s)
    dev = _device(s, "192.168.99.14", mac=PI_MAC)  # vendor missing
    dev.last_seen = datetime.utcnow() - timedelta(hours=2)
    s.commit()
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.14", "mac": "b8:27:eb:00:11:22"}])
    run = _run(s, src)
    assert (run.rows_updated, run.rows_new_mac) == (1, 0)
    s.refresh(dev)
    assert dev.mac_address == PI_MAC
    assert dev.mac_vendor == PI_VENDOR  # filled on touch
    assert dev.last_seen > datetime.utcnow() - timedelta(minutes=1)
    s.close()


def test_merge_second_sync_is_idempotent(db, monkeypatch):
    s = _db()
    src = _source(s)
    _device(s, "192.168.99.15")
    rows = [{"ip": "192.168.99.15", "mac": PI_MAC}]
    _stub_fetch(monkeypatch, rows)
    first = _run(s, src)
    assert (first.rows_new_mac, first.rows_updated) == (1, 0)
    second = _run(s, src)
    assert (second.rows_new_mac, second.rows_updated, second.rows_conflicted) == (0, 1, 0)
    assert s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.15").count() == 1
    assert s.query(Device).filter(Device.ip == "192.168.99.15").count() == 1
    s.close()


# --- rules 3 + 4: conflict, scan MAC never overwritten -----------------------

def test_merge_rule3_conflict_keeps_stored_mac(db, monkeypatch):
    s = _db()
    src = _source(s)
    dev = _device(s, "192.168.99.16", mac=CISCO_MAC)
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.16", "mac": PI_MAC}])
    run = _run(s, src)
    assert run.rows_conflicted == 1
    s.refresh(dev)
    assert dev.mac_address == CISCO_MAC  # kept, not overwritten
    entry = s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.16").one()
    assert entry.conflict_status == "pending"
    conflicts = list_conflicts(s)
    assert len(conflicts) == 1
    assert conflicts[0]["ip"] == "192.168.99.16"
    assert conflicts[0]["stored_mac"] == CISCO_MAC
    assert conflicts[0]["new_mac"] == PI_MAC
    assert conflicts[0]["source_name"] == "opnsense-main"
    assert conflicts[0]["stored_mac_origin"] == "scan"  # no ARP entry matches it
    s.close()


def test_merge_rule4_scan_mac_never_overwritten(db, monkeypatch):
    # Simulate a scan-derived MAC: the device has a MAC no ARP row
    # ever supplied. Syncing a different MAC must conflict, never
    # silently rewrite it (there is no provenance column — rule 3
    # IS the enforcement; see arp_sync module docstring).
    s = _db()
    src = _source(s)
    dev = _device(s, "192.168.99.17", mac="00:1B:63:AA:BB:CC")  # Apple, scan-found
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.17", "mac": PI_MAC}])
    run = _run(s, src)
    assert run.rows_conflicted == 1 and run.rows_new_mac == 0
    s.refresh(dev)
    assert dev.mac_address == "00:1B:63:AA:BB:CC"
    assert dev.mac_vendor is None  # untouched — no vendor rewrite either
    s.close()


def test_merge_rule5_ip_reuse_two_sources_one_device(db, monkeypatch):
    s = _db()
    src1 = _source(s, name="router-a", priority=0)
    src2 = _source(s, name="router-b", priority=1)
    dev = _device(s, "192.168.99.18", mac=PI_MAC)
    calls = {"n": 0}

    def fetch(source, **kw):
        calls["n"] += 1
        mac = PI_MAC if source.name == "router-a" else CISCO_MAC
        return FetchResult(rows=[ArpRow(ip="192.168.99.18", mac=mac,
                                        interface="lan")])
    monkeypatch.setattr(arp_sync, "fetch_rows_for_source", fetch)
    runs = sync_all_sources(s, triggered_by="test")
    assert [r.status for r in runs] == ["completed", "completed"]
    assert runs[0].rows_updated == 1 and runs[1].rows_conflicted == 1
    assert s.query(Device).filter(Device.ip == "192.168.99.18").count() == 1
    s.refresh(dev)
    assert dev.mac_address == PI_MAC  # one device row, stored MAC kept
    assert s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.18").count() == 2
    assert len(list_conflicts(s)) == 1
    s.close()


# --- rule 6: stale rows never delete -----------------------------------------

def test_merge_rule6_stale_rows_never_delete(db, monkeypatch):
    s = _db()
    src = _source(s)
    dev = _device(s, "192.168.99.19", mac=PI_MAC)
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.19", "mac": PI_MAC}])
    _run(s, src)
    # Next sync sees nothing at all (host aged out of the ARP table).
    _stub_fetch(monkeypatch, [], note="the ARP table is empty right now")
    run = _run(s, src)
    assert run.status == "completed" and run.rows_seen == 0
    assert s.query(Device).filter(Device.ip == "192.168.99.19").count() == 1
    s.refresh(dev)
    assert dev.mac_address == PI_MAC  # MAC not cleared
    entry = s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.19").one()
    assert entry.mac == PI_MAC  # entry row kept, only last_seen stops advancing
    s.close()


def test_merge_unknown_ip_creates_entry_only_no_device(db, monkeypatch):
    s = _db()
    src = _source(s)
    assert s.query(Device).count() == 0
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.20", "mac": PI_MAC}])
    run = _run(s, src)
    assert run.rows_seen == 1 and run.rows_new_mac == 0
    assert s.query(Device).count() == 0  # brief §7.3: no device created
    assert s.query(ArpEntry).filter(ArpEntry.ip == "192.168.99.20").count() == 1
    s.close()


def test_merge_wan_row_scoped_out(db, monkeypatch):
    s = _db()
    src = _source(s)
    dev = _device(s, "192.168.99.21")
    _stub_fetch(monkeypatch, [
        {"ip": "192.168.99.21", "mac": PI_MAC},
        {"ip": "203.0.113.1", "mac": CISCO_MAC, "interface": "wan"},  # ISP gateway
        {"ip": "8.8.8.8", "mac": "00:11:22:33:44:55"},
    ])
    run = _run(s, src)
    assert run.rows_seen == 3 and run.rows_skipped == 2
    assert s.query(ArpEntry).filter(ArpEntry.ip == "203.0.113.1").count() == 0
    assert s.query(ArpEntry).filter(ArpEntry.ip == "8.8.8.8").count() == 0
    s.refresh(dev)
    assert dev.mac_address == PI_MAC
    s.close()


# --- conflicts: resolve ------------------------------------------------------

def _conflicted(db, monkeypatch, ip="192.168.99.22"):
    s = db
    src = _source(s)
    dev = _device(s, ip, mac=CISCO_MAC)
    _stub_fetch(monkeypatch, [{"ip": ip, "mac": PI_MAC}])
    _run(s, src)
    entry = s.query(ArpEntry).filter(ArpEntry.ip == ip).one()
    return src, dev, entry


def test_resolve_conflict_accept_overwrites_and_fills_vendor(db, monkeypatch):
    s = _db()
    _src, dev, entry = _conflicted(s, monkeypatch)
    out = resolve_conflict(s, str(entry.id), "accept", "admin")
    assert out["conflict_status"] == "accepted"
    s.refresh(dev)
    assert dev.mac_address == PI_MAC
    assert dev.mac_vendor == PI_VENDOR
    s.refresh(entry)
    assert entry.conflict_status == "accepted"
    audit = s.query(AuditLog).filter(AuditLog.action == "arp_conflict_resolved").all()
    assert len(audit) == 1 and PI_MAC in audit[0].description
    assert len(list_conflicts(s)) == 0
    s.close()


def test_resolve_conflict_keep_does_not_re_raise(db, monkeypatch):
    s = _db()
    src, dev, entry = _conflicted(s, monkeypatch)
    out = resolve_conflict(s, str(entry.id), "keep", "admin")
    assert out["conflict_status"] == "kept"
    s.refresh(dev)
    assert dev.mac_address == CISCO_MAC  # stored MAC stands
    # Next sync with the SAME differing MAC must not re-raise.
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.22", "mac": PI_MAC}])
    run = _run(s, src)
    assert run.rows_conflicted == 0
    assert list_conflicts(s) == []
    s.refresh(entry)
    assert entry.conflict_status == "kept"
    s.close()


def test_resolve_conflict_keep_then_new_mac_re_raises(db, monkeypatch):
    s = _db()
    src, dev, entry = _conflicted(s, monkeypatch)
    resolve_conflict(s, str(entry.id), "keep", "admin")
    # A DIFFERENT new MAC is a new disagreement — it must re-raise.
    _stub_fetch(monkeypatch, [{"ip": "192.168.99.22", "mac": "00:1B:63:AA:BB:CC"}])
    run = _run(s, src)
    assert run.rows_conflicted == 1
    assert len(list_conflicts(s)) == 1
    s.close()


def test_resolve_conflict_rejects_bad_action_and_id(db, monkeypatch):
    s = _db()
    _src, _dev, entry = _conflicted(s, monkeypatch)
    with pytest.raises(ValueError):
        resolve_conflict(s, str(entry.id), "delete", "admin")
    with pytest.raises(ValueError):
        resolve_conflict(s, str(uuid.uuid4()), "accept", "admin")
    with pytest.raises(ValueError):
        resolve_conflict(s, "not-a-uuid", "accept", "admin")
    s.close()


# --- failure isolation + idempotency + secret hygiene ------------------------

def test_sync_failure_fails_only_that_run_and_keeps_good_data(db, monkeypatch):
    s = _db()
    good = _source(s, name="good", priority=0)
    bad = _source(s, name="bad", priority=1, secret="TOPSECRET-VALUE-12345")

    def fetch(source, **kw):
        if source.name == "bad":
            # The error text itself contains the secret: the scrub
            # must strip it before it reaches the run row / audit.
            raise ArpClientError("auth failed for password TOPSECRET-VALUE-12345")
        return FetchResult(rows=[ArpRow(ip="192.168.99.23", mac=PI_MAC)])
    monkeypatch.setattr(arp_sync, "fetch_rows_for_source", fetch)
    _device(s, "192.168.99.23")
    runs = sync_all_sources(s, triggered_by="test")
    assert [r.status for r in runs] == ["completed", "failed"]
    bad_run = runs[1]
    assert "TOPSECRET-VALUE-12345" not in (bad_run.error or "")
    assert bad_run.rows_seen == 0
    s.refresh(bad)
    assert bad.last_sync_status == "failed"
    assert bad.last_sync_at is None  # last good sync time untouched (never was one)
    assert "TOPSECRET-VALUE-12345" not in (bad.last_error or "")
    audit = s.query(AuditLog).filter(AuditLog.action == "arp_sync_failed").all()
    assert len(audit) == 1
    assert "TOPSECRET-VALUE-12345" not in (audit[0].description or "")
    # The good source's data is untouched by the bad source's failure.
    dev = s.query(Device).filter(Device.ip == "192.168.99.23").one()
    assert dev.mac_address == PI_MAC
    s.close()


def test_run_sync_twice_does_not_create_two_running_rows(db, monkeypatch):
    s = _db()
    src = _source(s)
    stale = ArpSyncRun(source_id=src.id, status="running",
                       started_at=datetime.utcnow())
    s.add(stale)
    s.commit()
    calls = {"n": 0}

    def fetch(source, **kw):
        calls["n"] += 1
        return FetchResult(rows=[])
    monkeypatch.setattr(arp_sync, "fetch_rows_for_source", fetch)
    run = _run(s, src)
    assert run.id == stale.id  # the existing running row is returned
    assert calls["n"] == 0  # the fetch never ran
    assert s.query(ArpSyncRun).filter(
        ArpSyncRun.source_id == src.id, ArpSyncRun.status == "running").count() == 1
    s.close()


def test_sync_all_sources_respects_priority_and_enabled(db, monkeypatch):
    s = _db()
    order = []

    def fetch(source, **kw):
        order.append(source.name)
        return FetchResult(rows=[])
    monkeypatch.setattr(arp_sync, "fetch_rows_for_source", fetch)
    _source(s, name="low-prio", priority=10)
    _source(s, name="high-prio", priority=0)
    _source(s, name="disabled", priority=-1, enabled=False)
    runs = sync_all_sources(s, triggered_by="test")
    assert order == ["high-prio", "low-prio"]
    assert len(runs) == 2
    s.close()


def test_due_sources_interval_filter(db):
    from backend.app.services.arp_sync import due_sources
    s = _db()
    never = _source(s, name="never", priority=0)
    recent = _source(s, name="recent", priority=1)
    recent.last_sync_at = datetime.utcnow() - timedelta(minutes=2)
    overdue = _source(s, name="overdue", priority=2, )
    overdue.last_sync_at = datetime.utcnow() - timedelta(minutes=30)
    overdue.interval_minutes = 60  # not due for another 30 min
    short = _source(s, name="short", priority=3)
    short.last_sync_at = datetime.utcnow() - timedelta(minutes=6)
    short.interval_minutes = 5  # due (min 5 enforced)
    s.commit()
    due = [x.name for x in due_sources(s)]
    assert due == ["never", "short"]
    s.close()


def test_beat_task_syncs_due_sources(db, monkeypatch):
    """The Celery beat task body (worker/celery_app.py sync_arp_tables)
    runs locally via .run() — due sources sync, not-due ones skip."""
    from worker.celery_app import sync_arp_tables
    s = _db()
    due_src = _source(s, name="beat-due", priority=0)
    idle_src = _source(s, name="beat-idle", priority=1)
    idle_src.last_sync_at = datetime.utcnow() - timedelta(minutes=2)
    s.commit()
    _device(s, "192.168.99.24")
    monkeypatch.setattr(
        arp_sync, "fetch_rows_for_source",
        lambda source, **kw: FetchResult(
            rows=[ArpRow(ip="192.168.99.24", mac=PI_MAC)]))
    result = sync_arp_tables.run()
    assert result["status"] == "ok"
    assert [r["source"] for r in result["runs"]] == ["beat-due"]
    assert result["runs"][0]["status"] == "completed"
    assert s.query(Device).filter(Device.ip == "192.168.99.24").one().mac_address == PI_MAC
    s.close()

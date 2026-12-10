"""WS-A: rogue device alerts + change timeline.

Covers: first-seen device records a "new_device" history event and
fires a rogue_device notification (gated by rogue_alerts_enabled);
migration 0011 backfills trusted=True for pre-existing devices;
trust / untrust / bulk-trust endpoints + ?trusted= filter; the
/timeline aggregation, filters and period summary.
"""
import importlib.util
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _session():
    from backend.app.database import SessionLocal
    return SessionLocal()


def _make_device(ip, trusted=False):
    from backend.app.models import Device
    db = _session()
    d = Device(ip=ip, hostname=f"host-{ip}", status="active", trusted=trusted)
    db.add(d)
    db.commit()
    db.refresh(d)
    db.close()
    return d


# --- Rogue detection in the scanner -------------------------------------

def test_first_seen_device_records_new_device_and_notifies(client, auth_headers, monkeypatch):
    """A first-seen device gets a new_device history event, starts
    untrusted, and triggers a rogue_device notification."""
    from backend.app.services import notifications as notif_mod
    from scanner.nmap_runner import _upsert_results

    calls = []
    monkeypatch.setattr(
        notif_mod, "deliver_event_notifications",
        lambda db, event, payload: calls.append((event, payload)) or {"delivered": 1, "event": event})

    db = _session()
    scan = SimpleNamespace(id=uuid.uuid4(), scan_type="standard", ports=None,
                           targets=["192.168.1.0/24"])
    summary = _upsert_results(db, scan, {"hosts": [{
        "ip": "192.168.1.99", "hostname": "rogue-host", "mac": None,
        "mac_vendor": None, "os_name": None, "os_confidence": None,
        "ports": []}]})
    assert summary["new_hosts"] == 1

    from backend.app.models import Device, DeviceHistory
    dev = db.query(Device).filter(Device.ip == "192.168.1.99").first()
    assert dev is not None
    assert dev.trusted is False  # new devices start untrusted
    events = [h.event_type for h in
              db.query(DeviceHistory).filter(DeviceHistory.device_id == dev.id).all()]
    assert "new_device" in events
    db.close()

    assert len(calls) == 1
    event, payload = calls[0]
    assert event == "rogue_device"
    assert payload["ip"] == "192.168.1.99"


def test_rogue_alert_disabled_setting_suppresses_notification(client, auth_headers, monkeypatch):
    """rogue_alerts_enabled=false: history is still recorded, but no
    notification fires."""
    from backend.app.models import Setting
    from backend.app.services import notifications as notif_mod
    from scanner.nmap_runner import _upsert_results

    db = _session()
    db.add(Setting(key="rogue_alerts_enabled", value="false"))
    db.commit()

    calls = []
    monkeypatch.setattr(
        notif_mod, "deliver_event_notifications",
        lambda db_, event, payload: calls.append(event) or {"delivered": 1, "event": event})

    scan = SimpleNamespace(id=uuid.uuid4(), scan_type="standard", ports=None,
                           targets=["192.168.1.0/24"])
    _upsert_results(db, scan, {"hosts": [{
        "ip": "192.168.1.98", "hostname": "quiet-host", "mac": None,
        "mac_vendor": None, "os_name": None, "os_confidence": None,
        "ports": []}]})
    from backend.app.models import DeviceHistory
    dev_id = db.query(__import__("backend.app.models", fromlist=["Device"]).Device).filter_by(ip="192.168.1.98").first().id
    events = [h.event_type for h in
              db.query(DeviceHistory).filter(DeviceHistory.device_id == dev_id).all()]
    assert "new_device" in events  # history still recorded
    db.close()
    assert calls == []  # but no notification


def test_maybe_notify_skips_trusted_device(monkeypatch):
    """A trusted device never raises a rogue alert, even with the
    setting on."""
    from backend.app.models import Device
    from backend.app.services import notifications as notif_mod
    from backend.app.services.notifications import maybe_notify_rogue_device

    calls = []
    monkeypatch.setattr(
        notif_mod, "deliver_event_notifications",
        lambda db, event, payload: calls.append(event) or {"delivered": 1, "event": event})
    dev = Device(ip="192.168.1.97", hostname="known", trusted=True)
    result = maybe_notify_rogue_device(None, dev)
    assert result["delivered"] == 0
    assert calls == []


# --- Migration 0011 ------------------------------------------------------

def _load_migration():
    spec = importlib.util.spec_from_file_location(
        "m0011_rogue", str(ROOT / "backend/alembic/versions/0011_rogue_timeline.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0011_adds_trusted_and_backfills_true():
    """The real 0011 upgrade() against SQLite: adds the column and
    backfills trusted=True for devices that already existed (so the
    live inventory does not all alert at once). Downgrade drops it."""
    from sqlalchemy import create_engine, text
    from alembic.runtime.migration import MigrationContext
    from alembic.operations import Operations

    mod = _load_migration()
    assert mod.revision == "0011"
    # Chain wired by coordinator 2026-11-28 (see the project notes).
    assert mod.down_revision == "000X"

    eng = create_engine("sqlite://")
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE devices (id CHAR(32) PRIMARY KEY, ip VARCHAR(45))"))
        conn.execute(text("INSERT INTO devices (id, ip) VALUES ('a', '192.168.1.1')"))
        conn.execute(text("INSERT INTO devices (id, ip) VALUES ('b', '192.168.1.2')"))
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.upgrade()
        # Query on `conn` (same connection) — inspect(eng) checks a
        # second connection out of the pool and returning it rolls the
        # shared in-memory connection back, undoing the DDL for later
        # statements on `conn` (test artifact, not a migration bug —
        # the step-by-step DDL + UPDATE verified separately). PRAGMA
        # on the same connection is the safe column check here.
        rows = conn.execute(text("SELECT trusted FROM devices")).fetchall()
        assert all(r[0] in (1, True) for r in rows), rows  # backfilled True
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(devices)"))}
        assert "trusted" in cols
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.downgrade()
        cols = {r[1] for r in conn.execute(text("PRAGMA table_info(devices)"))}
        assert "trusted" not in cols


# --- Trust endpoints + ?trusted= filter -----------------------------------

def test_trust_untrust_and_bulk_trust_endpoints(client, auth_headers):
    d1 = _make_device("192.168.1.50", trusted=False)
    d2 = _make_device("192.168.1.51", trusted=False)

    r = client.post(f"/api/v1/devices/{d1.id}/trust", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["trusted"] is True

    r = client.post(f"/api/v1/devices/{d1.id}/untrust", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["trusted"] is False

    r = client.post("/api/v1/devices/bulk-trust",
                    json={"ids": [str(d1.id), str(d2.id), str(uuid.uuid4())]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["trusted"] == 2
    assert len(r.json()["skipped"]) == 1  # unknown id

    # Unauthenticated + unknown device.
    r = client.post(f"/api/v1/devices/{d1.id}/trust")
    assert r.status_code == 401
    r = client.post(f"/api/v1/devices/{uuid.uuid4()}/trust", headers=auth_headers)
    assert r.status_code == 404


def test_devices_trusted_filter_and_total_count(client, auth_headers):
    _make_device("192.168.1.60", trusted=True)
    _make_device("192.168.1.61", trusted=False)
    _make_device("192.168.1.62", trusted=False)

    r = client.get("/api/v1/devices?trusted=false", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["X-Total-Count"] == "2"
    assert {d["ip"] for d in r.json()} == {"192.168.1.61", "192.168.1.62"}
    assert all(d["trusted"] is False for d in r.json())

    r = client.get("/api/v1/devices?trusted=true", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["X-Total-Count"] == "1"
    assert r.json()[0]["ip"] == "192.168.1.60"


def test_settings_rogue_alerts_key(client, auth_headers):
    r = client.put("/api/v1/settings", json={"rogue_alerts_enabled": "false"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["rogue_alerts_enabled"] == "false"
    r = client.put("/api/v1/settings", json={"rogue_alerts_enabled": "true"},
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["rogue_alerts_enabled"] == "true"
    r = client.put("/api/v1/settings", json={"rogue_alerts_enabled": "maybe"},
                   headers=auth_headers)
    assert r.status_code == 400


# --- Timeline --------------------------------------------------------------

def _seed_timeline(client):
    """One device with a new_device + port_opened event (one legacy
    new_host row too), one completed scan, one finding. Returns ids."""
    from backend.app.models import (Device, DeviceHistory, Scan, ScanStatus,
                                    VulnerabilityFinding)
    now = datetime.utcnow()
    d1 = _make_device("192.168.1.70", trusted=True)
    d2 = _make_device("192.168.1.71", trusted=False)
    db = _session()
    db.add(DeviceHistory(device_id=d1.id, event_type="new_device",
                         description="New host discovered: 192.168.1.70",
                         created_at=now - timedelta(hours=2)))
    db.add(DeviceHistory(device_id=d1.id, event_type="port_opened",
                         description="Port 22/tcp opened on 192.168.1.70",
                         created_at=now - timedelta(hours=1)))
    # Legacy pre-0011 row: must still surface as new_device.
    db.add(DeviceHistory(device_id=d2.id, event_type="new_host",
                         description="New host discovered: 192.168.1.71",
                         created_at=now - timedelta(days=5)))
    scan = Scan(scan_type="standard", targets=["192.168.1.70"],
                status=ScanStatus.COMPLETED, hosts_discovered=1, ports_found=1,
                created_at=now - timedelta(hours=2),
                end_time=now - timedelta(hours=2) + timedelta(minutes=1))
    db.add(scan)
    db.commit()
    db.add(VulnerabilityFinding(
        scan_id=scan.id, device_id=d1.id, host="192.168.1.70", port=22,
        template_id="ssh/weak", name="Weak SSH", severity="high",
        created_at=now - timedelta(minutes=30)))
    db.commit()
    ids = {"d1": str(d1.id), "d2": str(d2.id), "scan": str(scan.id), "now": now}
    db.close()
    return ids


def test_timeline_aggregation_filters_and_summary(client, auth_headers):
    ids = _seed_timeline(client)
    r = client.get("/api/v1/timeline", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert r.headers["X-Total-Count"] == str(body["total"])
    # 3 history + 2 scan (created + completed) + 1 finding = 6 entries.
    assert body["total"] == 6, body
    types = {e["type"] for e in body["entries"]}
    assert {"new_device", "port_opened", "new_finding", "scan_created",
            "scan_completed"} <= types
    # Legacy new_host row counts as new_device: two of them.
    assert body["summary"]["counts"]["new_device"] == 2
    assert body["summary"]["counts"]["new_finding"] == 1
    # Entry shape + links.
    finding = next(e for e in body["entries"] if e["type"] == "new_finding")
    assert finding["severity"] == "high"
    assert finding["device_id"] == ids["d1"]
    assert finding["scan_id"] == ids["scan"]
    scan_done = next(e for e in body["entries"] if e["type"] == "scan_completed")
    assert scan_done["scan_id"] == ids["scan"]

    # Type filter.
    r = client.get("/api/v1/timeline?type=new_device", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 2
    assert all(e["type"] == "new_device" for e in r.json()["entries"])

    # Device filter: history + findings only, no scans.
    r = client.get(f"/api/v1/timeline?device_id={ids['d1']}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 3  # new_device + port_opened + finding
    assert all(e["device_id"] == ids["d1"] for e in r.json()["entries"])

    # Date range: last 3 hours only (drops the 5-day-old legacy row).
    frm = (ids["now"] - timedelta(hours=3)).isoformat()
    to = (ids["now"] + timedelta(hours=1)).isoformat()
    r = client.get(f"/api/v1/timeline?from={frm}&to={to}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 5
    assert r.json()["summary"]["counts"]["new_device"] == 1

    # Pagination.
    r = client.get("/api/v1/timeline?skip=0&limit=2", headers=auth_headers)
    assert len(r.json()["entries"]) == 2
    assert r.json()["total"] == 6

    # Bad type + bad range.
    assert client.get("/api/v1/timeline?type=nope", headers=auth_headers).status_code == 400
    assert client.get("/api/v1/timeline?from=2026-11-28&to=2026-11-27",
                      headers=auth_headers).status_code == 400
    # Unauthenticated.
    assert client.get("/api/v1/timeline").status_code == 401


def test_timeline_empty_state_shape(client, auth_headers):
    r = client.get("/api/v1/timeline", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"entries": [], "summary": {"counts": {}, "total": 0,
                                                   "from": None, "to": None},
                        "total": 0}

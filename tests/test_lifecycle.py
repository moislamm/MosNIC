"""Archive / delete / purge lifecycle tests (Alembic 0005).

Covers: archive hides from default lists + appears with archived=true +
restore brings it back; delete removes rows (+ report file deleted,
+ device cascade nulls finding device_id); running-scan delete -> 400;
built-in profile delete -> 400; bulk archive/delete counts + skipped;
purge by age/status/archived_only; purge logs by age; readonly -> 403
on archive/delete/purge; purge is admin-only (network_admin -> 403);
dashboard stats exclude archived; migration 0005 applies on SQLite
(upgrade/downgrade + offline chain render, mirroring test_nuclei's
0003 migration tests).
"""
import importlib.util
import os
import shutil
import subprocess
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from backend.app.database import SessionLocal
from backend.app.models import (
    AuditLog, Device, DeviceHistory, NotificationSetting, Port, Report,
    Scan, ScanProfile, ScanStatus, ScheduledScan, VulnerabilityFinding,
)

ROOT = Path(__file__).resolve().parents[1]


# --- seeding helpers (direct DB inserts; the API only reads them) --------

def _db():
    return SessionLocal()


def _seed_scan(status=ScanStatus.COMPLETED, days_ago=0, archived=False,
               created_by=None):
    s = _db()
    row = Scan(scan_type="standard", targets=["192.168.1.1"], status=status,
               created_at=datetime.utcnow() - timedelta(days=days_ago),
               archived=archived,
               archived_at=datetime.utcnow() if archived else None,
               created_by=created_by)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_device(ip="192.168.1.10", days_ago=0, archived=False, os_name="Linux"):
    s = _db()
    row = Device(ip=ip, hostname=f"host-{ip}", os_name=os_name, status="active",
                 first_seen=datetime.utcnow() - timedelta(days=days_ago),
                 last_seen=datetime.utcnow() - timedelta(days=days_ago),
                 archived=archived,
                 archived_at=datetime.utcnow() if archived else None)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_port(device_id, port=22, service="ssh"):
    s = _db()
    row = Port(device_id=device_id, port=port, protocol="tcp", state="open",
               service_name=service)
    s.add(row)
    s.commit()
    pid = row.id
    s.close()
    return pid


def _seed_history(device_id):
    s = _db()
    row = DeviceHistory(device_id=device_id, event_type="new_host",
                        description="first seen")
    s.add(row)
    s.commit()
    hid = row.id
    s.close()
    return hid


def _seed_finding(device_id=None, scan_id=None, severity="high", days_ago=0,
                  archived=False):
    s = _db()
    row = VulnerabilityFinding(
        scan_id=scan_id, device_id=device_id, host="192.168.1.10", port=80,
        template_id="http/technologies/nginx-detect", name="Nginx Detection",
        severity=severity, created_at=datetime.utcnow() - timedelta(days=days_ago),
        archived=archived,
        archived_at=datetime.utcnow() if archived else None)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_report(days_ago=0, archived=False, file_path=None):
    s = _db()
    row = Report(title="test report", report_type="inventory", format="pdf",
                 status="completed", file_path=file_path,
                 created_at=datetime.utcnow() - timedelta(days=days_ago),
                 archived=archived,
                 archived_at=datetime.utcnow() if archived else None)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_schedule(days_ago=0, archived=False):
    s = _db()
    row = ScheduledScan(name="daily", targets=["192.168.1.0/24"],
                        schedule_type="daily",
                        created_at=datetime.utcnow() - timedelta(days=days_ago),
                        archived=archived,
                        archived_at=datetime.utcnow() if archived else None)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_notif(user_id, days_ago=0, archived=False):
    s = _db()
    row = NotificationSetting(user_id=user_id, channel="webhook",
                              event_type="scan_completed", enabled=True,
                              config={"url": "https://example.invalid/hook"},
                              created_at=datetime.utcnow() - timedelta(days=days_ago),
                              archived=archived,
                              archived_at=datetime.utcnow() if archived else None)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_audit_log(days_ago=0, action="test_action"):
    s = _db()
    row = AuditLog(action=action, component="tests", severity="info",
                   description="seeded log row",
                   created_at=datetime.utcnow() - timedelta(days=days_ago))
    s.add(row)
    s.commit()
    lid = row.id
    s.close()
    return lid


def _audit_actions(action):
    s = _db()
    n = s.query(AuditLog).filter(AuditLog.action == action).count()
    s.close()
    return n


def _login(client, username, password="Str0ngPass!"):
    r = client.post("/api/v1/auth/login", data={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _make_user_headers(client, auth_headers, username, role):
    r = client.post("/api/v1/users",
                    json={"username": username, "email": f"{username}@example.com",
                          "password": "Str0ngPass!", "role": role},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    return _login(client, username)


# --- scans: archive / restore / delete / bulk / purge ---------------------

def test_scan_archive_hides_restore_brings_back(client, auth_headers):
    r = client.post("/api/v1/scans",
                    json={"targets": ["192.168.1.1"], "scan_type": "quick"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert r.json()["archived"] is False and r.json()["archived_at"] is None
    # Cancel it first (a fresh scan is pending) so later delete tests
    # in this file stay independent of this scan's state.
    assert client.post(f"/api/v1/scans/{sid}/cancel", headers=auth_headers).status_code == 200

    r = client.post(f"/api/v1/scans/{sid}/archive", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["archived"] is True and r.json()["archived_at"]
    assert _audit_actions("scan_archived") == 1

    ids = [row["id"] for row in client.get("/api/v1/scans", headers=auth_headers).json()]
    assert sid not in ids
    ids = [row["id"] for row in
           client.get("/api/v1/scans?archived=true", headers=auth_headers).json()]
    assert sid in ids

    r = client.post(f"/api/v1/scans/{sid}/restore", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["archived"] is False and r.json()["archived_at"] is None
    assert _audit_actions("scan_restored") == 1
    ids = [row["id"] for row in client.get("/api/v1/scans", headers=auth_headers).json()]
    assert sid in ids


def test_scan_delete_running_is_400_and_completed_deletes(client, auth_headers):
    running = _seed_scan(status=ScanStatus.RUNNING)
    r = client.delete(f"/api/v1/scans/{running}", headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "cancel the scan first" in r.text.lower()
    # Still there.
    assert client.get(f"/api/v1/scans/{running}", headers=auth_headers).status_code == 200

    done = _seed_scan(status=ScanStatus.COMPLETED)
    finding = _seed_finding(scan_id=done)
    r = client.delete(f"/api/v1/scans/{done}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "deleted", "id": str(done)}
    assert _audit_actions("scan_deleted") == 1
    assert client.get(f"/api/v1/scans/{done}", headers=auth_headers).status_code == 404
    # The finding is kept, its scan link cleared (see models docstring).
    s = _db()
    f = s.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding).first()
    assert f is not None and f.scan_id is None
    s.close()


def test_scan_bulk_archive_delete_counts_and_skipped(client, auth_headers):
    a = _seed_scan()
    b = _seed_scan()
    running = _seed_scan(status=ScanStatus.RUNNING)
    ghost = uuid.uuid4()

    r = client.post("/api/v1/scans/bulk-archive",
                    json={"ids": [str(a), str(b), str(ghost)]}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["archived"] == 2
    assert r.json()["ids"] == [str(a), str(b)]
    assert len(r.json()["skipped"]) == 1
    assert r.json()["skipped"][0]["id"] == str(ghost)
    assert r.json()["skipped"][0]["reason"] == "not found"
    assert _audit_actions("scans_bulk_archived") == 1

    r = client.post("/api/v1/scans/bulk-delete",
                    json={"ids": [str(a), str(running), str(ghost)], "confirmation": "DELETE"}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1 and r.json()["ids"] == [str(a)]
    assert len(r.json()["skipped"]) == 2
    reasons = {s["id"]: s["reason"] for s in r.json()["skipped"]}
    assert "cancel the scan first" in reasons[str(running)].lower()
    assert reasons[str(ghost)] == "not found"
    assert _audit_actions("scans_bulk_deleted") == 1
    # Running scan survived the bulk delete.
    assert client.get(f"/api/v1/scans/{running}", headers=auth_headers).status_code == 200


def test_scan_purge_by_age_status_and_archived_only(client, auth_headers):
    old_failed = _seed_scan(status=ScanStatus.FAILED, days_ago=10)
    new_failed = _seed_scan(status=ScanStatus.FAILED)
    old_done = _seed_scan(status=ScanStatus.COMPLETED, days_ago=10)
    running_old = _seed_scan(status=ScanStatus.RUNNING, days_ago=10)

    r = client.post("/api/v1/scans/purge",
                    json={"older_than_days": 7, "status": "failed"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1
    assert client.get(f"/api/v1/scans/{old_failed}", headers=auth_headers).status_code == 404
    assert client.get(f"/api/v1/scans/{new_failed}", headers=auth_headers).status_code == 200
    assert client.get(f"/api/v1/scans/{old_done}", headers=auth_headers).status_code == 200

    # archived_only: archive the old completed scan, purge archived only.
    assert client.post(f"/api/v1/scans/{old_done}/archive", headers=auth_headers).status_code == 200
    r = client.post("/api/v1/scans/purge", json={"archived_only": True},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1
    assert client.get(f"/api/v1/scans/{old_done}", headers=auth_headers).status_code == 404

    # No filters deletes everything EXCEPT running/pending (counted skipped).
    r = client.post("/api/v1/scans/purge", json={}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1  # new_failed
    assert r.json()["skipped"] == 1  # running_old
    assert client.get(f"/api/v1/scans/{running_old}", headers=auth_headers).status_code == 200
    assert _audit_actions("scans_purged") == 3


# --- devices ---------------------------------------------------------------

def test_device_archive_filter_and_delete_cascades(client, auth_headers):
    did = _seed_device()
    port = _seed_port(did)
    hist = _seed_history(did)
    finding = _seed_finding(device_id=did)

    r = client.post(f"/api/v1/devices/{did}/archive", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["archived"] is True
    assert _audit_actions("device_archived") == 1
    assert str(did) not in [row["id"] for row in
                       client.get("/api/v1/devices", headers=auth_headers).json()]
    assert str(did) in [row["id"] for row in
                   client.get("/api/v1/devices?archived=true", headers=auth_headers).json()]

    r = client.post(f"/api/v1/devices/{did}/restore", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is False
    assert _audit_actions("device_restored") == 1

    r = client.delete(f"/api/v1/devices/{did}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "deleted", "id": str(did)}
    assert _audit_actions("device_deleted") == 1
    s = _db()
    assert s.query(Device).filter(Device.id == did).first() is None
    assert s.query(Port).filter(Port.id == port).first() is None
    assert s.query(DeviceHistory).filter(DeviceHistory.id == hist).first() is None
    f = s.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == finding).first()
    assert f is not None and f.device_id is None  # finding kept, link cleared
    s.close()


def test_device_bulk_and_purge_by_last_seen(client, auth_headers):
    old = _seed_device(ip="192.168.1.20", days_ago=30)
    new = _seed_device(ip="192.168.1.21")
    ghost = uuid.uuid4()

    r = client.post("/api/v1/devices/bulk-archive",
                    json={"ids": [str(old), str(ghost)]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] == 1
    assert len(r.json()["skipped"]) == 1

    r = client.post("/api/v1/devices/purge",
                    json={"older_than_days": 7, "archived_only": True},
                    headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert client.get(f"/api/v1/devices/{old}", headers=auth_headers).status_code == 404
    assert client.get(f"/api/v1/devices/{new}", headers=auth_headers).status_code == 200

    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": [str(new)], "confirmation": "DELETE"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert _audit_actions("devices_bulk_deleted") == 1


# --- reports ---------------------------------------------------------------

def test_report_delete_removes_file_and_purge_removes_files(client, auth_headers, tmp_path):
    f1 = tmp_path / "report1.pdf"
    f1.write_bytes(b"%PDF-fake")
    f2 = tmp_path / "report2.pdf"
    f2.write_bytes(b"%PDF-fake")
    r1 = _seed_report(file_path=str(f1))
    r2 = _seed_report(file_path=str(f2), days_ago=10)

    r = client.post(f"/api/v1/reports/{r1}/archive", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is True
    assert str(r1) not in [row["id"] for row in
                      client.get("/api/v1/reports", headers=auth_headers).json()]
    assert str(r1) in [row["id"] for row in
                  client.get("/api/v1/reports?archived=true", headers=auth_headers).json()]
    r = client.post(f"/api/v1/reports/{r1}/restore", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is False

    r = client.delete(f"/api/v1/reports/{r1}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "deleted", "id": str(r1)}
    assert not f1.exists()  # file deleted from disk
    assert _audit_actions("report_deleted") == 1

    # Purge by age also removes the file.
    r = client.post("/api/v1/reports/purge", json={"older_than_days": 7},
                    headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert not f2.exists()
    assert _audit_actions("reports_purged") == 1

    # Deleting a report whose file is already gone is not an error.
    r3 = _seed_report(file_path=str(tmp_path / "missing.pdf"))
    r = client.delete(f"/api/v1/reports/{r3}", headers=auth_headers)
    assert r.status_code == 200, r.text


def test_report_bulk_archive_delete(client, auth_headers):
    a = _seed_report()
    b = _seed_report()
    r = client.post("/api/v1/reports/bulk-archive",
                    json={"ids": [str(a), str(b)]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] == 2
    r = client.post("/api/v1/reports/bulk-delete",
                    json={"ids": [str(a), str(uuid.uuid4())], "confirmation": "DELETE"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert len(r.json()["skipped"]) == 1
    assert _audit_actions("reports_bulk_deleted") == 1


# --- findings --------------------------------------------------------------

def test_finding_archive_delete_bulk_purge(client, auth_headers):
    a = _seed_finding(severity="critical")
    b = _seed_finding(severity="low")
    old_low = _seed_finding(severity="low", days_ago=10)

    r = client.post(f"/api/v1/findings/{a}/archive", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is True
    assert str(a) not in [row["id"] for row in
                     client.get("/api/v1/findings", headers=auth_headers).json()]
    assert str(a) in [row["id"] for row in
                 client.get("/api/v1/findings?archived=true", headers=auth_headers).json()]
    r = client.post(f"/api/v1/findings/{a}/restore", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is False

    r = client.post("/api/v1/findings/bulk-archive",
                    json={"ids": [str(a), str(b)]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] == 2

    r = client.post("/api/v1/findings/purge",
                    json={"older_than_days": 7, "severity": "low"},
                    headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1  # old_low only
    s = _db()
    assert s.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == old_low).first() is None
    assert s.query(VulnerabilityFinding).filter(VulnerabilityFinding.id == b).first() is not None
    s.close()

    r = client.post("/api/v1/findings/bulk-delete",
                    json={"ids": [str(a), str(b)], "confirmation": "DELETE"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 2
    r = client.delete(f"/api/v1/findings/{a}", headers=auth_headers)
    assert r.status_code == 404  # already gone


# --- schedules / profiles --------------------------------------------------

def test_schedule_archive_restore_delete_and_bulk(client, auth_headers):
    sid = _seed_schedule()
    r = client.post(f"/api/v1/schedules/{sid}/archive", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is True
    assert str(sid) not in [row["id"] for row in
                       client.get("/api/v1/schedules", headers=auth_headers).json()]
    assert str(sid) in [row["id"] for row in
                   client.get("/api/v1/schedules?archived=true", headers=auth_headers).json()]
    r = client.post(f"/api/v1/schedules/{sid}/restore", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is False

    other = _seed_schedule()
    r = client.post("/api/v1/schedules/bulk-delete",
                    json={"ids": [str(sid), str(other), str(uuid.uuid4())]},
                    headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 2
    assert len(r.json()["skipped"]) == 1
    # DELETE works for archived rows too.
    archived = _seed_schedule(archived=True)
    r = client.delete(f"/api/v1/schedules/{archived}", headers=auth_headers)
    assert r.status_code == 200 and r.json()["id"] == str(archived)
    assert _audit_actions("schedule_deleted") == 1


def test_profile_builtin_delete_is_400_and_archive_flow(client, auth_headers):
    rows = client.get("/api/v1/profiles", headers=auth_headers).json()
    builtin = next(row for row in rows if row["is_builtin"])
    r = client.delete(f"/api/v1/profiles/{builtin['id']}", headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "Built-in" in r.text

    r = client.post("/api/v1/profiles",
                    json={"name": "lifecycle-test", "scan_type": "standard"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    pid = r.json()["id"]
    assert r.json()["archived"] is False

    r = client.post(f"/api/v1/profiles/{pid}/archive", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is True
    assert pid not in [row["id"] for row in
                       client.get("/api/v1/profiles", headers=auth_headers).json()]
    assert pid in [row["id"] for row in
                   client.get("/api/v1/profiles?archived=true", headers=auth_headers).json()]
    r = client.post(f"/api/v1/profiles/{pid}/restore", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is False

    # Bulk delete: custom profile goes, built-in is skipped, never fails.
    r = client.post("/api/v1/profiles/bulk-delete",
                    json={"ids": [str(pid), str(builtin["id"])]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert len(r.json()["skipped"]) == 1
    assert "built-in" in r.json()["skipped"][0]["reason"].lower()
    assert _audit_actions("profile_deleted") == 0  # bulk path audits once, as bulk
    assert _audit_actions("profiles_bulk_deleted") == 1

    # Single delete of a custom profile works and is audited.
    r = client.post("/api/v1/profiles",
                    json={"name": "lifecycle-test-2", "scan_type": "standard"},
                    headers=auth_headers)
    pid2 = r.json()["id"]
    r = client.delete(f"/api/v1/profiles/{pid2}", headers=auth_headers)
    assert r.status_code == 200 and r.json()["id"] == str(pid2)
    assert _audit_actions("profile_deleted") == 1


# --- notifications ---------------------------------------------------------

def test_notification_setting_archive_restore_delete_bulk_purge(client, auth_headers):
    # The admin user id comes from the users table via the seeded admin.
    from backend.app.models import User
    s = _db()
    admin = s.query(User).filter(User.username == "admin").first()
    assert admin is not None
    s.close()

    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "webhook", "event_type": "scan_completed",
                          "config": {"url": "https://example.invalid/hook"}},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    nid = r.json()["id"]
    assert r.json()["archived"] is False

    r = client.post(f"/api/v1/notifications/settings/{nid}/archive", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is True
    assert nid not in [row["id"] for row in
                       client.get("/api/v1/notifications/settings", headers=auth_headers).json()]
    assert nid in [row["id"] for row in
                   client.get("/api/v1/notifications/settings?archived=true",
                              headers=auth_headers).json()]
    r = client.post(f"/api/v1/notifications/settings/{nid}/restore", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is False

    old = _seed_notif(admin.id, days_ago=10)
    r = client.post("/api/v1/notifications/settings/bulk-archive",
                    json={"ids": [str(nid), str(old)]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] == 2
    r = client.post("/api/v1/notifications/settings/purge",
                    json={"older_than_days": 7, "archived_only": True},
                    headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1  # old only
    assert client.get("/api/v1/notifications/settings?archived=true",
                      headers=auth_headers).json()[0]["id"] == nid

    r = client.post("/api/v1/notifications/settings/bulk-delete",
                    json={"ids": [str(nid)]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert _audit_actions("notification_settings_bulk_deleted") == 1


# --- logs purge ------------------------------------------------------------

def test_logs_purge_by_age_and_required_days(client, auth_headers):
    old1 = _seed_audit_log(days_ago=10)
    old2 = _seed_audit_log(days_ago=8)
    new = _seed_audit_log(days_ago=1)

    r = client.post("/api/v1/logs/purge", json={}, headers=auth_headers)
    assert r.status_code == 422  # older_than_days is required
    r = client.post("/api/v1/logs/purge", json={"older_than_days": 0},
                    headers=auth_headers)
    assert r.status_code == 422  # ge=1

    r = client.post("/api/v1/logs/purge", json={"older_than_days": 7},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 2
    s = _db()
    assert s.query(AuditLog).filter(AuditLog.id == old1).first() is None
    assert s.query(AuditLog).filter(AuditLog.id == old2).first() is None
    assert s.query(AuditLog).filter(AuditLog.id == new).first() is not None
    # The purge's own audit row survives (written after the delete).
    assert s.query(AuditLog).filter(AuditLog.action == "logs_purged").first() is not None
    s.close()


# --- roles -----------------------------------------------------------------

def test_junior_forbidden_on_archive_delete_purge(client, auth_headers):
    ro = _make_user_headers(client, auth_headers, "reader", "junior")
    scan = _seed_scan()
    device = _seed_device()
    assert client.post(f"/api/v1/scans/{scan}/archive", headers=ro).status_code == 403
    assert client.delete(f"/api/v1/scans/{scan}", headers=ro).status_code == 403
    assert client.post("/api/v1/scans/purge", json={}, headers=ro).status_code == 403
    assert client.delete(f"/api/v1/devices/{device}", headers=ro).status_code == 403
    assert client.post("/api/v1/logs/purge", json={"older_than_days": 7},
                       headers=ro).status_code == 403
    # Junior can still read lists.
    assert client.get("/api/v1/scans", headers=ro).status_code == 200


def test_purge_is_manager_only_senior_gets_403(client, auth_headers):
    na = _make_user_headers(client, auth_headers, "netadmin", "senior")
    # 1.21.0: the scan must be owned by the senior (a NULL-created_by
    # row is superadmin-only, so the senior could not archive it).
    import uuid
    r = client.get("/api/v1/users?limit=500", headers=auth_headers)
    senior_id = uuid.UUID([u for u in r.json()
                           if u["username"] == "netadmin"][0]["id"])
    scan = _seed_scan(created_by=senior_id)
    # Senior CAN archive/delete...
    assert client.post(f"/api/v1/scans/{scan}/archive", headers=na).status_code == 200
    # ...but purge is ADMIN only.
    assert client.post("/api/v1/scans/purge", json={}, headers=na).status_code == 403
    assert client.post("/api/v1/reports/purge", json={}, headers=na).status_code == 403
    assert client.post("/api/v1/devices/purge", json={}, headers=na).status_code == 403
    assert client.post("/api/v1/findings/purge", json={}, headers=na).status_code == 403
    assert client.post("/api/v1/notifications/settings/purge", json={},
                       headers=na).status_code == 403
    assert client.post("/api/v1/logs/purge", json={"older_than_days": 7},
                       headers=na).status_code == 403


# --- dashboard -------------------------------------------------------------

def test_dashboard_stats_exclude_archived(client, auth_headers):
    did = _seed_device(os_name="Linux")
    _seed_port(did, port=22, service="ssh")
    sid = _seed_scan()

    st = client.get("/api/v1/dashboard/stats", headers=auth_headers).json()
    assert st["total_devices"] == 1 and st["active_hosts"] == 1
    assert st["total_open_ports"] == 1 and st["total_services"] == 1
    assert st["completed_scans"] == 1
    assert [s["id"] for s in st["recent_scans"]] == [str(sid)]
    assert st["top_ports"] == [{"port": 22, "count": 1}]
    assert st["os_distribution"] == [{"os": "Linux", "count": 1}]
    assert st["latest_devices"][0]["id"] == str(did)
    assert sum(d["count"] for d in st["discovery_trend"]) == 1

    assert client.post(f"/api/v1/devices/{did}/archive", headers=auth_headers).status_code == 200
    assert client.post(f"/api/v1/scans/{sid}/archive", headers=auth_headers).status_code == 200

    st = client.get("/api/v1/dashboard/stats", headers=auth_headers).json()
    assert st["total_devices"] == 0 and st["active_hosts"] == 0
    assert st["total_open_ports"] == 0 and st["total_services"] == 0
    assert st["completed_scans"] == 0
    assert st["recent_scans"] == []
    assert st["top_ports"] == []
    assert st["os_distribution"] == []
    assert st["latest_devices"] == []
    assert sum(d["count"] for d in st["discovery_trend"]) == 0


# --- migration 0005 --------------------------------------------------------

def _load_migration_0005():
    spec = importlib.util.spec_from_file_location(
        "m0005_lifecycle", str(ROOT / "backend/alembic/versions/0005_lifecycle_archive.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0005_adds_archive_columns_on_sqlite():
    """Execute the real 0005 upgrade()/downgrade() against SQLite (same
    pattern as test_nuclei's 0003 migration test)."""
    from sqlalchemy import create_engine, inspect, text
    from alembic.runtime.migration import MigrationContext
    from alembic.operations import Operations

    mod = _load_migration_0005()
    assert mod.revision == "0005" and mod.down_revision == "0004"
    tables = ["scans", "reports", "devices", "notification_settings",
              "scheduled_scans", "scan_profiles", "vulnerability_findings"]
    eng = create_engine("sqlite://")
    with eng.begin() as conn:
        for t in tables:
            conn.execute(text(f"CREATE TABLE {t} (id CHAR(32) PRIMARY KEY)"))
        # Tables that must NOT gain the columns.
        conn.execute(text("CREATE TABLE audit_logs (id CHAR(32) PRIMARY KEY)"))
        conn.execute(text("CREATE TABLE users (id CHAR(32) PRIMARY KEY)"))
        conn.execute(text("CREATE TABLE settings (key VARCHAR(100) PRIMARY KEY)"))
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.upgrade()
        insp = inspect(eng)
        for t in tables:
            cols = {c["name"] for c in insp.get_columns(t)}
            assert {"archived", "archived_at"} <= cols, (t, cols)
        for t in ("audit_logs", "users", "settings"):
            cols = {c["name"] for c in insp.get_columns(t)}
            assert "archived" not in cols and "archived_at" not in cols, t
        with ctx.begin_transaction():
            with Operations.context(ctx):
                mod.downgrade()
        insp = inspect(eng)
        for t in tables:
            cols = {c["name"] for c in insp.get_columns(t)}
            assert "archived" not in cols and "archived_at" not in cols, (t, cols)


def test_migration_chain_renders_offline_including_0005():
    """`alembic upgrade 0005 --sql` renders the 0001->0005 chain without
    a live DB. Proves the chain loads and 0005 is reachable from 0004
    (same pattern as test_nuclei's 0003 chain test).

    NOTE: the target is the explicit revision "0005", not "head" — other
    coordinators are concurrently adding migrations (0006, 000X, 0011+)
    and the tree currently has multiple heads (0011-0015 are unwired,
    marked "COORDINATOR: wire chain at integration"), so `upgrade head`
    fails with "Multiple head revisions are present" until the
    coordinator wires the chain. That is not a 0005 problem: 0005 chains
    cleanly 0004 -> 0005 -> 0006."""
    alembic_bin = shutil.which("alembic")
    env = dict(os.environ)
    env["DATABASE_URL"] = "sqlite:////tmp/mosnic_alembic_offline.db"
    cmd = ([alembic_bin] if alembic_bin else
           [sys.executable, "-m", "alembic"]) + ["upgrade", "0005", "--sql"]
    proc = subprocess.run(
        cmd, cwd=str(ROOT / "backend"), env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "archived" in proc.stdout
    assert "vulnerability_findings" in proc.stdout


# --- extra guards: 404s, validation, visibility, unauthenticated --------

def test_lifecycle_404s_and_purge_validation(client, auth_headers):
    ghost = uuid.uuid4()
    # Archive / restore / delete of a missing row -> 404 on every entity.
    for path in (
        f"/api/v1/scans/{ghost}/archive", f"/api/v1/scans/{ghost}/restore",
        f"/api/v1/devices/{ghost}/archive", f"/api/v1/devices/{ghost}/restore",
        f"/api/v1/reports/{ghost}/archive", f"/api/v1/reports/{ghost}/restore",
        f"/api/v1/findings/{ghost}/archive", f"/api/v1/findings/{ghost}/restore",
        f"/api/v1/schedules/{ghost}/archive", f"/api/v1/schedules/{ghost}/restore",
        f"/api/v1/profiles/{ghost}/archive", f"/api/v1/profiles/{ghost}/restore",
        f"/api/v1/notifications/settings/{ghost}/archive",
        f"/api/v1/notifications/settings/{ghost}/restore",
    ):
        r = client.post(path, headers=auth_headers)
        assert r.status_code == 404, (path, r.text)
    for path in (
        f"/api/v1/scans/{ghost}", f"/api/v1/devices/{ghost}",
        f"/api/v1/reports/{ghost}", f"/api/v1/findings/{ghost}",
        f"/api/v1/schedules/{ghost}", f"/api/v1/profiles/{ghost}",
        f"/api/v1/notifications/settings/{ghost}",
    ):
        r = client.delete(path, headers=auth_headers)
        assert r.status_code == 404, (path, r.text)
    # Invalid purge filters are client errors, not 500s.
    r = client.post("/api/v1/scans/purge", json={"status": "bogus"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/findings/purge", json={"severity": "bogus"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Empty bulk lists succeed with zero counts.
    r = client.post("/api/v1/scans/bulk-archive", json={"ids": []},
                    headers=auth_headers)
    assert r.status_code == 200 and r.json() == {"archived": 0, "ids": [], "skipped": []}
    r = client.post("/api/v1/devices/bulk-delete", json={"ids": []},
                    headers=auth_headers)
    assert r.status_code == 200 and r.json() == {"deleted": 0, "ids": [], "skipped": []}


def test_archived_row_still_readable_by_id(client, auth_headers):
    """Archiving hides a row from default lists only — GET by id still
    returns it (with archived=true), so nothing is lost by archiving."""
    sid = _seed_scan()
    did = _seed_device()
    assert client.post(f"/api/v1/scans/{sid}/archive", headers=auth_headers).status_code == 200
    assert client.post(f"/api/v1/devices/{did}/archive", headers=auth_headers).status_code == 200
    r = client.get(f"/api/v1/scans/{sid}", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is True
    r = client.get(f"/api/v1/devices/{did}", headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] is True


def test_notification_delete_and_visibility(client, auth_headers):
    """Single delete reuses the existing owner-or-admin _visible_to
    check: another non-admin user gets 404 (not 403 — the row is
    invisible to them), the owner deletes fine, and the delete audits."""
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "webhook", "event_type": "scan_completed",
                          "config": {"url": "https://example.invalid/hook"}},
                    headers=auth_headers)
    nid = r.json()["id"]
    na = _make_user_headers(client, auth_headers, "netadmin2", "senior")
    # Senior cannot see/delete the admin's setting...
    assert client.delete(f"/api/v1/notifications/settings/{nid}", headers=na).status_code == 404
    assert client.post(f"/api/v1/notifications/settings/{nid}/archive",
                       headers=na).status_code == 404
    # ...but can archive/delete their OWN setting.
    r = client.post("/api/v1/notifications/settings",
                    json={"channel": "email", "event_type": "scan_failed",
                          "config": {"to": "noc@example.com"}}, headers=na)
    own = r.json()["id"]
    assert client.post(f"/api/v1/notifications/settings/{own}/archive",
                       headers=na).status_code == 200
    r = client.delete(f"/api/v1/notifications/settings/{own}", headers=na)
    assert r.status_code == 200 and r.json() == {"status": "deleted", "id": own}
    # Owner (admin) delete of their own setting audits.
    r = client.delete(f"/api/v1/notifications/settings/{nid}", headers=auth_headers)
    assert r.status_code == 200 and r.json() == {"status": "deleted", "id": nid}
    assert _audit_actions("notification_setting_deleted") == 2


def test_schedule_and_profile_bulk_archive_and_archived_delete(client, auth_headers):
    s1 = _seed_schedule()
    s2 = _seed_schedule()
    r = client.post("/api/v1/schedules/bulk-archive",
                    json={"ids": [str(s1), str(s2)]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] == 2
    assert _audit_actions("schedules_bulk_archived") == 1

    r = client.post("/api/v1/profiles",
                    json={"name": "bulk-arch-test", "scan_type": "standard"},
                    headers=auth_headers)
    pid = r.json()["id"]
    r = client.post("/api/v1/profiles/bulk-archive",
                    json={"ids": [str(pid)]}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["archived"] == 1
    assert _audit_actions("profiles_bulk_archived") == 1
    # DELETE works for archived rows (contract) and keeps the audit.
    r = client.delete(f"/api/v1/profiles/{pid}", headers=auth_headers)
    assert r.status_code == 200 and r.json()["id"] == str(pid)
    assert _audit_actions("profile_deleted") == 1


def test_purge_no_filters_deletes_everything(client, auth_headers):
    r1 = _seed_report()
    r2 = _seed_report()
    f1 = _seed_finding()
    f2 = _seed_finding()
    r = client.post("/api/v1/reports/purge", json={}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 2
    r = client.post("/api/v1/findings/purge", json={}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["deleted"] == 2
    assert client.get("/api/v1/reports", headers=auth_headers).json() == []
    assert client.get("/api/v1/findings", headers=auth_headers).json() == []


def test_unauthenticated_401_and_readonly_403_on_bulk(client, auth_headers):
    scan = _seed_scan()
    # No token at all -> 401 on every lifecycle verb.
    assert client.post(f"/api/v1/scans/{scan}/archive").status_code == 401
    assert client.post(f"/api/v1/scans/{scan}/restore").status_code == 401
    assert client.delete(f"/api/v1/scans/{scan}").status_code == 401
    assert client.post("/api/v1/scans/bulk-archive",
                       json={"ids": [str(scan)]}).status_code == 401
    assert client.post("/api/v1/scans/bulk-delete",
                       json={"ids": [str(scan)]}).status_code == 401
    assert client.post("/api/v1/scans/purge", json={}).status_code == 401
    assert client.post("/api/v1/logs/purge",
                       json={"older_than_days": 7}).status_code == 401
    # Junior -> 403 on bulk endpoints too.
    ro = _make_user_headers(client, auth_headers, "reader2", "junior")
    assert client.post("/api/v1/scans/bulk-archive",
                       json={"ids": [str(scan)]}, headers=ro).status_code == 403
    assert client.post("/api/v1/scans/bulk-delete",
                       json={"ids": [str(scan)]}, headers=ro).status_code == 403
    assert client.post("/api/v1/devices/bulk-archive",
                       json={"ids": [str(uuid.uuid4())]}, headers=ro).status_code == 403


def test_scan_delete_nulls_report_scan_link(client, auth_headers):
    """Deleting a scan keeps its reports (findings too — covered in
    test_scan_delete_running_is_400...) with scan_id cleared, so the
    delete never trips the Postgres FK."""
    sid = _seed_scan()
    s = _db()
    row = Report(title="linked", report_type="scan", format="pdf",
                 status="completed", scan_id=sid)
    s.add(row)
    s.commit()
    rid = row.id
    s.close()
    r = client.delete(f"/api/v1/scans/{sid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    s = _db()
    kept = s.query(Report).filter(Report.id == rid).first()
    assert kept is not None and kept.scan_id is None
    s.close()

"""Bulk actions by filter (Round 2, workstream A1).

Covers the new filter mode on all four bulk-delete endpoints (devices,
scans, reports, findings) plus the guards shared by services/bulk.py:
typed confirmation, the 1000-row cap, rejection of unscoped filters,
superadmin-only bulk delete (manager/senior/junior -> 403), audit rows
carrying the filter used, and filter-mode bulk archive.
"""
import uuid
from datetime import datetime, timedelta

from backend.app.database import SessionLocal
from backend.app.models import (
    AuditLog, Device, Report, Scan, ScanStatus, VulnerabilityFinding,
)

CONFIRM = {"confirmation": "DELETE"}


def _db():
    return SessionLocal()


def _audit(action):
    s = _db()
    rows = s.query(AuditLog).filter(AuditLog.action == action).all()
    s.close()
    return rows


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


def _seed_device(ip, archived=False, os_name="Linux"):
    s = _db()
    row = Device(ip=ip, hostname=f"host-{ip}", os_name=os_name, status="active",
                 first_seen=datetime.utcnow(), last_seen=datetime.utcnow(),
                 archived=archived, archived_at=datetime.utcnow() if archived else None)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_scan(scan_type="standard", status=ScanStatus.COMPLETED):
    s = _db()
    row = Scan(scan_type=scan_type, targets=["192.168.1.1"], status=status,
               created_at=datetime.utcnow())
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_report(archived=False):
    s = _db()
    row = Report(title="test report", report_type="inventory", format="pdf",
                 status="completed", created_at=datetime.utcnow(),
                 archived=archived, archived_at=datetime.utcnow() if archived else None)
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _seed_finding(severity="high"):
    s = _db()
    row = VulnerabilityFinding(
        host="192.168.1.10", port=80, template_id="http/technologies/nginx-detect",
        name="Nginx Detection", severity=severity, created_at=datetime.utcnow())
    s.add(row)
    s.commit()
    s.refresh(row)
    s.close()
    return row.id


def _exists(model, row_id):
    s = _db()
    row = s.query(model).filter(model.id == row_id).first()
    s.close()
    return row is not None


# --- devices: filter mode deletes exactly what the filter matches --------

def test_devices_bulk_delete_by_filter_only_matches_filter(client, auth_headers):
    match1 = _seed_device("192.168.99.11")
    match2 = _seed_device("192.168.99.12")
    other = _seed_device("192.168.1.10")
    archived_match = _seed_device("192.168.99.13", archived=True)

    r = client.post("/api/v1/devices/bulk-delete",
                    json={"filter": {"search": "192.168.99."}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 2, body
    assert body["scope"] == "filter" and body["matched"] == 2
    assert set(body["ids"]) == {str(match1), str(match2)}
    assert body["filter"] == {"search": "192.168.99."}
    assert not _exists(Device, match1) and not _exists(Device, match2)
    assert _exists(Device, other)  # filter did not match: survives
    assert _exists(Device, archived_match)  # archived=false default: survives
    rows = _audit("devices_bulk_deleted")
    assert len(rows) == 1
    assert "192.168.99." in (rows[0].description or "")


def test_devices_bulk_delete_ids_mode_needs_confirmation(client, auth_headers):
    d = _seed_device("192.168.99.21")
    # Missing token -> 400, nothing deleted.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": [str(d)]}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert _exists(Device, d)
    # Wrong token -> 400.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": [str(d)], "confirmation": "delete"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert _exists(Device, d)
    # Right token -> 200.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": [str(d)], **CONFIRM}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1 and r.json()["scope"] == "ids"
    assert not _exists(Device, d)


def test_devices_bulk_archive_by_filter(client, auth_headers):
    a = _seed_device("192.168.99.31")
    b = _seed_device("192.168.99.32")
    other = _seed_device("192.168.1.20")
    r = client.post("/api/v1/devices/bulk-archive",
                    json={"filter": {"search": "192.168.99."}, "confirmation": "ARCHIVE"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["archived"] == 2 and r.json()["scope"] == "filter"
    s = _db()
    assert s.query(Device).filter(Device.id == a).first().archived is True
    assert s.query(Device).filter(Device.id == b).first().archived is True
    assert s.query(Device).filter(Device.id == other).first().archived is False
    s.close()
    # Filter-mode archive without the ARCHIVE token -> 400.
    r = client.post("/api/v1/devices/bulk-archive",
                    json={"filter": {"search": "192.168.99."}},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- guards: unscoped filters, both scopes, unknown keys, cap ------------

def test_bulk_delete_rejects_unscoped_and_mixed_and_unknown(client, auth_headers):
    d = _seed_device("192.168.99.41")
    # Empty filter = unscoped delete-all.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"filter": {}, **CONFIRM}, headers=auth_headers)
    assert r.status_code == 400, r.text
    # archived=false alone matches everything active = unscoped.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"filter": {"archived": False}, **CONFIRM}, headers=auth_headers)
    assert r.status_code == 400, r.text
    # Both scopes at once.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": [str(d)], "filter": {"search": "192.168.99."}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    # Unknown filter key.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"filter": {"nosuchkey": "x"}, **CONFIRM}, headers=auth_headers)
    assert r.status_code == 400, r.text
    # Bad subnet value (same validation as the list endpoint).
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"filter": {"subnet": "192.168.1.0/25"}, **CONFIRM}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert _exists(Device, d)


def test_bulk_delete_ids_cap_1000(client, auth_headers):
    ids = [str(uuid.uuid4()) for _ in range(1001)]
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": ids, **CONFIRM}, headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "1000" in r.text


def test_bulk_delete_filter_cap_1000(client, auth_headers):
    s = _db()
    s.bulk_save_objects([
        VulnerabilityFinding(host="192.168.1.10", port=80,
                             template_id=f"bulk-cap-{i}", name=f"cap {i}",
                             severity="info", created_at=datetime.utcnow())
        for i in range(1001)
    ])
    s.commit()
    s.close()
    r = client.post("/api/v1/findings/bulk-delete",
                    json={"filter": {"severity": "info"}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    assert "1000" in r.text
    # Nothing was deleted by the refused call.
    s = _db()
    assert s.query(VulnerabilityFinding).filter(
        VulnerabilityFinding.severity == "info").count() == 1001
    s.close()


# --- scans / reports / findings filter mode --------------------------------

def test_scans_bulk_delete_by_filter_skips_running(client, auth_headers):
    q1 = _seed_scan(scan_type="quick")
    q2 = _seed_scan(scan_type="quick")
    std = _seed_scan(scan_type="standard")
    running = _seed_scan(scan_type="quick", status=ScanStatus.RUNNING)

    r = client.post("/api/v1/scans/bulk-delete",
                    json={"filter": {"scan_type": "quick"}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["deleted"] == 2, body
    assert body["matched"] == 3  # matched includes the skipped running scan
    assert len(body["skipped"]) == 1
    assert "cancel the scan first" in body["skipped"][0]["reason"].lower()
    assert not _exists(Scan, q1) and not _exists(Scan, q2)
    assert _exists(Scan, std) and _exists(Scan, running)
    assert len(_audit("scans_bulk_deleted")) == 1


def test_reports_bulk_delete_by_filter_archived_only(client, auth_headers):
    a1 = _seed_report(archived=True)
    a2 = _seed_report(archived=True)
    active = _seed_report(archived=False)
    r = client.post("/api/v1/reports/bulk-delete",
                    json={"filter": {"archived": True}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 2, r.json()
    assert not _exists(Report, a1) and not _exists(Report, a2)
    assert _exists(Report, active)
    assert len(_audit("reports_bulk_deleted")) == 1


def test_findings_bulk_delete_by_filter_severity(client, auth_headers):
    c1 = _seed_finding(severity="critical")
    c2 = _seed_finding(severity="critical")
    low = _seed_finding(severity="low")
    r = client.post("/api/v1/findings/bulk-delete",
                    json={"filter": {"severity": "critical"}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 2, r.json()
    assert not _exists(VulnerabilityFinding, c1)
    assert not _exists(VulnerabilityFinding, c2)
    assert _exists(VulnerabilityFinding, low)
    rows = _audit("findings_bulk_deleted")
    assert len(rows) == 1 and "critical" in (rows[0].description or "")


def test_findings_bulk_delete_bad_filter_values(client, auth_headers):
    r = client.post("/api/v1/findings/bulk-delete",
                    json={"filter": {"severity": "nonsense"}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 400, r.text
    r = client.post("/api/v1/findings/bulk-delete",
                    json={"filter": {"scan_id": "not-a-uuid"}, **CONFIRM},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- roles: bulk delete is superadmin-only ---------------------------------

def test_bulk_delete_superadmin_only(client, auth_headers):
    d = _seed_device("192.168.99.51")
    s1 = _seed_scan(scan_type="quick")
    mgr = _make_user_headers(client, auth_headers, "mgr1", "manager")
    senior = _make_user_headers(client, auth_headers, "sen1", "senior")
    junior = _make_user_headers(client, auth_headers, "jun1", "junior")
    # Manager holds inventory.delete but may NOT bulk-delete.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": [str(d)], **CONFIRM}, headers=mgr)
    assert r.status_code == 403, r.text
    # Senior holds scans.delete but may NOT bulk-delete.
    r = client.post("/api/v1/scans/bulk-delete",
                    json={"ids": [str(s1)], **CONFIRM}, headers=senior)
    assert r.status_code == 403, r.text
    # Junior gets 403 on the filter mode too (no delete permission at all).
    r = client.post("/api/v1/findings/bulk-delete",
                    json={"filter": {"severity": "low"}, **CONFIRM}, headers=junior)
    assert r.status_code == 403, r.text
    # Nothing was deleted by any refused call.
    assert _exists(Device, d) and _exists(Scan, s1)
    # ... while the superadmin (setup admin) can.
    r = client.post("/api/v1/devices/bulk-delete",
                    json={"ids": [str(d)], **CONFIRM}, headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1

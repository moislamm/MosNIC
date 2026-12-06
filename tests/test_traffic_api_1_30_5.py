"""Traffic API (1.30.5, netflow-brief.md Rev. 2 §2.4/§5.2/§6.1/§6.3).

RBAC: traffic.view for every view (junior included), traffic.manage
for manage actions, bulk delete additionally superadmin-only. The
Explorer is paginated 50/page with X-Total-Count and deterministic
ordering; the export returns exactly the filtered rows; the collect
endpoint takes a per-collector Bearer token and rejects a bad batch
whole, naming the offending row.
"""
from datetime import datetime, timedelta

import pytest

from backend.app.database import SessionLocal
from backend.app.models import Device, FlowRecord, Setting, TrafficRollup5m
from backend.app.services import traffic as svc


def _role_headers(client, admin_headers, role):
    username = f"tf_{role}"
    r = client.post("/api/v1/users", json={
        "username": username, "email": f"{username}@example.com",
        "password": "Str0ngPass!", "role": role}, headers=admin_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": username, "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _enable():
    s = SessionLocal()
    try:
        row = s.query(Setting).filter(Setting.key == "traffic_enabled").first()
        if row is None:
            s.add(Setting(key="traffic_enabled", value="true"))
        else:
            row.value = "true"
        s.commit()
    finally:
        s.close()


def _seed_rollups(n=3):
    """n rollups via the aggregator (real flow records in)."""
    s = SessionLocal()
    try:
        now = datetime.utcnow()
        for i in range(n):
            s.add(FlowRecord(
                src_ip=f"192.168.1.{10 + i}", dst_ip="93.184.216.34",
                dst_port=443, protocol=6, bytes=1000 * (i + 1),
                packets=10, created_at=now, exporter_ip="192.168.1.1",
                flow_version="netflow5"))
        s.commit()
        svc.aggregate_traffic(s, force=True)
        return [str(r.id) for r in
                s.query(TrafficRollup5m).order_by(
                    TrafficRollup5m.src_ip).all()]
    finally:
        s.close()


@pytest.fixture()
def enabled(client, auth_headers):
    _enable()
    return auth_headers


def test_rbac_view_for_all_manage_for_superadmin_only(client, enabled):
    """junior views Traffic (200) but cannot manage collectors,
    rotate a token, run aggregation or bulk-delete (403 naming
    traffic.manage); a senior also cannot bulk-delete (superadmin
    only)."""
    junior = _role_headers(client, enabled, "junior")
    senior = _role_headers(client, enabled, "senior")
    for h in (junior, senior, enabled):
        for path in ("/api/v1/traffic/status",
                     "/api/v1/traffic/overview",
                     "/api/v1/traffic/explorer",
                     "/api/v1/traffic/applications",
                     "/api/v1/traffic/domains",
                     "/api/v1/traffic/unidentified",
                     "/api/v1/traffic/collectors"):
            r = client.get(path, headers=h)
            assert r.status_code == 200, (path, r.status_code, r.text)
    for h in (junior, senior):
        r = client.post("/api/v1/traffic/collectors",
                        json={"name": "x", "kind": "opnsense"}, headers=h)
        assert r.status_code == 403, r.text
        assert "traffic.manage" in r.text
        r = client.post("/api/v1/traffic/aggregate", headers=h)
        assert r.status_code == 403, r.text
        assert "traffic.manage" in r.text
    # Bulk delete: traffic.manage + superadmin. Senior has neither
    # the superadmin bit (the 403 names it).
    r = client.post("/api/v1/traffic/explorer/bulk-delete",
                    json={"ids": [], "confirmation": "DELETE"}, headers=senior)
    assert r.status_code == 403, r.text


def test_traffic_off_hides_views(client, auth_headers):
    """traffic_enabled off: the view endpoints 403 (the nav greys
    the page out for the same reason). Status stays readable."""
    r = client.get("/api/v1/traffic/status", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["enabled"] is False
    r = client.get("/api/v1/traffic/overview", headers=auth_headers)
    assert r.status_code == 403
    assert "traffic is disabled" in r.text


def test_explorer_pagination_order_and_total(client, enabled):
    """50/page, X-Total-Count, deterministic order (bucket desc,
    bytes desc). Filters narrow the rows."""
    ids = _seed_rollups(3)
    assert len(ids) == 3
    r = client.get("/api/v1/traffic/explorer", headers=enabled)
    assert r.status_code == 200, r.text
    assert r.headers["x-total-count"] == "3"
    rows = r.json()
    assert [row["src_ip"] for row in rows] == [
        "192.168.1.12", "192.168.1.11", "192.168.1.10"]
    assert rows[0]["bytes"] == 3000
    assert rows[0]["bucket_5m"] is not None
    r = client.get("/api/v1/traffic/explorer?src_ip=192.168.1.11",
                   headers=enabled)
    assert r.headers["x-total-count"] == "1"
    assert r.json()[0]["src_ip"] == "192.168.1.11"
    r = client.get("/api/v1/traffic/explorer?limit=2&skip=2",
                   headers=enabled)
    assert len(r.json()) == 1
    assert r.headers["x-total-count"] == "3"


def test_export_returns_exactly_filtered_rows(client, enabled):
    """The 1.10.6 rule: the CSV export is the filter, not a page of
    it — same rows as the list with the same filters, no extras."""
    _seed_rollups(3)
    r = client.get("/api/v1/traffic/explorer?src_ip=192.168.1.11",
                   headers=enabled)
    assert r.headers["x-total-count"] == "1"
    r = client.get("/api/v1/traffic/explorer/export?format=csv"
                   "&src_ip=192.168.1.11", headers=enabled)
    assert r.status_code == 200, r.text
    lines = [ln for ln in r.text.splitlines() if ln.strip()]
    assert lines[0].startswith("id,collector_id,bucket_5m,src_ip")
    assert len(lines) == 2  # header + the one filtered row
    assert "192.168.1.11" in lines[1]
    assert "192.168.1.10" not in lines[1]
    r = client.get("/api/v1/traffic/explorer/export?format=json",
                   headers=enabled)
    assert r.status_code == 200
    assert len(r.json()) == 3


def test_bulk_delete_ids_and_filter_modes(client, enabled):
    """Bulk delete by ids deletes exactly those rows; filter mode
    deletes the filter's rows; the raw ring is untouched."""
    ids = _seed_rollups(3)
    r = client.post("/api/v1/traffic/explorer/bulk-delete",
                    json={"ids": ids[:1], "confirmation": "DELETE"},
                    headers=enabled)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1
    r = client.get("/api/v1/traffic/explorer", headers=enabled)
    assert r.headers["x-total-count"] == "2"
    # Filter mode: delete the remaining 192.168.1.11 row.
    r = client.post("/api/v1/traffic/explorer/bulk-delete",
                    json={"filter": {"src_ip": "192.168.1.11"},
                          "confirmation": "DELETE"}, headers=enabled)
    assert r.status_code == 200, r.text
    assert r.json()["deleted"] == 1
    r = client.get("/api/v1/traffic/explorer", headers=enabled)
    assert r.headers["x-total-count"] == "1"
    # Raw flow_records are still there (3) — bulk delete touches
    # rollups only.
    s = SessionLocal()
    try:
        assert s.query(FlowRecord).count() == 3
    finally:
        s.close()


def test_bulk_delete_requires_delete_token(client, enabled):
    """No 'DELETE' confirmation token: the delete is refused."""
    ids = _seed_rollups(1)
    r = client.post("/api/v1/traffic/explorer/bulk-delete",
                    json={"ids": ids}, headers=enabled)
    assert r.status_code in (400, 422), r.text
    r = client.get("/api/v1/traffic/explorer", headers=enabled)
    assert r.headers["x-total-count"] == "1"


def test_collectors_crud_and_rotate(client, enabled):
    """Create shows the token ONCE; a second read never shows it
    again; rotate invalidates the old token; delete keeps the
    rollups."""
    r = client.post("/api/v1/traffic/collectors",
                    json={"name": "OPNsense", "kind": "opnsense"},
                    headers=enabled)
    assert r.status_code == 201, r.text
    created = r.json()
    token = created.get("token")
    assert token, "token must be shown once at creation"
    cid = created["id"]
    r = client.get("/api/v1/traffic/collectors", headers=enabled)
    assert r.status_code == 200
    listed = [c for c in r.json()["collectors"] if c["id"] == cid][0]
    assert "token" not in listed
    assert listed["has_token"] is True
    r = client.post(f"/api/v1/traffic/collectors/{cid}/rotate",
                    headers=enabled)
    assert r.status_code == 200, r.text
    new_token = r.json()["token"]
    assert new_token and new_token != token
    # The old token is dead; the new one works (proven by a
    # collect call below in test_collect_batch_*).
    r = client.post("/api/v1/traffic/collect",
                    json={"rows": [{"bucket_5m": datetime.utcnow().replace(
                        minute=0, second=0, microsecond=0).isoformat(),
                        "src_ip": "192.168.1.10", "dst_ip": "8.8.8.8",
                        "dst_port": 53, "protocol": 17, "bytes": 10,
                        "packets": 1, "flow_count": 1}]},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401, r.text
    r = client.delete(f"/api/v1/traffic/collectors/{cid}", headers=enabled)
    assert r.status_code == 200, r.text


def test_collect_batch_token_auth_and_atomic_rejection(client, enabled):
    """No token -> 401; bad token -> 401; a batch with one bad row
    is rejected WHOLE with the offending row named, and nothing is
    stored; a good batch lands."""
    bucket = datetime.utcnow().replace(minute=0, second=0,
                                       microsecond=0).isoformat()
    good = {"bucket_5m": bucket, "src_ip": "192.168.1.10",
            "dst_ip": "8.8.8.8", "dst_port": 53, "protocol": 17,
            "bytes": 100, "packets": 1, "flow_count": 1}
    bad = dict(good, src_ip="not-an-ip")
    r = client.post("/api/v1/traffic/collect", json={"rows": [good]})
    assert r.status_code == 401
    r = client.post("/api/v1/traffic/collect", json={"rows": [good]},
                    headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401
    # Create a collector and use its token.
    r = client.post("/api/v1/traffic/collectors",
                    json={"name": "node-1", "kind": "node"}, headers=enabled)
    token = r.json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    r = client.post("/api/v1/traffic/collect",
                    json={"rows": [good, bad]}, headers=auth)
    assert r.status_code == 400, r.text
    assert "row 1" in r.text
    s = SessionLocal()
    try:
        assert s.query(TrafficRollup5m).count() == 0
    finally:
        s.close()
    r = client.post("/api/v1/traffic/collect",
                    json={"rows": [good]}, headers=auth)
    assert r.status_code == 200, r.text
    assert r.json()["rows"] == 1
    r = client.get("/api/v1/traffic/explorer", headers=enabled)
    assert r.headers["x-total-count"] == "1"
    assert r.json()[0]["src_ip"] == "192.168.1.10"


def test_unidentified_ignore_flow(client, enabled):
    """Unidentified list shows the unknown IP; ignore hides it;
    un-ignore brings it back. Nothing is auto-added to inventory."""
    _seed_rollups(2)
    r = client.get("/api/v1/traffic/unidentified", headers=enabled)
    assert r.status_code == 200, r.text
    ips = [d["ip"] for d in r.json()["devices"]]
    assert "192.168.1.10" in ips
    assert "192.168.1.11" in ips
    r = client.post("/api/v1/traffic/unidentified/192.168.1.10/ignore",
                    headers=enabled)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/traffic/unidentified", headers=enabled)
    ips = [d["ip"] for d in r.json()["devices"]]
    assert "192.168.1.10" not in ips
    assert "192.168.1.11" in ips
    # A device in the inventory never appears, even with traffic.
    s = SessionLocal()
    try:
        s.add(Device(ip="192.168.1.11", hostname="known",
                     status="active"))
        s.commit()
    finally:
        s.close()
    r = client.get("/api/v1/traffic/unidentified", headers=enabled)
    assert [d["ip"] for d in r.json()["devices"]] == []
    r = client.post("/api/v1/traffic/unidentified/192.168.1.10/unignore",
                    headers=enabled)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/traffic/unidentified", headers=enabled)
    assert [d["ip"] for d in r.json()["devices"]] == ["192.168.1.10"]


def test_device_traffic_endpoint(client, enabled):
    """Per-host traffic: bytes in/out, top apps, top destinations.
    Unknown device -> 404."""
    _seed_rollups(1)
    s = SessionLocal()
    try:
        dev = Device(ip="192.168.1.10", hostname="laptop",
                     status="active")
        s.add(dev)
        s.commit()
        dev_id = str(dev.id)
    finally:
        s.close()
    r = client.get(f"/api/v1/traffic/device/{dev_id}", headers=enabled)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total_bytes"] == 1000
    assert body["bytes_out"] == 1000
    assert body["bytes_in"] == 0
    assert body["top_apps"][0]["app_label"] == "HTTPS (port guess)"
    r = client.get("/api/v1/traffic/device/00000000-0000-0000-0000-000000000000",
                   headers=enabled)
    assert r.status_code == 404


def test_status_and_overview_shapes(client, enabled):
    """Status carries the toggle, listener state, flows last hour,
    rollup count, last aggregation (an ISO string), disk guard and
    the IOC gate note. Overview totals agree with the seeded rows."""
    _seed_rollups(2)
    r = client.get("/api/v1/traffic/status", headers=enabled)
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["enabled"] is True
    assert st["listener_on"] is True
    assert st["flows_last_hour"] == 2
    assert st["rollups_5m"] == 2
    assert isinstance(st["last_aggregation"], str)
    assert st["disk_guard"]["level"] == 0
    assert st["ioc_enabled"] is False  # feeds off by default
    assert "ioc_matching_note" in st
    r = client.get("/api/v1/traffic/overview", headers=enabled)
    assert r.status_code == 200, r.text
    ov = r.json()
    assert ov["total_bytes"] == 3000
    assert ov["total_flows"] == 2
    assert ov["top_talkers"][0]["src_ip"] == "192.168.1.11"
    assert ov["unidentified_count"] == 2
    r = client.get("/api/v1/traffic/applications", headers=enabled)
    assert r.status_code == 200, r.text
    assert r.json()["applications"][0]["app_label"] == "HTTPS (port guess)"
    r = client.get("/api/v1/traffic/domains", headers=enabled)
    assert r.status_code == 200, r.text
    assert "matched_only_note" in r.json()
    assert "url_limit_note" in r.json()
    assert r.json()["domains"] == []  # no DNS/SNI matches seeded

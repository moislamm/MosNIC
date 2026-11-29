"""A6 enterprise inventory rework (Round 2, Alembic 0020).

Covers:
  * inventory_grouping pure functions: new "type" + "trusted" keys,
    two-level grouping (subgroups sum to the group, groups sum to
    the total) over 2,000 synthetic devices, pagination unchanged.
  * The live API (SQLite test DB): GET /devices/groups by type /
    trusted / with subgroup_by (reconciliation vs the flat list
    X-Total-Count), GET /devices with group+subgroup filter and
    ?device_type=, PATCH device_type set/clear/validation.
  * Saved views (GET/POST/DELETE /inventory/views): create/list/
    delete, duplicate-name 409, bad filter/column/density/page_size
    400s, per-user isolation (a second user sees none of the first
    user's views and cannot delete them — 404, not a leak), 401.
  * Migration 0020: revision/down_revision chain + upgrade/
    downgrade/up-grade on SQLite (devices.device_type +
    inventory_views table + unique (user_id, name)).
"""
import importlib.util
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text

from backend.app.database import SessionLocal
from backend.app.models import Device
from backend.app.services.inventory_grouping import (
    GROUP_BY_KEYS, group_devices, group_devices_2level, group_key, paginate,
)

ROOT = Path(__file__).resolve().parents[1]
MIGRATION_PATH = ROOT / "backend" / "alembic" / "versions" / "0020_inventory_views_device_type.py"


def _seed(n, ip_prefix="192.168.1.", start=1, **kw):
    s = SessionLocal()
    ids = []
    for i in range(n):
        row = Device(ip=ip_prefix + str(start + i),
                     hostname=f"host-{i}",
                     os_name=kw.get("os_name", "Linux"),
                     mac_vendor=kw.get("mac_vendor", "Cisco"),
                     status=kw.get("status", "active"),
                     device_type=kw.get("device_type"),
                     trusted=kw.get("trusted", True),
                     first_seen=datetime.utcnow() - timedelta(days=1),
                     last_seen=datetime.utcnow())
        s.add(row)
        s.flush()
        ids.append(row.id)
    s.commit()
    s.close()
    return ids


# ---------------------------------------------------------- pure grouping ---

def test_group_by_keys_include_type_and_trusted():
    # Superset, not exact: sibling workstreams may add keys (A10
    # added "class"/"tag" to the same tuple) — A6 only requires its
    # own keys to be present.
    assert {"subnet", "type", "vendor", "os", "status", "trusted"} <= set(GROUP_BY_KEYS)


def test_group_key_type_and_trusted():
    assert group_key({"device_type": "server"}, "type") == "server"
    assert group_key({"device_type": None}, "type") == "Unclassified"
    assert group_key({"device_type": ""}, "type") == "Unclassified"
    assert group_key({"trusted": True}, "trusted") == "Trusted"
    assert group_key({"trusted": False}, "trusted") == "Unknown device"
    assert group_key({}, "trusted") == "Unknown device"


def test_two_level_grouping_reconciles_at_scale():
    """2,000 synthetic devices: every subgroup sum == its group count,
    and the group counts sum to 2,000 — the reconciliation the UI
    displays. Subnet x type, 8 subnets x 4 types."""
    devices = []
    types = ["server", "workstation", "network", "printer"]
    for i in range(2000):
        devices.append({"ip": f"10.0.{i % 8}.{1 + (i // 8) % 250}",
                        "device_type": types[(i // 8) % 4],
                        "mac_vendor": "Cisco" if i % 2 else "HP",
                        "os_name": "Linux", "status": "active", "trusted": True})
    groups = group_devices_2level(devices, "subnet", "type")
    assert len(groups) == 8
    assert sum(g["count"] for g in groups) == 2000
    for g in groups:
        assert sum(sg["count"] for sg in g["subgroups"]) == g["count"]
        assert {sg["key"] for sg in g["subgroups"]} == set(types)
    # Same rows, one level: identical top-level counts.
    flat = {g["key"]: g["count"] for g in group_devices(devices, "subnet")}
    assert {g["key"]: g["count"] for g in groups} == flat
    # Pagination still slices cleanly at this scale.
    page, total, pages = paginate(devices, 40, 50)
    assert (len(page), total, pages) == (50, 2000, 40)
    with pytest.raises(ValueError):
        group_devices_2level(devices, "subnet", "subnet")  # same key twice


# ------------------------------------------------------------- groups API ---

def test_groups_by_type_and_trusted(client, auth_headers):
    _seed(3, ip_prefix="192.168.1.", device_type="server")
    _seed(2, ip_prefix="192.168.13.", device_type="printer", trusted=False)
    _seed(1, ip_prefix="192.168.14.", device_type=None)
    r = client.get("/api/v1/devices/groups?group_by=type", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert {g["key"]: g["count"] for g in r.json()["groups"]} == {
        "server": 3, "printer": 2, "Unclassified": 1}
    assert r.json()["total"] == 6
    r = client.get("/api/v1/devices/groups?group_by=trusted", headers=auth_headers)
    assert {g["key"]: g["count"] for g in r.json()["groups"]} == {
        "Trusted": 4, "Unknown device": 2}
    # Old keys still work and the exact-shape contract is unchanged
    # (no subgroups key unless subgroup_by was sent).
    r = client.get("/api/v1/devices/groups?group_by=os", headers=auth_headers)
    assert r.json()["groups"] == [{"key": "Linux", "label": "Linux", "count": 6}]


def test_groups_subgroup_reconciles_with_flat_list(client, auth_headers):
    _seed(6, ip_prefix="192.168.1.", device_type="server")
    _seed(4, ip_prefix="192.168.1.", start=101, device_type="printer")
    _seed(5, ip_prefix="192.168.13.", device_type="server")
    # Flat total under the same (empty) filters.
    flat = client.get("/api/v1/devices?limit=1", headers=auth_headers)
    assert flat.headers["x-total-count"] == "15"
    r = client.get("/api/v1/devices/groups?group_by=subnet&subgroup_by=type",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["subgroup_by"] == "type"
    assert body["total"] == 15  # == flat X-Total-Count
    by_key = {g["key"]: g for g in body["groups"]}
    assert by_key["192.168.1.0/24"]["count"] == 10
    assert {sg["key"]: sg["count"] for sg in by_key["192.168.1.0/24"]["subgroups"]} == {
        "server": 6, "printer": 4}
    assert {sg["key"]: sg["count"] for sg in by_key["192.168.13.0/24"]["subgroups"]} == {
        "server": 5}
    for g in body["groups"]:
        assert sum(sg["count"] for sg in g["subgroups"]) == g["count"]
    # Bad subgroup values are 400s, never silent wrong answers.
    assert client.get("/api/v1/devices/groups?group_by=subnet&subgroup_by=subnet",
                      headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices/groups?group_by=subnet&subgroup_by=nope",
                      headers=auth_headers).status_code == 400


def test_list_subgroup_filter_and_device_type_filter(client, auth_headers):
    _seed(4, ip_prefix="192.168.1.", device_type="server")
    _seed(3, ip_prefix="192.168.1.", start=101, device_type="printer")
    _seed(2, ip_prefix="192.168.13.", device_type="server")
    r = client.get("/api/v1/devices?group_by=subnet&group=192.168.1.0/24"
                   "&subgroup_by=type&subgroup=printer&limit=500", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.headers["x-total-count"] == "3"
    assert all(d["ip"].startswith("192.168.1.") and d["device_type"] == "printer"
               for d in r.json())
    r = client.get("/api/v1/devices?device_type=server&limit=500", headers=auth_headers)
    assert r.headers["x-total-count"] == "6"
    r = client.get("/api/v1/devices?device_type=Unclassified&limit=500", headers=auth_headers)
    assert r.headers["x-total-count"] == "0"
    # Subgroup without a group, and subgroup == group_by, are 400s.
    assert client.get("/api/v1/devices?subgroup_by=type&subgroup=server",
                      headers=auth_headers).status_code == 400
    assert client.get("/api/v1/devices?group_by=type&group=server&subgroup_by=type&subgroup=server",
                      headers=auth_headers).status_code == 400


def test_patch_device_type(client, auth_headers):
    ids = _seed(1, ip_prefix="192.168.1.", device_type=None)
    did = str(ids[0])
    r = client.patch(f"/api/v1/devices/{did}", json={"device_type": "server"},
                     headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["device_type"] == "server"
    r = client.get(f"/api/v1/devices/{did}", headers=auth_headers)
    assert r.json()["device_type"] == "server"
    # Empty string clears it back to Unclassified (null).
    r = client.patch(f"/api/v1/devices/{did}", json={"device_type": "  "},
                     headers=auth_headers)
    assert r.status_code == 200 and r.json()["device_type"] is None
    # Over-long type is a 400, not a silent truncation.
    r = client.patch(f"/api/v1/devices/{did}", json={"device_type": "x" * 51},
                     headers=auth_headers)
    assert r.status_code == 400


# ------------------------------------------------------------- saved views ---

def _view_payload(name="Subnet view", **over):
    payload = {"name": name,
               "filters": {"group_by": "subnet", "sort": "ip"},
               "columns": ["ip", "hostname", "type", "os"],
               "density": "compact", "page_size": 50}
    payload.update(over)
    return payload


def test_saved_views_crud_and_validation(client, auth_headers):
    assert client.get("/api/v1/inventory/views").status_code == 401
    r = client.get("/api/v1/inventory/views", headers=auth_headers)
    assert r.status_code == 200 and r.json() == []
    r = client.post("/api/v1/inventory/views", json=_view_payload(), headers=auth_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["name"] == "Subnet view" and body["density"] == "compact"
    assert body["page_size"] == 50 and body["filters"]["group_by"] == "subnet"
    assert body["columns"] == ["ip", "hostname", "type", "os"]
    vid = body["id"]
    r = client.get("/api/v1/inventory/views", headers=auth_headers)
    assert [v["id"] for v in r.json()] == [vid]
    # Duplicate name for the same user is a 409.
    r = client.post("/api/v1/inventory/views", json=_view_payload(), headers=auth_headers)
    assert r.status_code == 409
    # Unknown filter key / column / density / page_size are 400s.
    assert client.post("/api/v1/inventory/views",
                       json=_view_payload(name="b1", filters={"bogus": 1}),
                       headers=auth_headers).status_code == 400
    assert client.post("/api/v1/inventory/views",
                       json=_view_payload(name="b2", columns=["ip", "nope"]),
                       headers=auth_headers).status_code == 400
    assert client.post("/api/v1/inventory/views",
                       json=_view_payload(name="b3", density="wide"),
                       headers=auth_headers).status_code == 400
    assert client.post("/api/v1/inventory/views",
                       json=_view_payload(name="b4", page_size=7),
                       headers=auth_headers).status_code == 400
    assert client.post("/api/v1/inventory/views",
                       json=_view_payload(name="b5", filters={"group_by": "nope"}),
                       headers=auth_headers).status_code == 400
    assert client.post("/api/v1/inventory/views",
                       json=_view_payload(name="b6", filters={"group_by": "subnet",
                                                              "subgroup_by": "subnet"}),
                       headers=auth_headers).status_code == 400
    # Delete, then the list is empty again; deleting again is a 404.
    r = client.delete(f"/api/v1/inventory/views/{vid}", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert client.get("/api/v1/inventory/views", headers=auth_headers).json() == []
    assert client.delete(f"/api/v1/inventory/views/{vid}",
                         headers=auth_headers).status_code == 404


def test_saved_views_are_per_user(client, auth_headers):
    r = client.post("/api/v1/inventory/views", json=_view_payload(), headers=auth_headers)
    assert r.status_code == 201, r.text
    vid = r.json()["id"]
    # A second user (junior) sees none of the admin's views and
    # cannot delete them — 404, indistinguishable from missing.
    r = client.post("/api/v1/users", json={
        "username": "a6_junior", "email": "a6_junior@example.com",
        "password": "Str0ngPass!", "role": "junior"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "a6_junior", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    other = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/v1/inventory/views", headers=other).json() == []
    assert client.delete(f"/api/v1/inventory/views/{vid}", headers=other).status_code == 404
    # The same name is fine for a different user (uniqueness is per-user).
    r = client.post("/api/v1/inventory/views", json=_view_payload(), headers=other)
    assert r.status_code == 201, r.text
    # And the admin's view is still there afterwards.
    assert [v["id"] for v in client.get("/api/v1/inventory/views",
                                        headers=auth_headers).json()] == [vid]


# -------------------------------------------------------------- migration ---

def test_migration_0020_chain_and_up_down_up():
    spec = importlib.util.spec_from_file_location("mig_0020", str(MIGRATION_PATH))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.revision == "0020"
    assert mod.down_revision == "0017"
    from alembic import op as real_op
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE users (id CHAR(32) PRIMARY KEY)"))
        conn.execute(text("CREATE TABLE devices (id CHAR(32) PRIMARY KEY)"))
    def _run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()
    _run("upgrade")
    assert "device_type" in {c["name"] for c in inspect(engine).get_columns("devices")}
    assert "inventory_views" in set(inspect(engine).get_table_names())
    cols = {c["name"] for c in inspect(engine).get_columns("inventory_views")}
    assert {"id", "user_id", "name", "filters", "columns", "density",
            "page_size", "created_at", "updated_at"} <= cols
    _run("downgrade")
    assert "device_type" not in {c["name"] for c in inspect(engine).get_columns("devices")}
    assert "inventory_views" not in set(inspect(engine).get_table_names())
    _run("upgrade")
    assert "inventory_views" in set(inspect(engine).get_table_names())

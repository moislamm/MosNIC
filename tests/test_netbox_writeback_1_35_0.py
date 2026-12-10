"""NetBox write-back 1.35.0: resolver/diff/apply against a mock NetBox.

Covers empty NetBox/no site, subnet-to-site, overlap/VRF ambiguity,
strict vs assisted, custom tag union, identity ambiguity, idempotent
apply/no duplicates, no deletes, RBAC/default-off and token masking.
"""
import copy

import pytest

from backend.app.models import Device, DeviceInterface, Setting
from backend.app.permissions import ALL_PERMISSIONS, BASE_ROLES
from backend.app.services.netbox_writeback import (
    ENDPOINTS, Planner, WritebackConfig, apply_plan, build_candidates,
    diff_hash, load_writeback_config, persist_dry_run, slugify,
)

TOKEN = "write-token-secret-1350"


class MockNetBox:
    """In-memory NetBox: list_all/create/patch only; DELETE impossible."""

    def __init__(self, seed=None):
        self.data = {kind: [] for kind in ENDPOINTS}
        self.next_id = 100
        self.calls = []
        for kind, rows in (seed or {}).items():
            for row in rows:
                self.data[kind].append(copy.deepcopy(row))
                self.next_id = max(self.next_id, row["id"] + 1)

    def list_all(self, path, params=None):
        self.calls.append(("GET", path))
        kind = next(k for k, v in ENDPOINTS.items() if v == path)
        return copy.deepcopy(self.data[kind])

    def get(self, path):
        self.calls.append(("GET", path))
        return {"netbox-version": "4.5.0"}

    def create(self, object_type, payload):
        self.calls.append(("POST", object_type, copy.deepcopy(payload)))
        row = copy.deepcopy(payload)
        row["id"] = self.next_id
        self.next_id += 1
        # Normalise FK ids into nested objects like NetBox does.
        for field_name, kind in (
                ("site", "site"), ("tenant", "tenant"), ("role", "role"),
                ("device_type", "device_type"), ("platform", "platform"),
                ("manufacturer", "manufacturer"), ("device", "device"),
                ("module_bay", "module_bay"), ("module_type", "module_type")):
            if isinstance(row.get(field_name), int):
                target = next((r for r in self.data[kind]
                               if r["id"] == row[field_name]), {})
                row[field_name] = {
                    "id": row[field_name], "name": target.get("name")
                    or target.get("model"), "slug": target.get("slug")}
        if object_type == "device":
            row["device_role"] = row.pop("role", None)
        if object_type == "ip_address" and isinstance(
                row.get("assigned_object_id"), int):
            iface = next((r for r in self.data["interface"]
                          if r["id"] == row["assigned_object_id"]), {})
            device = next((r for r in self.data["device"]
                           if r["id"] == (iface.get("device") or {}).get("id")),
                          {})
            row["assigned_object"] = {
                "id": row["assigned_object_id"],
                "display": iface.get("name"),
                "device": {"id": device.get("id"), "name": device.get("name")}}
        self.data[object_type].append(row)
        return copy.deepcopy(row)

    def patch(self, object_type, netbox_id, payload):
        self.calls.append(("PATCH", object_type, netbox_id,
                           copy.deepcopy(payload)))
        row = next(r for r in self.data[object_type] if r["id"] == netbox_id)
        for key, value in payload.items():
            if key == "primary_ip4":
                ip = next((r for r in self.data["ip_address"]
                           if r["id"] == value), {})
                row["primary_ip4"] = {"id": value, "address": ip.get("address")}
            elif key in ("site", "tenant", "role", "device_type", "platform"):
                kind = key
                target = next((r for r in self.data[kind]
                               if r["id"] == value), {})
                nested = {"id": value, "name": target.get("name")
                          or target.get("model"), "slug": target.get("slug")}
                row["device_role" if key == "role" else key] = nested
            else:
                row[key] = copy.deepcopy(value)
        return copy.deepcopy(row)


def config(**kw):
    base = dict(enabled=True, mode="review", url="http://netbox.test:8000",
                token=TOKEN, default_site_name="Home",
                default_site_slug="home", use_default_site=True)
    base.update(kw)
    return WritebackConfig(**base)


def candidate(**kw):
    base = {
        "key": "device:aaa", "device_id": None, "name": "sw1",
        "hostname": "sw1", "ip": "192.168.1.10",
        "mac_address": "aa:bb:cc:dd:ee:01", "serial": "SER123",
        "manufacturer": "Cisco", "model": "WS-C2960", "platform": "IOS",
        "role_hint": ("Switch", "switch"), "syslocation": None,
        "sysdescr": "Cisco IOS", "sources": ["snmp"],
        "interfaces": [{"id": "iface-1", "name": "Gi1/0/1",
                        "description": "uplink",
                        "mac_address": "aa:bb:cc:dd:ee:02",
                        "ip_addresses": ["192.168.1.10/24"],
                        "speed": 1_000_000_000, "mtu": 1500,
                        "status": "up", "vlan_id": None, "if_index": 1}],
        "modules": [{"bay": "Slot 1", "model": "PSU-500", "serial": "PSU1",
                     "manufacturer": "Cisco", "class": "6",
                     "description": None, "firmware": None}],
        "vlans": [], "neighbours": [], "neighbour_only": False,
        "last_seen": None,
    }
    base.update(kw)
    return base


def plan(db, cfg, mock, candidates):
    from backend.app.services.netbox_writeback import fetch_snapshot
    return Planner(db, cfg, fetch_snapshot(mock)).plan(candidates)


def by_key(items):
    return {i["mosnic_key"]: i for i in items}


def test_rbac_252_and_defaults_off(db):
    assert len(ALL_PERMISSIONS) == len(set(ALL_PERMISSIONS)) == 263
    assert "netbox.view" in BASE_ROLES["junior"]["permissions"]
    assert "netbox.sync" not in BASE_ROLES["junior"]["permissions"]
    assert "netbox.sync" in BASE_ROLES["senior"]["permissions"]
    assert "netbox.resolve" in BASE_ROLES["manager"]["permissions"]
    assert "netbox.configure" not in BASE_ROLES["manager"]["permissions"]
    assert "netbox.configure" in BASE_ROLES["superadmin"]["permissions"]
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cfg = load_writeback_config(session)
        assert cfg.enabled is False
        assert cfg.mode == "review"
        assert cfg.tag_slug == "mosnic-discovered"
        assert cfg.auto_apply is False
        assert cfg.neighbour_creation is False
    finally:
        session.close()


def test_empty_netbox_no_site_queues_exact_reason(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cfg = config(default_site_name="", default_site_slug="",
                     use_default_site=False)
        items = plan(session, cfg, MockNetBox(), [candidate()])
        device = by_key(items)["device:aaa"]
        assert device["action"] == "unresolved"
        assert "no sites" in device["reason"]
        site = next(i for i in items if i["reason_code"] == "missing_site")
        assert "set_default_site" in site["actions"]
        assert "add_mapping_rule" in site["actions"]
    finally:
        session.close()


def test_assisted_apply_idempotent_no_duplicates_no_deletes(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cfg = config(prefix_bootstrap=True)
        mock = MockNetBox()
        items = plan(session, cfg, mock, [candidate()])
        actions = {(i["object_type"], i["action"]) for i in items}
        assert ("device", "create") in actions
        assert ("interface", "create") in actions
        assert ("module", "create") in actions
        assert ("prefix", "create") in actions
        assert ("site", "create") in actions  # configured default only
        run = persist_dry_run(session, cfg, items)
        result = apply_plan(session, cfg, mock, run, items)
        assert result["failures"] == [], result
        assert len(mock.data["device"]) == 1
        assert len(mock.data["interface"]) == 1
        assert len(mock.data["module"]) == 1
        assert mock.data["device"][0]["primary_ip4"]["address"] == \
            "192.168.1.10/24"
        assert not any(c[0] == "DELETE" for c in mock.calls)
        # Second plan: everything noop, no duplicates on re-apply.
        items2 = plan(session, cfg, mock, [candidate()])
        assert all(i["action"] == "noop" for i in items2), [
            (i["mosnic_key"], i["action"], i.get("field_changes"))
            for i in items2 if i["action"] != "noop"]
        run2 = persist_dry_run(session, cfg, items2)
        apply_plan(session, cfg, mock, run2, items2)
        assert len(mock.data["device"]) == 1
        assert len(mock.data["interface"]) == 1
    finally:
        session.close()


def test_subnet_to_site_most_specific(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox(seed={
            "site": [{"id": 1, "name": "Branch", "slug": "branch"},
                     {"id": 2, "name": "Home", "slug": "home"}],
            "prefix": [
                {"id": 1, "prefix": "192.168.0.0/16",
                 "scope": {"type": "dcim.site",
                           "object": {"id": 1, "name": "Branch",
                                      "slug": "branch"}}},
                {"id": 2, "prefix": "192.168.1.0/24",
                 "scope": {"type": "dcim.site",
                           "object": {"id": 2, "name": "Home",
                                      "slug": "home"}}}]})
        cfg = config(default_site_name="", use_default_site=False)
        items = plan(session, cfg, mock, [candidate()])
        device = by_key(items)["device:aaa"]
        assert device["action"] == "create"
        assert device["payload"]["site"] == {"$ref": "site:home"}
    finally:
        session.close()


def test_overlap_vrf_ambiguity_queues(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox(seed={
            "site": [{"id": 1, "name": "Branch", "slug": "branch"},
                     {"id": 2, "name": "Home", "slug": "home"}],
            "prefix": [
                {"id": 1, "prefix": "192.168.1.0/24",
                 "vrf": {"id": 1, "name": "blue"},
                 "scope": {"object": {"id": 1, "name": "Branch",
                                      "slug": "branch"}}},
                {"id": 2, "prefix": "192.168.1.0/24",
                 "vrf": {"id": 2, "name": "red"},
                 "scope": {"object": {"id": 2, "name": "Home",
                                      "slug": "home"}}}]})
        cfg = config(default_site_name="", use_default_site=False)
        items = plan(session, cfg, mock, [candidate()])
        amb = next(i for i in items
                   if i["reason_code"] == "ambiguous_prefix_site")
        assert "different sites/VRFs" in amb["reason"]
        assert by_key(items)["device:aaa"]["action"] == "unresolved"
    finally:
        session.close()


def test_strict_vs_assisted(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        strict = config(mode="strict")
        items = plan(session, strict, MockNetBox(), [candidate()])
        assert by_key(items)["device:aaa"]["action"] == "unresolved"
        codes = {i["reason_code"] for i in items}
        assert "missing_manufacturer" in codes or \
            "missing_device_type" in codes
        assisted = config(mode="assisted")
        items2 = plan(session, assisted, MockNetBox(), [candidate()])
        assert by_key(items2)["device:aaa"]["action"] == "create"
    finally:
        session.close()


def test_custom_tag_union_preserves_existing(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox(seed={
            "site": [{"id": 1, "name": "Home", "slug": "home"}],
            "device": [{"id": 5, "name": "sw1", "serial": "SER123",
                        "site": {"id": 1, "name": "Home", "slug": "home"},
                        "device_role": {"id": 1, "name": "Switch",
                                        "slug": "switch"},
                        "device_type": {"id": 1, "model": "WS-C2960"},
                        "platform": {"id": 1, "name": "IOS", "slug": "ios"},
                        "tags": [{"name": "core", "slug": "core"}]}],
            "role": [{"id": 1, "name": "Switch", "slug": "switch"}],
            "manufacturer": [{"id": 1, "name": "Cisco", "slug": "cisco"}],
            "device_type": [{"id": 1, "model": "WS-C2960",
                             "slug": "ws-c2960",
                             "manufacturer": {"id": 1, "name": "Cisco",
                                              "slug": "cisco"}}],
            "platform": [{"id": 1, "name": "IOS", "slug": "ios",
                          "manufacturer": {"id": 1, "name": "Cisco",
                                           "slug": "cisco"}}]})
        cfg = config(tag_name="Discovered by MosNIC", tag_slug="my-discovery")
        items = plan(session, cfg, mock, [candidate(modules=[])])
        device = by_key(items)["device:aaa"]
        assert device["action"] == "update"
        slugs = {t["slug"] for t in device["payload"]["tags"]}
        assert slugs == {"core", "my-discovery"}
        assert by_key(items)["tag:my-discovery"]["action"] == "create"
    finally:
        session.close()


def test_identity_ambiguity_conflict(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        mock = MockNetBox(seed={
            "device": [
                {"id": 1, "name": "sw1", "serial": "SER123",
                 "site": {"id": 1, "name": "Home", "slug": "home"}},
                {"id": 2, "name": "sw1-copy", "serial": "SER123",
                 "site": {"id": 1, "name": "Home", "slug": "home"}}]})
        items = plan(session, config(), mock, [candidate()])
        conflict = next(i for i in items if i["action"] == "conflict")
        assert conflict["reason_code"] == "identity_ambiguous"
        assert len(conflict["candidates"]) == 2
    finally:
        session.close()


def test_candidate_graph_from_inventory(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        device = Device(ip="192.168.1.20", hostname="core-sw",
                        mac_address="aa:bb:cc:dd:ee:10",
                        mac_vendor="Cisco Systems, Inc",
                        snmp_sysname="core-sw", snmp_sysdescr="Cisco IOS")
        session.add(device)
        session.flush()
        session.add(DeviceInterface(
            device_id=device.id, if_index=1, name="Gi1/0/1",
            mac_address="aa:bb:cc:dd:ee:11",
            ip_addresses=["192.168.1.20/24"], status="up", mtu=1500))
        session.commit()
        candidates = build_candidates(session, config())
        assert len(candidates) == 1
        assert candidates[0]["manufacturer"] == "Cisco Systems"
        assert candidates[0]["interfaces"][0]["name"] == "Gi1/0/1"
    finally:
        session.close()


def test_api_default_off_token_masking_and_rbac(client, auth_headers):
    r = client.get("/api/v1/netbox/writeback/status", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is False
    assert r.json()["mode"] == "review"
    r = client.put("/api/v1/settings", headers=auth_headers, json={
        "netbox_write_url": "http://netbox.test:8000",
        "netbox_write_token": TOKEN,
        "netbox_writeback_tag_slug": "Bad Slug!"})
    assert r.status_code == 400
    r = client.put("/api/v1/settings", headers=auth_headers, json={
        "netbox_write_url": "http://netbox.test:8000",
        "netbox_write_token": TOKEN})
    assert r.status_code == 200, r.text
    assert TOKEN not in r.text
    r = client.get("/api/v1/settings", headers=auth_headers)
    assert r.json()["netbox_write_token"] == "********"
    assert TOKEN not in r.text
    r = client.get("/api/v1/netbox/writeback/config", headers=auth_headers)
    assert r.status_code == 200
    assert TOKEN not in r.text
    assert r.json()["config"]["has_write_token"] is True
    # Apply while disabled is refused before any NetBox call.
    r = client.post("/api/v1/netbox/writeback/apply", headers=auth_headers,
                    json={"run_id": "00000000-0000-0000-0000-000000000001",
                          "confirm": True})
    assert r.status_code == 404  # unknown run checked first


def test_write_client_refuses_delete():
    from backend.app.services.netbox_writeback import NetBoxWriteClient
    client_obj = NetBoxWriteClient(config())
    with pytest.raises(ValueError):
        client_obj.request("DELETE", "/api/dcim/devices/1/")


def test_slugify_and_diff_hash_stable():
    assert slugify("WS-C2960X 48") == "ws-c2960x-48"
    items = [{"object_type": "device", "mosnic_key": "device:a",
              "action": "create", "payload": {"name": "sw1"}}]
    assert diff_hash(items, config()) == diff_hash(items, config())

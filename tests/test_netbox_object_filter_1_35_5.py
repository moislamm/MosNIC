"""NetBox write-back object-type filter (1.35.5).

Selection is dependency-aware: prerequisites auto-include, excluded
types are neither pulled from inventory nor planned, and an unsaved
selection preserves pre-filter (legacy toggle) behaviour exactly.
Mock NetBox only — no live NetBox data is touched.
"""
import json

import pytest

from backend.app.models import Device, DeviceInterface, DeviceVlan, Setting
from backend.app.services.netbox_writeback import (
    OBJECT_TYPES, build_candidates, diff_hash, effective_object_types,
    legacy_object_types, load_writeback_config, parse_object_types,
    validate_writeback_value,
)
from tests.test_netbox_writeback_1_35_0 import (
    MockNetBox, candidate, config, plan,
)


def types_of(items):
    return {i["object_type"] for i in items}


def test_closure_auto_includes_prerequisites():
    assert effective_object_types(["ip_addresses"]) == [
        "devices", "interfaces", "ip_addresses", "supporting"]
    assert effective_object_types(["cables"]) == [
        "devices", "interfaces", "neighbours", "cables", "supporting"]
    assert effective_object_types(["modules"]) == [
        "devices", "modules", "supporting"]
    assert effective_object_types(["prefixes", "vlans"]) == [
        "prefixes", "vlans", "supporting"]
    assert effective_object_types([]) == []
    cfg = config(object_types=["ip_addresses"])
    assert cfg.auto_included_object_types == [
        "devices", "interfaces", "supporting"]


def test_parse_and_validate_selection():
    assert parse_object_types("") is None
    assert parse_object_types(None) is None
    assert parse_object_types('["vlans", "devices"]') == [
        "devices", "vlans"]
    assert parse_object_types(["devices", "devices"]) == ["devices"]
    with pytest.raises(ValueError):
        parse_object_types(["routers"])
    stored = validate_writeback_value(
        "netbox_writeback_object_types", ["vlans", "prefixes"])
    assert json.loads(stored) == ["prefixes", "vlans"]
    assert validate_writeback_value(
        "netbox_writeback_object_types", "") == ""


def test_legacy_defaults_preserve_behaviour(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cfg = load_writeback_config(session)
        assert cfg.object_types is None
        assert cfg.selected_object_types == legacy_object_types(
            False, False, False)
        assert "cables" not in cfg.effective_object_types
        # Legacy toggles on (Mo's live shape) => everything selected.
        for key in ("netbox_writeback_prefix_bootstrap",
                    "netbox_writeback_neighbour_creation",
                    "netbox_writeback_cable_creation"):
            session.add(Setting(key=key, value="true"))
        session.commit()
        cfg = load_writeback_config(session)
        assert cfg.effective_object_types == list(OBJECT_TYPES)
        # A saved selection wins and derives the legacy toggles.
        session.add(Setting(
            key="netbox_writeback_object_types",
            value=json.dumps(["devices"])))
        session.commit()
        cfg = load_writeback_config(session)
        assert cfg.selected_object_types == ["devices"]
        assert cfg.effective_object_types == ["devices", "supporting"]
        assert cfg.cable_creation is False
        assert cfg.neighbour_creation is False
        assert cfg.prefix_bootstrap is False
    finally:
        session.close()


def test_devices_only_plans_no_children(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cand = candidate(vlans=[{"vlan_id": 10, "name": "users"}])
        cand["interfaces"][0]["vlan_id"] = 10
        items = plan(session, config(object_types=["devices"]),
                     MockNetBox(), [cand])
        assert types_of(items) <= {
            "tag", "site", "manufacturer", "device_type", "role",
            "device"}
        device = next(i for i in items if i["object_type"] == "device")
        assert "platform" not in device["payload"]
        assert "tenant" not in device["payload"]
    finally:
        session.close()


def test_ip_selection_auto_includes_interface_and_device(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        items = plan(session, config(object_types=["ip_addresses"]),
                     MockNetBox(), [candidate()])
        assert {"device", "interface", "ip_address", "site",
                "device_type", "role", "tag"} <= types_of(items)
        assert "module" not in types_of(items)
        assert "platform" not in types_of(items)
        assert "prefix" not in types_of(items)
    finally:
        session.close()


def test_interfaces_without_ips_or_vlans(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cand = candidate(vlans=[{"vlan_id": 10, "name": "users"}])
        cand["interfaces"][0]["vlan_id"] = 10
        items = plan(session, config(object_types=["interfaces"]),
                     MockNetBox(), [cand])
        assert "interface" in types_of(items)
        assert "ip_address" not in types_of(items)
        assert "vlan" not in types_of(items)
        iface = next(i for i in items if i["object_type"] == "interface")
        assert "untagged_vlan" not in iface["payload"]
    finally:
        session.close()


def test_ipam_only_plans_no_device(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cand = candidate(vlans=[{"vlan_id": 10, "name": "users"}])
        items = plan(session,
                     config(object_types=["prefixes", "vlans"]),
                     MockNetBox(), [cand])
        assert "prefix" in types_of(items)
        assert "vlan" in types_of(items)
        assert "device" not in types_of(items)
        assert "interface" not in types_of(items)
        assert "ip_address" not in types_of(items)
        assert "manufacturer" not in types_of(items)
    finally:
        session.close()


def test_platforms_only_and_supporting_only(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        items = plan(session, config(object_types=["platforms"]),
                     MockNetBox(), [candidate()])
        assert types_of(items) <= {"tag", "site", "platform"}
        assert "platform" in types_of(items)
        items = plan(session, config(object_types=["supporting"]),
                     MockNetBox(), [candidate()])
        assert {"site", "manufacturer", "device_type", "role",
                "tag"} <= types_of(items)
        assert "device" not in types_of(items)
        assert "platform" not in types_of(items)
    finally:
        session.close()


def test_empty_selection_plans_nothing(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        items = plan(session, config(object_types=[]),
                     MockNetBox(), [candidate()])
        assert items == []
    finally:
        session.close()


def test_cables_auto_include_neighbour_device(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        local = candidate(neighbours=[{
            "protocol": "lldp", "neighbour_ip": "192.168.1.11",
            "neighbour_name": "sw2", "remote_port": "Gi1/0/2",
            "local_port": "Gi1/0/1", "source": "lldp"}])
        remote = candidate(
            key="neighbour:sw2:192.168.1.11", name="sw2",
            hostname="sw2", ip="192.168.1.11", serial=None,
            neighbour_only=True, local_device_key="device:aaa",
            interfaces=[{"id": None, "name": "Gi1/0/2",
                         "description": None, "mac_address": None,
                         "ip_addresses": [], "speed": None, "mtu": None,
                         "status": "up", "vlan_id": None,
                         "if_index": None}],
            modules=[], neighbours=[])
        items = plan(session, config(object_types=["cables"]),
                     MockNetBox(), [local, remote])
        assert "cable" in types_of(items)
        devices = [i for i in items if i["object_type"] == "device"]
        assert len(devices) == 2
        # Filtered out entirely when cables are not selected.
        items = plan(session, config(object_types=["devices"]),
                     MockNetBox(), [local, remote])
        assert "cable" not in types_of(items)
        assert len([i for i in items
                    if i["object_type"] == "device"]) == 1
    finally:
        session.close()


def test_strict_mode_preserved_with_filter(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        items = plan(session,
                     config(mode="strict", object_types=["devices"]),
                     MockNetBox(), [candidate()])
        device = next(i for i in items if i["object_type"] == "device")
        assert device["action"] == "unresolved"
        assert "interface" not in types_of(items)
    finally:
        session.close()


def test_unresolved_reason_for_excluded_site_dependency(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        cfg = config(object_types=["vlans"], default_site_name="",
                     default_site_slug="", use_default_site=False)
        cand = candidate(vlans=[{"vlan_id": 10, "name": "users"}])
        items = plan(session, cfg, MockNetBox(), [cand])
        vlan = next(i for i in items if i["object_type"] == "vlan")
        assert vlan["action"] == "unresolved"
        assert vlan["reason_code"] == "dependency_unresolved"
        assert "needs a site" in vlan["reason"]
    finally:
        session.close()


def test_candidate_pull_only_relevant_inventory(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        device = Device(ip="192.168.1.20", hostname="core-sw",
                        snmp_sysname="core-sw", snmp_sysdescr="Cisco IOS")
        session.add(device)
        session.flush()
        session.add(DeviceInterface(
            device_id=device.id, if_index=1, name="Gi1/0/1",
            ip_addresses=["192.168.1.20/24"], status="up"))
        session.add(DeviceVlan(device_id=device.id, vlan_id=10,
                               name="users"))
        session.commit()
        narrow = build_candidates(
            session, config(object_types=["devices"]))
        assert narrow[0]["interfaces"] == []
        assert narrow[0]["vlans"] == []
        assert narrow[0]["neighbours"] == []
        ipam = build_candidates(
            session, config(object_types=["prefixes", "vlans"]))
        assert ipam[0]["interfaces"][0]["ip_addresses"] == [
            "192.168.1.20/24"]
        assert ipam[0]["vlans"][0]["vlan_id"] == 10
        assert ipam[0]["modules"] == []
    finally:
        session.close()


def test_diff_hash_binds_selection():
    items = [{"object_type": "device", "mosnic_key": "device:a",
              "action": "create", "payload": {"name": "sw1"}}]
    assert diff_hash(items, config(object_types=["devices"])) != \
        diff_hash(items, config(object_types=["devices", "vlans"]))


def test_api_selection_round_trip(client, auth_headers):
    r = client.get("/api/v1/netbox/writeback/status",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["object_types_configured"] is False
    assert len(r.json()["object_type_catalogue"]) == len(OBJECT_TYPES)
    r = client.put("/api/v1/netbox/writeback/config",
                   headers=auth_headers, json={
                       "netbox_writeback_object_types":
                           ["ip_addresses"]})
    assert r.status_code == 200, r.text
    cfg = r.json()["config"]
    assert cfg["object_types"] == ["ip_addresses"]
    assert cfg["effective_object_types"] == [
        "devices", "interfaces", "ip_addresses", "supporting"]
    assert cfg["auto_included_object_types"] == [
        "devices", "interfaces", "supporting"]
    r = client.put("/api/v1/netbox/writeback/config",
                   headers=auth_headers, json={
                       "netbox_writeback_object_types": ["routers"]})
    assert r.status_code == 400
    # Settings endpoint accepts it too, and the report carries it.
    r = client.put("/api/v1/settings", headers=auth_headers, json={
        "netbox_writeback_object_types": '["prefixes", "vlans"]'})
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/netbox/writeback/report",
                   headers=auth_headers)
    assert r.json()["object_types"] == ["prefixes", "vlans"]

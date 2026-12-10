"""NetBox scan IP inventory scope (1.35.8).

Scan-discovered IPs (not only SNMP/CDP/LLDP) selectable by
date/time/range/IP/subnet/scan/profile/source/class/vendor/hostname,
preview + saved presets, diff hash binds scope, no deletes, mock
NetBox only — live NetBox data is never touched.
"""
from datetime import datetime, timedelta

import pytest

from backend.app.models import Device, DeviceInterface, Scan, ScanProfile
from backend.app.services.netbox_writeback import (
    build_candidates, delete_scope_preset, diff_hash, load_scope_presets,
    make_plan, parse_scope, persist_dry_run, preview_scope,
    save_scope_preset, scoped_config, select_scope_devices,
)
from tests.test_netbox_writeback_1_35_0 import MockNetBox, config

NOW = datetime(2026, 12, 9, 12, 0, 0)


def seed_devices(session):
    rows = [
        # scan-only, recent, in 192.168.1.0/24
        Device(ip="192.168.1.50", hostname="printer1",
               mac_address="aa:bb:cc:dd:ee:50", mac_vendor="HP",
               status="active", device_type="printer",
               first_seen=NOW - timedelta(days=2),
               last_seen=NOW - timedelta(hours=1)),
        # scan-only, old, other subnet
        Device(ip="192.168.13.50", hostname="oldhost",
               mac_vendor="Dell", status="inactive",
               device_type="server",
               first_seen=NOW - timedelta(days=60),
               last_seen=NOW - timedelta(days=40)),
        # SNMP device in scope subnet
        Device(ip="192.168.1.10", hostname="sw1",
               snmp_sysname="sw1", snmp_sysdescr="Cisco IOS",
               mac_vendor="Cisco", status="active",
               device_type="network",
               first_seen=NOW - timedelta(days=5),
               last_seen=NOW - timedelta(hours=2)),
        # archived
        Device(ip="192.168.1.99", hostname="gone", status="active",
               archived=True, first_seen=NOW, last_seen=NOW),
    ]
    for row in rows:
        session.add(row)
    session.commit()
    return rows


def test_parse_scope_validation_and_presets_dates():
    scope = parse_scope({
        "candidate_source": "scan_inventory", "date_preset": "7d",
        "date_field": "last_seen",
        "include": ["192.168.1.0/24", "10.0.0.5", "10.0.0.10-10.0.0.20"],
        "exclude": "192.168.1.99",
        "object_types": ["ip_addresses"],
    }, now=NOW)
    assert scope["date_from"] == (NOW - timedelta(days=7)).isoformat()
    assert scope["include"][0] == "192.168.1.0/24"
    assert parse_scope(None) is None
    assert parse_scope({}) is None
    for bad in ({"candidate_source": "everything"},
                {"date_preset": "year"},
                {"date_field": "created"},
                {"include": ["not-an-ip"]},
                {"include": ["10.0.0.20-10.0.0.10"]},
                {"date_preset": "custom",
                 "date_from": "2026-12-09", "date_to": "2026-12-01"},
                {"scan_types": ["nope"]},
                {"statuses": ["alive"]},
                {"recent_days": 0 - 1},
                {"object_types": ["routers"]}):
        with pytest.raises(ValueError):
            parse_scope(bad, now=NOW)


def test_scope_selects_scan_only_by_subnet_date_alive(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        seed_devices(session)
        scope = parse_scope({
            "candidate_source": "scan_inventory",
            "date_preset": "7d", "include": ["192.168.1.0/24"],
            "alive_only": True}, now=NOW)
        ips = [d.ip for d in select_scope_devices(session, scope)]
        assert ips == ["192.168.1.10", "192.168.1.50"]
        # exclude + range + single IP
        scope = parse_scope({
            "candidate_source": "scan_inventory",
            "include": ["192.168.1.40-192.168.1.60", "192.168.13.50"],
            "exclude": ["192.168.13.50"]}, now=NOW)
        assert [d.ip for d in select_scope_devices(session, scope)] == \
            ["192.168.1.50"]
        # hostname / vendor / class
        for extra in ({"hostname_contains": "print"},
                      {"vendors": ["hp"]},
                      {"device_types": ["printer"]}):
            scope = parse_scope(
                {"candidate_source": "scan_inventory", **extra}, now=NOW)
            assert [d.ip for d in
                    select_scope_devices(session, scope)] == \
                ["192.168.1.50"]
        # first_seen field
        scope = parse_scope({
            "candidate_source": "scan_inventory",
            "date_preset": "custom", "date_field": "first_seen",
            "date_from": (NOW - timedelta(days=3)).isoformat()}, now=NOW)
        assert "192.168.1.50" in [
            d.ip for d in select_scope_devices(session, scope)]
        assert "192.168.13.50" not in [
            d.ip for d in select_scope_devices(session, scope)]
    finally:
        session.close()


def test_scope_by_scan_and_profile(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        seed_devices(session)
        profile = ScanProfile(name="LAN", scan_type="standard")
        session.add(profile)
        session.flush()
        scan = Scan(scan_type="standard", targets=["192.168.1.0/24"],
                    profile_id=profile.id, status="completed",
                    start_time=NOW - timedelta(hours=2),
                    end_time=NOW - timedelta(hours=1),
                    created_at=NOW - timedelta(hours=2))
        session.add(scan)
        session.commit()
        for extra in ({"scan_ids": [str(scan.id)]},
                      {"profile_ids": [str(profile.id)]},
                      {"scan_types": ["standard"]},
                      {"date_preset": "custom", "date_field": "scan_time",
                       "date_from": (NOW - timedelta(days=1)).isoformat()}):
            scope = parse_scope(
                {"candidate_source": "scan_inventory", **extra}, now=NOW)
            ips = [d.ip for d in select_scope_devices(session, scope)]
            assert "192.168.1.50" in ips, extra
            assert "192.168.13.50" not in ips, extra
    finally:
        session.close()


def test_preview_counts_sample_pagination(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        seed_devices(session)
        scope = parse_scope({"candidate_source": "scan_inventory"},
                            now=NOW)
        preview = preview_scope(session, scope, limit=2, offset=0)
        assert preview["total_devices"] == 3  # archived excluded
        assert preview["total_ips"] == 3
        assert len(preview["sample"]) == 2
        page2 = preview_scope(session, scope, limit=2, offset=2)
        assert len(page2["sample"]) == 1
        assert preview["by_status"]["active"] == 2
    finally:
        session.close()


def test_scan_only_candidate_plans_ip_and_prefix(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        seed_devices(session)
        cfg = config(object_types=["ip_addresses", "prefixes"])
        # Legacy (no scope): scan-only printer is NOT a candidate.
        legacy = build_candidates(session, cfg)
        assert "192.168.1.50" not in [c["ip"] for c in legacy]
        scope = parse_scope({
            "candidate_source": "scan_inventory",
            "include": ["192.168.1.0/24"],
            "object_types": ["ip_addresses", "prefixes"]}, now=NOW)
        items, candidates, _snap = make_plan(
            session, cfg, MockNetBox(), scope=scope)
        assert "192.168.1.50" in [c["ip"] for c in candidates]
        ips = [i for i in items if i["object_type"] == "ip_address"]
        printer_ip = next(i for i in ips
                          if i["name"] == "192.168.1.50/32")
        assert printer_ip["action"] == "create"
        assert printer_ip["payload"]["dns_name"] == "printer1"
        assert "MAC aa:bb:cc:dd:ee:50" in \
            printer_ip["payload"]["description"]
        assert printer_ip["evidence"]["sources"] == ["scan"]
        # Containing prefix from the include CIDR, not invented.
        prefixes = [i["name"] for i in items
                    if i["object_type"] == "prefix"]
        assert "192.168.1.0/24" in prefixes
        # Device + synthetic mgmt interface are prerequisites.
        assert any(i["object_type"] == "device" and
                   i["name"] == "printer1" for i in items)
        assert any(i["object_type"] == "interface" and
                   i["name"] == "mgmt0" for i in items)
        # Out-of-scope IP never planned.
        assert not any("192.168.13.50" in (i["name"] or "")
                       for i in items)
    finally:
        session.close()


def test_scope_ip_filter_applies_to_interface_ips(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        rows = seed_devices(session)
        sw = rows[2]
        session.add(DeviceInterface(
            device_id=sw.id, name="Gi1/0/1",
            ip_addresses=["192.168.1.10/24", "10.9.9.1/24"]))
        session.commit()
        scope = parse_scope({
            "candidate_source": "all",
            "include": ["192.168.1.0/24"],
            "object_types": ["ip_addresses"]}, now=NOW)
        items, _c, _s = make_plan(session, config(), MockNetBox(),
                                  scope=scope)
        names = [i["name"] or "" for i in items]
        assert not any("10.9.9.1" in n for n in names)
    finally:
        session.close()


def test_diff_hash_binds_scope_and_presets_round_trip(db):
    from backend.app.database import SessionLocal
    session = SessionLocal()
    try:
        seed_devices(session)
        cfg = config()
        scope_a = parse_scope({"candidate_source": "scan_inventory",
                               "include": ["192.168.1.0/24"]}, now=NOW)
        scope_b = parse_scope({"candidate_source": "scan_inventory",
                               "include": ["192.168.13.0/24"]}, now=NOW)
        items, _c, _s = make_plan(session, cfg, MockNetBox(),
                                  scope=scope_a)
        assert diff_hash(items, scoped_config(cfg, scope_a),
                         scope=scope_a) != diff_hash(
                             items, scoped_config(cfg, scope_b),
                             scope=scope_b)
        run = persist_dry_run(session, cfg, items, scope=scope_a)
        assert run.config_snapshot["scope"] == scope_a
        assert run.diff_hash == diff_hash(
            items, scoped_config(cfg, scope_a), scope=scope_a)
        presets = save_scope_preset(session, "LAN printers", scope_a)
        assert [p["name"] for p in presets] == ["LAN printers"]
        assert load_scope_presets(session)[0]["scope"] == scope_a
        assert delete_scope_preset(session, "lan printers") == []
        with pytest.raises(ValueError):
            delete_scope_preset(session, "missing")
    finally:
        session.close()


def test_scope_api_preview_presets_dry_run_validation(client, auth_headers):
    r = client.post("/api/v1/netbox/writeback/scope/preview", json={
        "scope": {"candidate_source": "scan_inventory",
                  "include": ["192.168.1.0/24"]}},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["total_devices"] == 0
    r = client.post("/api/v1/netbox/writeback/scope/preview", json={
        "scope": {"include": ["bogus"]}}, headers=auth_headers)
    assert r.status_code == 400
    r = client.get("/api/v1/netbox/writeback/scope/options",
                   headers=auth_headers)
    assert r.status_code == 200
    assert "scan_inventory" in r.json()["candidate_sources"]
    r = client.post("/api/v1/netbox/writeback/scope/presets", json={
        "name": "LAN", "scope": {"candidate_source": "scan_inventory"}},
        headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/netbox/writeback/scope/presets",
                   headers=auth_headers)
    assert [p["name"] for p in r.json()["presets"]] == ["LAN"]
    r = client.delete("/api/v1/netbox/writeback/scope/presets/LAN",
                      headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["presets"] == []

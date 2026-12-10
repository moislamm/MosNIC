"""1.35.11 flexible Topology display: enriched bounded nodes,
facets/counts, KEV honesty and per-user saved-default allowlist."""
import json
from datetime import datetime

import pytest

from backend.app.api.v1 import topology as topology_api
from backend.app.database import SessionLocal
from backend.app.models import (
    Device, DeviceFieldProvenance, DeviceVlan, NetBoxMappingRule, Port,
    Scan, ScanProfile, VulnerabilityFinding)
from backend.app.services.topology_display import (
    parse_topology_display_defaults, validate_topology_display_defaults)


def test_display_defaults_preserve_standard_and_presets():
    default = parse_topology_display_defaults(None)
    assert default["preset"] == "default"
    assert default["label_field"] == "ip"
    assert default["sublabel_field"] == "hostname"
    assert default["colour_by"] == "score"
    assert default["group_by"] == "none"
    risk = parse_topology_display_defaults({"preset": "risk"})
    assert risk["colour_by"] == "vulnerability"
    assert "kev" in risk["badges"]
    # Corrupt stored values fall back, never break the page.
    assert parse_topology_display_defaults("{bad")["preset"] == "default"
    assert parse_topology_display_defaults(
        {"colour_by": "rainbow"})["colour_by"] == "score"


def test_display_defaults_strict_validation():
    saved = validate_topology_display_defaults({
        "preset": "custom", "colour_by": "vendor", "group_by": "site",
        "badges": ["kev", "kev", "ports"],
        "layers": {"flow_edges": False},
        "filters": {"vendor": "Cisco", "kev_only": True,
                    "min_vulnerabilities": 2},
    })
    assert saved["badges"] == ["kev", "ports"]
    assert saved["layers"]["flow_edges"] is False
    for bad in ({"nope": 1}, {"colour_by": "rainbow"},
                {"badges": ["sparkles"]},
                {"filters": {"severity": "spicy"}},
                {"filters": {"min_vulnerabilities": -1}}):
        with pytest.raises(ValueError):
            validate_topology_display_defaults(bad)


def test_topology_display_enrichment_and_facets(client, auth_headers, db,
                                               monkeypatch):
    monkeypatch.setattr(topology_api, "load_kev_cves",
                        lambda: {"CVE-2021-1234"})
    s = SessionLocal()
    try:
        device = Device(
            ip="192.168.44.10", hostname="core.local", os_name="Linux",
            status="active", mac_address="00:11:22:33:44:55",
            mac_vendor="Cisco", first_seen=datetime(2026, 12, 1),
            last_seen=datetime(2026, 12, 9),
            last_discovery_at=datetime(2026, 12, 9, 12),
            device_sources={"arp": True})
        s.add(device)
        s.flush()
        profile = ScanProfile(name="Display profile", scan_type="standard")
        s.add(profile)
        s.flush()
        scan = Scan(scan_type="standard", targets=["192.168.44.10"],
                    profile_id=profile.id,
                    start_time=datetime(2026, 12, 9, 11),
                    end_time=datetime(2026, 12, 9, 12))
        s.add(scan)
        s.flush()
        s.add(Port(device_id=device.id, port=443, protocol="tcp",
                   state="open", service_name="https",
                   service_product="nginx"))
        s.add(DeviceVlan(device_id=device.id, vlan_id=44))
        s.add(DeviceFieldProvenance(
            device_id=device.id, field="hostname", value="core.local",
            source_engine="snmp", confidence="high"))
        s.add(NetBoxMappingRule(
            kind="site", match_type="cidr", pattern="192.168.44.0/24",
            target_name="Home", target_slug="home", priority=1))
        s.add(VulnerabilityFinding(
            device_id=device.id, scan_id=scan.id, host=device.ip,
            template_id="t/cve", name="CVE-2021-1234 issue",
            severity="critical", source="nuclei",
            reference="https://example.invalid/CVE-2021-1234"))
        s.commit()
        device_id = str(device.id)
        scan_id = str(scan.id)
    finally:
        s.close()

    body = client.get("/api/v1/topology", headers=auth_headers).json()
    node = next(n for n in body["nodes"] if n["id"] == device_id)
    assert node["mac_address"] == "00:11:22:33:44:55"
    assert node["vendor"] == node["manufacturer"] == "Cisco"
    assert node["site"] == "Home" and node["site_source"] == "mapping_rule"
    assert node["vlans"] == [44]
    assert node["services"] == ["https"]
    assert node["ports"][0]["service_product"] == "nginx"
    assert set(node["sources"]) >= {"arp", "snmp", "nuclei"}
    assert node["latest_scan_id"] == scan_id
    assert node["latest_scan_profile"] == "Display profile"
    assert node["vulnerability_count"] == 1
    assert node["vulnerability_worst"] == "critical"
    assert node["kev_available"] is True and node["kev_count"] == 1
    assert body["display"]["totals"] == {
        "devices": 1, "edges": len(body["edges"]),
        "vulnerable_devices": 1, "kev_devices": 1, "kev_available": True}
    facets = body["display"]["facets"]
    assert facets["vendor"]["values"] == [{"value": "Cisco", "count": 1}]
    assert facets["site"]["values"] == [{"value": "Home", "count": 1}]
    assert facets["service"]["values"] == [{"value": "https", "count": 1}]


def test_topology_display_saved_default_allowlist(client, auth_headers, db):
    payload = {"preset": "risk", "filters": {"kev_only": True}}
    r = client.put("/api/v1/my-settings", headers=auth_headers, json={
        "topology_display_defaults": json.dumps(payload)})
    assert r.status_code == 200, r.text
    saved = json.loads(r.json()["topology_display_defaults"])
    assert saved["preset"] == "risk"
    assert saved["colour_by"] == "vulnerability"
    assert saved["filters"]["kev_only"] is True

    r = client.put("/api/v1/my-settings", headers=auth_headers, json={
        "topology_display_defaults": json.dumps({"colour_by": "rainbow"})})
    assert r.status_code == 400, r.text

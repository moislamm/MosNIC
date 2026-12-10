"""1.10.6: filtered CSV exports (Inventory, Port Explorer, Service
Discovery, Vulnerabilities) + the Roles catalogue contract.

The guarantee under test: an export returns EXACTLY the rows the
caller's current filters match — the same filters the list endpoint
takes, minus pagination. Every test compares the export row count
against the list endpoint's X-Total-Count for the same filters.

Also pins the GET /roles/permissions response shape ({groups,
all_permissions}) that the Roles page reads — the 1.10.6 Roles bug
was the frontend reading that object through asArray(), which only
unwraps {items}/{results}/{data} and returned [] on success, so the
New Role modal showed no permissions at all.
"""
import csv
import io

from backend.app.database import SessionLocal
from backend.app.models import (AssetClass, Device, DeviceTag, Port, Tag,
                                VulnerabilityFinding)


def _session():
    return SessionLocal()


def _seed_inventory():
    """3 devices: a printer (class printer, tag switch, jetdirect),
    a server (class server, ssh), an unclassified IoT host.
    Classes/tags are looked up by name first — the test DB ships the
    A10 seed classes, so creating them again violates the name unique
    constraint."""
    db = _session()
    printer_cls = db.query(AssetClass).filter_by(name="printer").first()
    if printer_cls is None:
        printer_cls = AssetClass(name="printer", is_builtin=False)
        db.add(printer_cls)
    server_cls = db.query(AssetClass).filter_by(name="server").first()
    if server_cls is None:
        server_cls = AssetClass(name="server", is_builtin=False)
        db.add(server_cls)
    switch_tag = db.query(Tag).filter_by(name="switch").first()
    if switch_tag is None:
        switch_tag = Tag(name="switch")
        db.add(switch_tag)
    db.commit()
    p = Device(ip="192.168.99.41", hostname="printer-1", status="active",
               device_type="printer", asset_class_id=printer_cls.id)
    s = Device(ip="192.168.99.42", hostname="server-1", status="active",
               device_type="server", asset_class_id=server_cls.id)
    u = Device(ip="192.168.99.43", hostname="iot-1", status="inactive")
    db.add_all([p, s, u])
    db.commit()
    db.add(DeviceTag(device_id=p.id, tag_id=switch_tag.id))
    db.add(Port(device_id=p.id, port=9100, protocol="tcp", state="open",
                service_name="jetdirect"))
    db.add(Port(device_id=s.id, port=22, protocol="tcp", state="open",
                service_name="ssh"))
    db.add(Port(device_id=s.id, port=80, protocol="tcp", state="open",
                service_name="http"))
    db.add(Port(device_id=u.id, port=443, protocol="tcp", state="closed",
                service_name="https"))
    db.commit()
    db.close()
    return p, s, u


def _seed_findings():
    db = _session()
    db.add(VulnerabilityFinding(
        host="192.168.99.41", port=9100, template_id="printer/default-creds",
        name="Default credentials", severity="high", source="default-creds",
        reference="CVE-2021-44228, https://example.invalid/advisory"))
    db.add(VulnerabilityFinding(
        host="192.168.99.42", port=80, template_id="http/technologies/nginx",
        name="Nginx detected", severity="medium", source="nuclei"))
    db.add(VulnerabilityFinding(
        host="192.168.99.42", port=22, template_id="ssh/weak-kex",
        name="Weak key exchange", severity="low", source="zap"))
    db.commit()
    db.close()


def _rows(resp):
    assert resp.status_code == 200, resp.text
    assert "text/csv" in resp.headers["content-type"]
    assert "attachment" in resp.headers["content-disposition"]
    return list(csv.DictReader(io.StringIO(resp.text)))


def _list_total(client, auth_headers, path):
    r = client.get(f"{path}&limit=1" if "?" in path else f"{path}?limit=1",
                   headers=auth_headers)
    assert r.status_code == 200, r.text
    return int(r.headers["X-Total-Count"])


# --- Devices export ---------------------------------------------------------

def test_devices_export_all_rows_and_header(client, auth_headers):
    _seed_inventory()
    r = client.get("/api/v1/devices/export", headers=auth_headers)
    rows = _rows(r)
    assert r.headers["content-disposition"].startswith(
        "attachment; filename=mosnic-inventory-")
    assert r.headers["content-disposition"].endswith(".csv")
    assert len(rows) == 3
    assert rows[0].keys() == {"ip", "hostname", "mac_address", "mac_vendor",
                              "os_name", "device_type", "asset_class",
                              "suggested_asset_class", "tags", "status",
                              "trusted", "open_ports", "first_seen", "last_seen"}
    by_ip = {row["ip"]: row for row in rows}
    assert by_ip["192.168.99.41"]["device_type"] == "printer"
    assert by_ip["192.168.99.41"]["asset_class"] == "printer"
    assert by_ip["192.168.99.41"]["tags"] == "switch"
    assert by_ip["192.168.99.41"]["open_ports"] == "1"
    assert by_ip["192.168.99.43"]["asset_class"] == ""
    assert by_ip["192.168.99.43"]["status"] == "inactive"


def test_devices_export_honours_filters(client, auth_headers):
    _seed_inventory()
    # The core guarantee: export rows == list total for the same filters.
    for query, expected in [
        ("device_type=printer", 1),
        ("asset_class=printer", 1),
        ("asset_class=server", 1),
        ("tag=switch", 1),
        ("tag=nosuchtag", 0),
        ("search=192.168.99.4", 3),
        ("search=server-1", 1),
        ("status=inactive", 1),
        ("device_type=printer&tag=switch", 1),
        ("device_type=server&tag=switch", 0),
    ]:
        rows = _rows(client.get(f"/api/v1/devices/export?{query}",
                                headers=auth_headers))
        total = _list_total(client, auth_headers, f"/api/v1/devices?{query}")
        assert len(rows) == expected, query
        assert len(rows) == total, query
    # Bad filter value is a 400 on the export, exactly like the list.
    r = client.get("/api/v1/devices/export?group_by=bogus&group=x",
                   headers=auth_headers)
    assert r.status_code == 400


def test_devices_export_requires_auth(client):
    _seed_inventory()
    assert client.get("/api/v1/devices/export").status_code == 401


# --- Ports export -----------------------------------------------------------

def test_ports_export_honours_filters(client, auth_headers):
    _seed_inventory()
    for query, expected in [
        ("", 4),
        ("state=open", 3),
        ("state=closed", 1),
        ("port=22", 1),
        ("service=ssh", 1),
        # Substring match: "http" also matches the closed https row.
        ("service=http", 2),
        ("search=jetdirect", 1),
        ("asset_class=printer", 1),
        ("asset_class=server", 2),
        ("tag=switch", 1),
        ("protocol=udp", 0),
    ]:
        rows = _rows(client.get(f"/api/v1/ports/export?{query}",
                                headers=auth_headers))
        total = _list_total(client, auth_headers, f"/api/v1/ports?{query}")
        assert len(rows) == expected, query
        assert len(rows) == total, query
    rows = _rows(client.get("/api/v1/ports/export?state=open",
                            headers=auth_headers))
    assert rows[0].keys() == {"ip", "hostname", "port", "protocol",
                              "service_name", "service_product",
                              "service_version", "state"}
    jetdirect = [r for r in rows if r["port"] == "9100"][0]
    assert jetdirect["ip"] == "192.168.99.41"
    assert jetdirect["hostname"] == "printer-1"
    assert jetdirect["service_name"] == "jetdirect"
    assert jetdirect["state"] == "open"
    r = client.get("/api/v1/ports/export", headers=auth_headers)
    assert "mosnic-ports-" in r.headers["content-disposition"]


# --- Services export ----------------------------------------------------------

def test_services_export_honours_search(client, auth_headers):
    _seed_inventory()
    rows = _rows(client.get("/api/v1/services/export", headers=auth_headers))
    # Only OPEN rows count; https is closed, so it is absent.
    # (All counts tie at 1, so the order is unspecified — compare sorted.)
    assert sorted((r["service"], r["hosts"]) for r in rows) == [
        ("http", "1"), ("jetdirect", "1"), ("ssh", "1")]
    rows = _rows(client.get("/api/v1/services/export?search=ssh",
                            headers=auth_headers))
    assert [(r["service"], r["hosts"]) for r in rows] == [("ssh", "1")]
    rows = _rows(client.get("/api/v1/services/export?search=HTT",
                            headers=auth_headers))
    assert [r["service"] for r in rows] == ["http"]
    rows = _rows(client.get("/api/v1/services/export?search=zzz",
                            headers=auth_headers))
    assert rows == []
    r = client.get("/api/v1/services/export", headers=auth_headers)
    assert "mosnic-services-" in r.headers["content-disposition"]


# --- Findings export ----------------------------------------------------------

def test_findings_export_honours_filters(client, auth_headers):
    _seed_findings()
    for query, expected in [
        ("", 3),
        ("severity=high", 1),
        ("severity=low", 1),
        ("source=nuclei", 1),
        ("source=zap", 1),
        ("host=192.168.99.41", 1),
        ("has_cve=true", 1),
        ("has_cve=false", 2),
        ("cve=CVE-2021-44228", 1),
    ]:
        rows = _rows(client.get(f"/api/v1/findings/export?{query}",
                                headers=auth_headers))
        total = _list_total(client, auth_headers, f"/api/v1/findings?{query}")
        assert len(rows) == expected, query
        assert len(rows) == total, query
    rows = _rows(client.get("/api/v1/findings/export?severity=high",
                            headers=auth_headers))
    assert rows[0].keys() == {"host", "port", "protocol", "severity",
                              "source", "full_mode", "template_id", "name",
                              "cve_ids", "cvss_score", "created_at"}
    assert rows[0]["host"] == "192.168.99.41"
    # CVE enrichment runs in the export, same as the list: the CVE id
    # comes from the finding's reference text.
    assert "CVE-2021-44228" in rows[0]["cve_ids"]
    r = client.get("/api/v1/findings/export", headers=auth_headers)
    assert "mosnic-findings-" in r.headers["content-disposition"]
    # Bad severity is a 400, exactly like the list.
    r = client.get("/api/v1/findings/export?severity=bogus",
                   headers=auth_headers)
    assert r.status_code == 400


# --- Roles catalogue contract -------------------------------------------------

def test_roles_permissions_shape_is_groups_object(client, auth_headers):
    """The Roles page reads d.groups from this endpoint (1.10.6 fix).
    Pin the shape: an object with a non-empty groups list, each group
    carrying permissions with keys — NOT a bare array."""
    r = client.get("/api/v1/roles/permissions", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert isinstance(body, dict)
    assert isinstance(body.get("groups"), list) and body["groups"]
    assert isinstance(body.get("all_permissions"), list) and body["all_permissions"]
    for g in body["groups"]:
        assert g["group"]
        assert isinstance(g["permissions"], list) and g["permissions"]
        for p in g["permissions"]:
            # 1.30.0 audit G11: masterscan.view is catalogued in its
            # group but UNGRANTED (not in all_permissions — Master
            # Scan has not landed). Every other group key is
            # grantable, so it must be in all_permissions.
            assert p["key"] in body["all_permissions"] or \
                p["key"] == "masterscan.view", p

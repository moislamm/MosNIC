"""A10 asset classification & tagging (Round 2).

Classifier unit tests, migration 0023 up/down/up on SQLite, and API
tests (classes, tags, device PATCH, bulk-classify, filters on
devices/scans/topology/findings/ports, scan-by-tag/class, and the
scan-ingest hook in suggest vs apply mode).

Test devices use 192.168.99.x — RFC1918 test IPs, never the real
inventory. The `db` fixture drops/creates every table per test, so
nothing here touches real data.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect

from backend.app.database import SessionLocal
from backend.app.models import Device, Port, Scan, Setting, VulnerabilityFinding
from backend.app.services.classification import (
    apply_classification, suggest_class,
)
from scanner.nmap_runner import _upsert_results

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "backend" / "alembic" / "versions"


# --- helpers ---------------------------------------------------------------

def _db():
    return SessionLocal()


def _mk_device(ip, **kw):
    s = _db()
    d = Device(ip=ip, status="active", **kw)
    s.add(d)
    s.commit()
    s.refresh(d)
    s.close()
    return d


def _get_device(ip):
    s = _db()
    d = s.query(Device).filter(Device.ip == ip).first()
    s.close()
    return d


def _set_mode(mode):
    s = _db()
    row = s.query(Setting).filter(Setting.key == "auto_classification_mode").first()
    if row is None:
        s.add(Setting(key="auto_classification_mode", value=mode))
    else:
        row.value = mode
    s.commit()
    s.close()


def _junior_headers(client, auth_headers):
    r = client.post("/api/v1/users", json={
        "username": "junior1", "email": "junior1@example.com",
        "password": "Str0ngPass!", "role_name": "junior"}, headers=auth_headers)
    assert r.status_code in (200, 201), r.text
    r = client.post("/api/v1/auth/login",
                    data={"username": "junior1", "password": "Str0ngPass!"})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _tag_device(client, auth_headers, ip, tags):
    dev = _get_device(ip)
    r = client.patch(f"/api/v1/devices/{dev.id}", json={"tags": tags},
                     headers=auth_headers)
    assert r.status_code == 200, r.text
    return r.json()


# --- classifier unit tests -------------------------------------------------

def test_suggest_printer_by_port():
    name, conf, reasons = suggest_class([{"port": 9100, "service": "jetdirect"}])
    assert name == "printer" and conf >= 0.9 and reasons


def test_suggest_printer_by_service():
    name, conf, _ = suggest_class([{"port": 631, "service": "ipp"}])
    assert name == "printer"


def test_suggest_server_web_ports_linux():
    # A Linux host serving HTTP(S) is a server (the server-01 case:
    # ports 8080/8443 + "Linux 5.4 - 5.10", no server-only service).
    name, conf, _ = suggest_class(
        [{"port": 8080, "service": "http-proxy"},
         {"port": 8443, "service": "https-alt"},
         {"port": 22, "service": "ssh"}],
        os_name="Linux 5.4 - 5.10")
    assert name == "server" and conf >= 0.75


def test_suggest_web_ports_desktop_os_stays_endpoint():
    # Same web ports on a desktop OS stay an endpoint, not a server.
    name, conf, _ = suggest_class(
        [{"port": 8080, "service": "http-proxy"}],
        os_name="Ubuntu 22.04 LTS")
    assert name == "endpoint"


def test_report_sidecar_keeps_asset_class_and_tag(tmp_path, monkeypatch):
    # Regression: the report options sidecar only kept keys listed in
    # DEFAULT_OPTIONS, so a class/tag-filtered report silently
    # generated unfiltered (live 2026-11-28). Write + load must round-trip.
    import uuid
    from types import SimpleNamespace
    from backend.app.services import reports as rep

    monkeypatch.setattr(rep.settings, "REPORTS_DIR", str(tmp_path))
    fake = SimpleNamespace(id=uuid.uuid4(), report_type="inventory", title="t")
    rep.write_report_options(fake, {
        "tier": "senior", "scope": "all", "device_id": None, "scan_id": None,
        "asset_class": "server", "tag": "a10-lab",
        "date_from": None, "date_to": None, "sections": None,
        "min_severity": None,
    })
    opts = rep.load_report_options(fake)
    assert opts["asset_class"] == "server"
    assert opts["tag"] == "a10-lab"


def test_suggest_server_by_os_and_ports():
    name, conf, _ = suggest_class(
        [{"port": 5432, "service": "postgresql"}],
        os_name="Ubuntu 22.04 server")
    assert name == "server"


def test_suggest_endpoint_windows_rdp():
    name, conf, _ = suggest_class(
        [{"port": 3389, "service": "ms-wbt-server"}],
        os_name="Microsoft Windows 11 Pro")
    assert name == "endpoint"


def test_suggest_network_device_snmp():
    name, conf, _ = suggest_class(
        [{"port": 161, "service": "snmp"}],
        mac_vendor="Cisco Systems")
    assert name == "network-device"


def test_suggest_iot_mqtt():
    name, conf, _ = suggest_class([{"port": 1883, "service": "mqtt"}])
    assert name == "iot"


def test_suggest_storage_nfs():
    name, conf, _ = suggest_class(
        [{"port": 2049, "service": "nfs"}], mac_vendor="Synology")
    assert name == "storage"


def test_suggest_virtual_vmware():
    name, conf, _ = suggest_class(
        [{"port": 902, "service": "vmware-auth"}],
        mac_vendor="VMware, Inc.")
    assert name == "virtual"


def test_suggest_unknown_is_unclassified():
    name, conf, reasons = suggest_class(
        [{"port": 12345, "service": "unknown-thing"}])
    assert name is None and conf == 0.0 and reasons == []


# --- migration 0023 ---------------------------------------------------------

def _load_migration(name):
    path = VERSIONS / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_migration_0023_up_down_up_on_sqlite():
    """0023 (merge of 0020 + 0022) creates the classification tables
    and columns, seeds 8 classes, and reverses cleanly. Runs on a
    minimal devices table (the migration only needs devices.tags)."""
    from alembic.operations import Operations
    from alembic.runtime.migration import MigrationContext
    from sqlalchemy import text

    mod = _load_migration("0023_asset_classification_tags.py")
    assert mod.revision == "0023"
    assert set(mod.down_revision) == {"0020", "0022"}

    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE devices (id CHAR(32) PRIMARY KEY, tags JSON)"))
        conn.execute(text(
            "INSERT INTO devices (id, tags) VALUES "
            "('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '[\"lab\", \"DMZ\"]')"))

    def _run(direction):
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn)
            with ctx.begin_transaction(_per_migration=True):
                with Operations.context(ctx):
                    getattr(mod, direction)()

    _run("upgrade")
    tables = set(inspect(engine).get_table_names())
    assert {"asset_classes", "tags", "device_tags"} <= tables
    cols = {c["name"] for c in inspect(engine).get_columns("devices")}
    assert {"asset_class_id", "classification_source",
            "classification_confidence", "suggested_asset_class_id",
            "suggested_confidence", "suggested_at", "classified_at"} <= cols
    with engine.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM asset_classes")).scalar() == 8
        assert conn.execute(text("SELECT COUNT(*) FROM device_tags")).scalar() == 2
        names = {r[0] for r in conn.execute(text("SELECT name FROM tags"))}
        assert names == {"lab", "DMZ"}  # backfill keeps the first-typed case

    _run("downgrade")
    tables = set(inspect(engine).get_table_names())
    assert "asset_classes" not in tables and "tags" not in tables
    assert "device_tags" not in tables
    cols = {c["name"] for c in inspect(engine).get_columns("devices")}
    assert "asset_class_id" not in cols

    _run("upgrade")  # re-runnable after a downgrade
    with engine.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM asset_classes")).scalar() == 8


# --- asset classes API ------------------------------------------------------

def test_asset_classes_seeded_and_crud(client, auth_headers):
    r = client.get("/api/v1/asset-classes", headers=auth_headers)
    assert r.status_code == 200, r.text
    names = {c["name"] for c in r.json()}
    assert {"server", "network-device", "endpoint", "iot", "printer",
            "storage", "virtual", "other"} <= names
    assert all(c["is_builtin"] for c in r.json() if c["name"] in names)

    r = client.post("/api/v1/asset-classes", json={"name": "lab-box",
                    "description": "test class"}, headers=auth_headers)
    assert r.status_code == 201, r.text
    cls_id = r.json()["id"]
    assert r.json()["name"] == "lab-box"

    r = client.put(f"/api/v1/asset-classes/{cls_id}",
                   json={"description": "renamed"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["description"] == "renamed"

    r = client.delete(f"/api/v1/asset-classes/{cls_id}", headers=auth_headers)
    assert r.status_code == 200, r.text

    # Built-in classes cannot be deleted.
    builtin = [c for c in client.get("/api/v1/asset-classes",
                                     headers=auth_headers).json()
               if c["name"] == "server"][0]
    r = client.delete(f"/api/v1/asset-classes/{builtin['id']}", headers=auth_headers)
    assert r.status_code == 400, r.text


def test_asset_class_create_forbidden_for_junior(client, auth_headers):
    jh = _junior_headers(client, auth_headers)
    r = client.post("/api/v1/asset-classes", json={"name": "nope"}, headers=jh)
    assert r.status_code == 403, r.text
    r = client.get("/api/v1/asset-classes", headers=jh)
    assert r.status_code == 200  # reads are open to every role


# --- tags API ---------------------------------------------------------------

def test_tags_crud_merge_and_counts(client, auth_headers):
    d1 = _mk_device("192.168.99.11")
    d2 = _mk_device("192.168.99.12")
    _tag_device(client, auth_headers, "192.168.99.11", ["Lab", "DMZ"])
    _tag_device(client, auth_headers, "192.168.99.12", ["lab"])

    r = client.get("/api/v1/tags", headers=auth_headers)
    assert r.status_code == 200, r.text
    # Tag names keep the case they were first typed with; lookups are
    # case-insensitive, so "Lab" and "lab" are one tag.
    by_name = {t["name"].lower(): t for t in r.json()}
    assert by_name["lab"]["device_count"] == 2  # case-insensitive dedupe
    assert by_name["dmz"]["device_count"] == 1

    # Rename (name kept as typed).
    r = client.patch(f"/api/v1/tags/{by_name['dmz']['id']}",
                     json={"name": "Perimeter"}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["name"] == "Perimeter"

    # Merge: "Perimeter" into "Lab" — both devices end up tagged Lab.
    r = client.post(f"/api/v1/tags/{by_name['dmz']['id']}/merge",
                    json={"into_tag_id": by_name["lab"]["id"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "Lab"  # returns the surviving target tag
    r = client.get("/api/v1/tags", headers=auth_headers)
    assert {t["name"] for t in r.json()} == {"Lab"}
    assert [t for t in r.json() if t["name"] == "Lab"][0]["device_count"] == 2

    # Delete the tag: devices lose it.
    lab_id = [t for t in r.json() if t["name"] == "Lab"][0]["id"]
    r = client.delete(f"/api/v1/tags/{lab_id}", headers=auth_headers)
    assert r.status_code == 200, r.text
    dev = client.get(f"/api/v1/devices/{d1.id}", headers=auth_headers).json()
    assert dev["tags"] == []


def test_tags_require_inventory_edit(client, auth_headers):
    jh = _junior_headers(client, auth_headers)
    r = client.post("/api/v1/tags", json={"name": "nope"}, headers=jh)
    assert r.status_code == 403, r.text


# --- device PATCH + bulk classify -------------------------------------------

def test_patch_device_class_and_tags(client, auth_headers):
    d = _mk_device("192.168.99.21")
    r = client.patch(f"/api/v1/devices/{d.id}",
                     json={"asset_class": "printer", "tags": ["Lab", "Floor-2"]},
                     headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["asset_class"] == "printer"
    assert body["classification_source"] == "manual"
    assert sorted(body["tags"]) == ["Floor-2", "Lab"]  # case kept as typed
    assert body["suggested_asset_class"] is None  # manual set clears suggestion

    r = client.patch(f"/api/v1/devices/{d.id}",
                     json={"clear_asset_class": True}, headers=auth_headers)
    assert r.status_code == 200 and r.json()["asset_class"] is None


def test_bulk_classify(client, auth_headers):
    d1 = _mk_device("192.168.99.31")
    d2 = _mk_device("192.168.99.32")
    r = client.post("/api/v1/devices/bulk-classify",
                    json={"ids": [str(d1.id), str(d2.id)],
                          "asset_class": "server", "add_tags": ["Lab"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["classified"] == 2 and r.json()["skipped"] == []
    for d in (d1, d2):
        body = client.get(f"/api/v1/devices/{d.id}", headers=auth_headers).json()
        assert body["asset_class"] == "server"
        assert body["classification_source"] == "manual"
        assert body["tags"] == ["Lab"]  # case kept as typed

    # Unknown ids are skipped, not an error; remove_tags works too.
    r = client.post("/api/v1/devices/bulk-classify",
                    json={"ids": [str(d1.id),
                                 "00000000-0000-0000-0000-000000000000"],
                          "remove_tags": ["lab"]},
                    headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["classified"] == 1 and len(r.json()["skipped"]) == 1
    assert client.get(f"/api/v1/devices/{d1.id}",
                      headers=auth_headers).json()["tags"] == []


# --- filters -----------------------------------------------------------------

def _seed_filtered(client, auth_headers):
    """One printer tagged lab, one server tagged lab, one unclassified."""
    p = _mk_device("192.168.99.41")
    s = _mk_device("192.168.99.42")
    u = _mk_device("192.168.99.43")
    _tag_device(client, auth_headers, "192.168.99.41", ["Lab"])
    _tag_device(client, auth_headers, "192.168.99.42", ["lab"])
    client.patch(f"/api/v1/devices/{p.id}", json={"asset_class": "printer"},
                 headers=auth_headers)
    client.patch(f"/api/v1/devices/{s.id}", json={"asset_class": "server"},
                 headers=auth_headers)
    # Ports + a finding on the printer, for the ports/findings filters.
    sess = _db()
    sess.add(Port(device_id=p.id, port=9100, protocol="tcp",
                  state="open", service_name="jetdirect"))
    sess.add(Port(device_id=s.id, port=22, protocol="tcp",
                  state="open", service_name="ssh"))
    sess.add(VulnerabilityFinding(device_id=p.id, host="192.168.99.41",
                                  name="Test finding", severity="high",
                                  source="nse", template_id="t1"))
    sess.commit()
    sess.close()
    return p, s, u


def test_devices_filter_by_class_and_tag(client, auth_headers):
    _seed_filtered(client, auth_headers)
    r = client.get("/api/v1/devices?asset_class=printer", headers=auth_headers)
    assert [d["ip"] for d in r.json()] == ["192.168.99.41"]
    r = client.get("/api/v1/devices?tag=LAB", headers=auth_headers)
    assert sorted(d["ip"] for d in r.json()) == ["192.168.99.41", "192.168.99.42"]
    r = client.get("/api/v1/devices?asset_class=Unclassified", headers=auth_headers)
    assert [d["ip"] for d in r.json()] == ["192.168.99.43"]
    r = client.get("/api/v1/devices?asset_class=nope", headers=auth_headers)
    assert r.status_code == 400, r.text  # unknown class name is a client error


def test_devices_groups_by_class_and_tag(client, auth_headers):
    _seed_filtered(client, auth_headers)
    r = client.get("/api/v1/devices/groups?group_by=class", headers=auth_headers)
    assert r.status_code == 200, r.text
    groups = {g["key"]: g["count"] for g in r.json()["groups"]}
    assert groups == {"printer": 1, "server": 1, "Unclassified": 1}
    r = client.get("/api/v1/devices/groups?group_by=tag", headers=auth_headers)
    groups = {g["key"]: g["count"] for g in r.json()["groups"]}
    assert groups["Lab"] == 2 and groups["Untagged"] == 1  # key keeps stored case


def test_topology_filter_by_class_and_tag(client, auth_headers):
    _seed_filtered(client, auth_headers)
    r = client.get("/api/v1/topology?asset_class=printer", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [n["ip"] for n in r.json()["nodes"]] == ["192.168.99.41"]
    assert r.json()["nodes"][0]["asset_class"] == "printer"
    assert r.json()["nodes"][0]["tags"] == ["Lab"]  # stored case
    r = client.get("/api/v1/topology?tag=lab", headers=auth_headers)
    assert sorted(n["ip"] for n in r.json()["nodes"]) == [
        "192.168.99.41", "192.168.99.42"]


def test_findings_and_ports_filters(client, auth_headers):
    _seed_filtered(client, auth_headers)
    r = client.get("/api/v1/findings?asset_class=printer", headers=auth_headers)
    assert r.status_code == 200 and len(r.json()) == 1
    assert r.json()[0]["host"] == "192.168.99.41"
    r = client.get("/api/v1/findings?tag=lab", headers=auth_headers)
    assert len(r.json()) == 1
    r = client.get("/api/v1/findings?asset_class=server", headers=auth_headers)
    assert r.json() == []
    # The summary scopes the same way (cards reconcile with the list).
    r = client.get("/api/v1/findings/summary?asset_class=printer", headers=auth_headers)
    assert r.status_code == 200 and r.json()["total"] == 1
    r = client.get("/api/v1/findings/summary?asset_class=server", headers=auth_headers)
    assert r.json()["total"] == 0
    r = client.get("/api/v1/ports?asset_class=printer", headers=auth_headers)
    assert [p["port"] for p in r.json()] == [9100]
    r = client.get("/api/v1/ports?tag=lab", headers=auth_headers)
    assert sorted(p["port"] for p in r.json()) == [22, 9100]
    r = client.get("/api/v1/ports/by-port?asset_class=printer", headers=auth_headers)
    assert [g["port"] for g in r.json()["groups"]] == [9100]


# --- scan-by-tag / scan-by-class --------------------------------------------

def test_resolve_targets_by_tag_and_class(client, auth_headers):
    _seed_filtered(client, auth_headers)
    r = client.get("/api/v1/scans/resolve-targets?tag=lab", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json()["targets"] == ["192.168.99.41", "192.168.99.42"]
    r = client.get("/api/v1/scans/resolve-targets?asset_class=printer",
                   headers=auth_headers)
    assert r.json()["targets"] == ["192.168.99.41"]
    r = client.get("/api/v1/scans/resolve-targets?tag=nonexistent",
                   headers=auth_headers)
    assert r.status_code == 404, r.text  # unknown tag, not an empty list


def test_scan_by_tag_creates_scan(client, auth_headers):
    _seed_filtered(client, auth_headers)
    r = client.post("/api/v1/scans",
                    json={"tag": "lab", "scan_type": "quick"},
                    headers=auth_headers)
    assert r.status_code == 201, r.text
    assert sorted(r.json()["targets"]) == ["192.168.99.41", "192.168.99.42"]
    # The scan is listed under the tag filter.
    r = client.get("/api/v1/scans?tag=lab", headers=auth_headers)
    assert len(r.json()) == 1
    r = client.get("/api/v1/scans?asset_class=printer", headers=auth_headers)
    assert len(r.json()) == 1
    # The lab scan's targets include the server (.42) too, so it
    # matches the server filter as well.
    r = client.get("/api/v1/scans?asset_class=server", headers=auth_headers)
    assert len(r.json()) == 1
    r = client.get("/api/v1/scans?asset_class=iot", headers=auth_headers)
    assert r.json() == []


def test_scan_by_unknown_class_404_and_empty_tag_400(client, auth_headers):
    r = client.post("/api/v1/scans",
                    json={"asset_class": "nope", "scan_type": "quick"},
                    headers=auth_headers)
    assert r.status_code == 404, r.text
    r = client.post("/api/v1/scans",
                    json={"tag": "nonexistent", "scan_type": "quick"},
                    headers=auth_headers)
    assert r.status_code == 400, r.text


# --- scan-ingest hook: suggest vs apply --------------------------------------

def _scan_row():
    s = _db()
    sc = Scan(targets=["192.168.99.51"], scan_type="quick", status="running")
    s.add(sc)
    s.commit()
    s.refresh(sc)
    s.close()
    return sc


def test_upsert_suggest_mode_records_suggestion_only(db):
    _set_mode("suggest")
    sc = _scan_row()
    s = _db()
    _upsert_results(s, sc, {"hosts": [{
        "ip": "192.168.99.51", "hostname": "lab-printer",
        "ports": [{"port": 9100, "protocol": "tcp", "state": "open",
                   "service": "jetdirect"}]}]})
    s.commit()
    dev = s.query(Device).filter(Device.ip == "192.168.99.51").first()
    assert dev.asset_class_id is None  # class NOT changed in suggest mode
    assert dev.suggested_asset_class.name == "printer"
    assert dev.suggested_confidence >= 0.9
    assert dev.suggested_at is not None
    s.close()


def test_upsert_apply_mode_sets_class_but_never_overrides_manual(db):
    _set_mode("apply")
    sc = _scan_row()
    s = _db()
    _upsert_results(s, sc, {"hosts": [{
        "ip": "192.168.99.51", "hostname": "lab-printer",
        "ports": [{"port": 9100, "protocol": "tcp", "state": "open",
                   "service": "jetdirect"}]}]})
    s.commit()
    dev = s.query(Device).filter(Device.ip == "192.168.99.51").first()
    assert dev.asset_class.name == "printer"
    assert dev.classification_source == "auto"
    assert dev.classification_confidence >= 0.9
    s.close()

    # Now the user sets the class by hand; a later scan must not override.
    s = _db()
    dev = s.query(Device).filter(Device.ip == "192.168.99.51").first()
    dev.classification_source = "manual"  # as PATCH /devices would set it
    s.commit()
    res = apply_classification(s, dev, {
        "ports": [{"port": 22, "service": "ssh"}],
        "os_name": "Ubuntu 22.04 server"})
    s.commit()
    assert res["applied"] is False  # manual class kept
    dev = s.query(Device).filter(Device.ip == "192.168.99.51").first()
    assert dev.asset_class.name == "printer"
    assert dev.suggested_asset_class.name == "server"  # suggestion recorded
    s.close()

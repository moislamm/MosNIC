"""1.10.5 inventory-filters fix: device-type auto-fill at ingest,
backfill migration 0030, the agree-rule, the suggestions-review
endpoint, and the tag-apply count path.

Test devices use 192.168.99.x — RFC1918 test IPs, never the real
inventory. The `db` fixture drops/creates every table per test, so
nothing here touches real data.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text as sa_text
from alembic.operations import Operations
from alembic.runtime.migration import MigrationContext

from backend.app.database import SessionLocal
from backend.app.models import Device, Scan
from backend.app.services.device_type import (
    DEVICE_TYPE_AGREES_WITH_CLASS,
    classify_device_type,
    fill_device_type,
    suggestion_agrees,
)
from scanner.nmap_runner import _upsert_results

ROOT = Path(__file__).resolve().parents[1]
VERSIONS = ROOT / "backend" / "alembic" / "versions"


def _load_migration(name: str):
    path = VERSIONS / name
    spec = importlib.util.spec_from_file_location(f"mig_{path.stem}", str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _db():
    return SessionLocal()


def _scan_row(targets=("192.168.99.51",)):
    s = _db()
    sc = Scan(targets=list(targets), scan_type="quick", status="running")
    s.add(sc)
    s.commit()
    s.refresh(sc)
    s.close()
    return sc


# --- classifier rules (1.10.5) ----------------------------------------------

# (os_name, mac_vendor, hostname, services) -> expected type.
CLASSIFIER_CASES = [
    # Strong printer evidence.
    (None, None, None, [(None, 515)], "printer"),
    (None, None, None, [("jetdirect", 9100)], "printer"),
    (None, "Seiko Epson Corporation", None, [], "printer"),
    # Weak IPP evidence alone still means printer …
    (None, None, None, [("ipp", 631), ("http", 80)], "printer"),
    (None, None, None, [(None, 631)], "printer"),
    # … but an IoT protocol beats it (Home Assistant, live 2026-11-29:
    # IPP on 631 AND MQTT on 1883 — not a printer).
    (None, None, "homeassistant.corp.example",
     [("ssh", 22), ("rpcbind", 111), ("ipp", 631), ("mqtt", 1883),
      ("polipo", 8123), (None, 8971)], "iot"),
    (None, None, None, [("ipp", 631), ("mqtt", 1883)], "iot"),
    (None, None, "homeassistant", [("http", 8123)], "iot"),
    # RTSP cameras are IoT.
    (None, None, None, [(None, 443), (None, 554)], "iot"),
    (None, None, None, [("rtsp", 554)], "iot"),
    # RDP identifies a workstation; SMB alone does not (NAS ambiguity).
    (None, None, None, [(None, 135), (None, 139), (None, 445), (None, 3389)],
     "workstation"),
    (None, None, None, [("ms-wbt-server", 3389)], "workstation"),
    (None, None, None, [("ftp", 21), ("ssh", 22), (None, 111), (None, 445)],
     "unknown"),
    # A gateway (DNS only) and a plain web host prove nothing.
    (None, None, None, [(None, 53)], "unknown"),
    (None, None, None, [("http", 80), ("https", 443)], "unknown"),
    # OS / vendor evidence still works as before.
    ("Linux", None, None, [("ssh", 22)], "server"),
    ("OPNsense", None, None, [], "switch_router"),
    ("Windows 10", None, None, [], "workstation"),
    ("iOS 17", None, None, [], "mobile"),
]


@pytest.mark.parametrize("os_name,vendor,host,services,expected",
                         CLASSIFIER_CASES)
def test_classify_device_type_1_10_5(os_name, vendor, host, services, expected):
    assert classify_device_type(os_name=os_name, mac_vendor=vendor,
                                hostname=host, services=services) == expected


# --- fill helper: never overwrite a manual value ----------------------------

def test_fill_device_type_fills_empty_and_keeps_unknown_null():
    d = SimpleNamespace(device_type=None, os_name=None, mac_vendor=None,
                        hostname=None)
    assert fill_device_type(d, [(None, 515)]) == "printer"
    assert d.device_type == "printer"
    # "unknown" is left NULL so a later scan can still fill it.
    d2 = SimpleNamespace(device_type=None, os_name=None, mac_vendor=None,
                         hostname=None)
    assert fill_device_type(d2, [(None, 53)]) is None
    assert d2.device_type is None
    # Empty string counts as unset too.
    d3 = SimpleNamespace(device_type="", os_name="Linux", mac_vendor=None,
                         hostname=None)
    assert fill_device_type(d3, [("ssh", 22)]) == "server"


def test_fill_device_type_never_overwrites_manual():
    d = SimpleNamespace(device_type="server", os_name=None, mac_vendor=None,
                        hostname=None)
    assert fill_device_type(d, [(None, 515)]) is None
    assert d.device_type == "server"


# --- agree-rule ---------------------------------------------------------------

@pytest.mark.parametrize("dtype,cls", sorted(DEVICE_TYPE_AGREES_WITH_CLASS.items()))
def test_agree_rule_pairs(dtype, cls):
    assert suggestion_agrees(dtype, cls) is True
    # Case-insensitive on both sides.
    assert suggestion_agrees(dtype.upper(), cls.upper()) is True


@pytest.mark.parametrize("dtype,cls", [
    ("unknown", "server"),      # unknown never agrees
    ("printer", "server"),      # disagreeing pair
    ("iot", "printer"),         # Home Assistant: iot vs suggested printer
    ("workstation", "server"),
    ("server", "storage"),      # storage has no device_type counterpart
    ("server", "virtual"),      # virtual has no device_type counterpart
    ("printer", "network-device"),
    (None, "printer"),
    ("printer", None),
    ("", "printer"),
])
def test_agree_rule_rejects(dtype, cls):
    assert suggestion_agrees(dtype, cls) is False


# --- ingest fill via _upsert_results -----------------------------------------

def test_upsert_fills_device_type_at_ingest(db):
    sc = _scan_row()
    s = _db()
    _upsert_results(s, sc, {"hosts": [{
        "ip": "192.168.99.51", "hostname": "lab-printer",
        "ports": [{"port": 9100, "protocol": "tcp", "state": "open",
                   "service": "jetdirect"}]}]})
    s.commit()
    dev = s.query(Device).filter(Device.ip == "192.168.99.51").first()
    assert dev.device_type == "printer"
    s.close()


def test_upsert_never_overwrites_manual_device_type(db):
    s = _db()
    d = Device(ip="192.168.99.52", status="active", device_type="server")
    s.add(d)
    s.commit()
    s.close()
    sc = _scan_row(("192.168.99.52",))
    s = _db()
    _upsert_results(s, sc, {"hosts": [{
        "ip": "192.168.99.52",
        "ports": [{"port": 9100, "protocol": "tcp", "state": "open",
                   "service": "jetdirect"}]}]})
    s.commit()
    dev = s.query(Device).filter(Device.ip == "192.168.99.52").first()
    assert dev.device_type == "server"  # manual value kept
    s.close()


def test_upsert_fills_iot_for_home_assistant_not_printer(db):
    sc = _scan_row(("192.168.99.53",))
    s = _db()
    _upsert_results(s, sc, {"hosts": [{
        "ip": "192.168.99.53", "hostname": "homeassistant.corp.example",
        "ports": [
            {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh"},
            {"port": 111, "protocol": "tcp", "state": "open", "service": "rpcbind"},
            {"port": 631, "protocol": "tcp", "state": "open", "service": "ipp"},
            {"port": 1883, "protocol": "tcp", "state": "open", "service": "mqtt"},
            {"port": 8123, "protocol": "tcp", "state": "open", "service": "polipo"},
        ]}]})
    s.commit()
    dev = s.query(Device).filter(Device.ip == "192.168.99.53").first()
    assert dev.device_type == "iot"
    assert dev.suggested_asset_class.name == "printer"  # suggestion unchanged
    s.close()


def test_upsert_leaves_unknown_device_type_null(db):
    sc = _scan_row(("192.168.99.54",))
    s = _db()
    _upsert_results(s, sc, {"hosts": [{
        "ip": "192.168.99.54",
        "ports": [{"port": 53, "protocol": "tcp", "state": "open",
                   "service": None}]}]})
    s.commit()
    dev = s.query(Device).filter(Device.ip == "192.168.99.54").first()
    assert dev.device_type is None
    s.close()


# --- migration 0030 -----------------------------------------------------------

def _seed_migration_db(engine):
    with engine.begin() as conn:
        conn.execute(sa_text(
            "CREATE TABLE devices (id TEXT PRIMARY KEY, os_name TEXT,"
            " mac_vendor TEXT, hostname TEXT, device_type TEXT)"))
        conn.execute(sa_text(
            "CREATE TABLE ports (id TEXT PRIMARY KEY, device_id TEXT,"
            " port INTEGER, service_name TEXT, state TEXT)"))
        rows = [
            # (id, os, vendor, host, device_type, [(port, service)])
            ("d-printer", None, None, None, None, [(515, None)]),
            ("d-ha", None, None, "homeassistant.corp.example", None,
             [(631, "ipp"), (1883, "mqtt")]),
            ("d-rdp", None, None, None, None, [(3389, None)]),
            ("d-cam", None, None, None, None, [(443, None), (554, None)]),
            ("d-gw", None, None, None, None, [(53, None)]),
            ("d-manual", None, None, None, "server", [(515, None)]),
            ("d-empty", None, None, None, "", [(9100, "jetdirect")]),
        ]
        for did, osn, ven, host, dt, ports in rows:
            conn.execute(sa_text(
                "INSERT INTO devices (id, os_name, mac_vendor, hostname,"
                " device_type) VALUES (:id, :os, :ven, :host, :dt)"),
                {"id": did, "os": osn, "ven": ven, "host": host, "dt": dt})
            for i, (port, svc) in enumerate(ports):
                conn.execute(sa_text(
                    "INSERT INTO ports (id, device_id, port, service_name,"
                    " state) VALUES (:id, :did, :port, :svc, 'open')"),
                    {"id": f"{did}-p{i}", "did": did, "port": port, "svc": svc})


def _run_migration(engine, mod, direction):
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn)
        with ctx.begin_transaction(_per_migration=True):
            with Operations.context(ctx):
                getattr(mod, direction)()


def _device_types(engine):
    with engine.connect() as conn:
        return dict(conn.execute(sa_text(
            "SELECT id, device_type FROM devices")).all())


def test_migration_0030_backfills_and_never_overwrites_manual():
    mod = _load_migration("0030_backfill_device_type_1_10_5.py")
    assert mod.revision == "0030" and mod.down_revision == "0029"
    engine = create_engine("sqlite://")
    _seed_migration_db(engine)
    _run_migration(engine, mod, "upgrade")
    assert _device_types(engine) == {
        "d-printer": "printer",
        "d-ha": "iot",          # NOT printer — the live HA case
        "d-rdp": "workstation",
        "d-cam": "iot",
        "d-gw": None,           # unknown stays NULL
        "d-manual": "server",   # hand-set value untouched
        "d-empty": "printer",   # empty string counts as unset
    }


def test_migration_0030_downgrade_is_the_inverse():
    mod = _load_migration("0030_backfill_device_type_1_10_5.py")
    engine = create_engine("sqlite://")
    _seed_migration_db(engine)
    _run_migration(engine, mod, "upgrade")
    _run_migration(engine, mod, "downgrade")
    assert _device_types(engine) == {
        "d-printer": None,
        "d-ha": None,
        "d-rdp": None,
        "d-cam": None,
        "d-gw": None,
        "d-manual": "server",   # hand-set value survives the rollback
        "d-empty": None,
    }
    # And up again re-fills exactly as before.
    _run_migration(engine, mod, "upgrade")
    assert _device_types(engine)["d-printer"] == "printer"
    assert _device_types(engine)["d-ha"] == "iot"


def test_migration_0030_vendored_rules_agree_with_classifier():
    """The migration's vendored derivation must match
    classify_device_type on every case in the matrix — drift
    between the two copies is caught here, not live."""
    mod = _load_migration("0030_backfill_device_type_1_10_5.py")
    for os_name, vendor, host, services, expected in CLASSIFIER_CASES:
        assert mod._derive_device_type(
            os_name=os_name, mac_vendor=vendor, hostname=host,
            services=services) == expected
        assert classify_device_type(
            os_name=os_name, mac_vendor=vendor, hostname=host,
            services=services) == expected


# --- suggestions-review endpoint ----------------------------------------------

def _seed_review_devices(db):
    """Printer (agrees), HA-like host (disagrees), gateway (suggested
    server from port 53 alone, device_type unknown — disagrees)."""
    sc = _scan_row(("192.168.99.51", "192.168.99.52", "192.168.99.53"))
    s = _db()
    _upsert_results(s, sc, {"hosts": [
        {"ip": "192.168.99.51", "hostname": "lab-printer",
         "ports": [{"port": 9100, "protocol": "tcp", "state": "open",
                    "service": "jetdirect"}]},
        {"ip": "192.168.99.52", "hostname": "homeassistant.corp.example",
         "ports": [
             {"port": 631, "protocol": "tcp", "state": "open", "service": "ipp"},
             {"port": 1883, "protocol": "tcp", "state": "open", "service": "mqtt"}]},
        {"ip": "192.168.99.53",
         "ports": [{"port": 53, "protocol": "tcp", "state": "open",
                    "service": None}]},
    ]})
    s.commit()
    s.close()


def test_suggestions_review_lists_agrees_flags(client, auth_headers, db):
    _seed_review_devices(db)
    r = client.get("/api/v1/devices/suggestions/review", headers=auth_headers)
    assert r.status_code == 200, r.text
    rows = {row["ip"]: row for row in r.json()}
    assert set(rows) == {"192.168.99.51", "192.168.99.52", "192.168.99.53"}
    printer = rows["192.168.99.51"]
    assert printer["suggested_asset_class"] == "printer"
    assert printer["device_type"] == "printer"
    assert printer["agrees"] is True
    ha = rows["192.168.99.52"]
    assert ha["suggested_asset_class"] == "printer"
    assert ha["device_type"] == "iot"
    assert ha["agrees"] is False  # must NOT be applied
    gw = rows["192.168.99.53"]
    assert gw["suggested_asset_class"] == "server"  # port 53 alone suggests server
    assert gw["device_type"] is None  # unknown derives nothing
    assert gw["agrees"] is False


def test_suggestions_review_hides_classified_devices(client, auth_headers, db):
    _seed_review_devices(db)
    s = _db()
    dev = s.query(Device).filter(Device.ip == "192.168.99.51").first()
    r = client.post("/api/v1/devices/bulk-classify",
                    json={"ids": [str(dev.id)], "asset_class": "printer"},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    s.close()
    r = client.get("/api/v1/devices/suggestions/review", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert {row["ip"] for row in r.json()} == {"192.168.99.52", "192.168.99.53"}


# --- tag-apply path: counts must follow the links ------------------------------

def test_tag_apply_updates_tag_counts(client, auth_headers, db):
    s = _db()
    d = Device(ip="192.168.99.61", status="active")
    s.add(d)
    s.commit()
    did = str(d.id)
    s.close()
    r = client.get("/api/v1/tags", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert r.json() == []
    r = client.post("/api/v1/devices/bulk-classify",
                    json={"ids": [did], "add_tags": ["Lab"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/tags", headers=auth_headers)
    assert r.status_code == 200, r.text
    assert [(t["name"], t["device_count"]) for t in r.json()] == [("Lab", 1)]
    body = client.get(f"/api/v1/devices/{did}", headers=auth_headers).json()
    assert body["tags"] == ["Lab"]
    # Removing the tag drops the count back to zero.
    r = client.post("/api/v1/devices/bulk-classify",
                    json={"ids": [did], "remove_tags": ["Lab"]},
                    headers=auth_headers)
    assert r.status_code == 200, r.text
    r = client.get("/api/v1/tags", headers=auth_headers)
    assert [(t["name"], t["device_count"]) for t in r.json()] == [("Lab", 0)]

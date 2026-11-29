"""A4 topology rebuild: device-type classification + /topology fields.

Classifier is a heuristic over os_name / mac_vendor / hostname /
open (service, port) pairs; the endpoint exposes mac_vendor,
os_confidence and the inferred device_type alongside the existing
fields. No migration — all inputs already exist on Device/Port.
"""
from datetime import datetime
from pathlib import Path

from backend.app.database import SessionLocal
from backend.app.models import Device, Port
from backend.app.services.device_type import classify_device_type

ROOT = Path(__file__).resolve().parents[1]


def _device(ip, os_name=None, mac_vendor=None, hostname=None):
    db = SessionLocal()
    try:
        d = Device(ip=ip, hostname=hostname, os_name=os_name,
                   mac_vendor=mac_vendor, status="active",
                   last_seen=datetime.utcnow())
        db.add(d)
        db.commit()
        db.refresh(d)
        return d.id
    finally:
        db.close()


def _port(device_id, port, service=None):
    db = SessionLocal()
    try:
        p = Port(device_id=device_id, port=port, protocol="tcp",
                 state="open", service_name=service)
        db.add(p)
        db.commit()
        return p.id
    finally:
        db.close()


# --- classifier unit checks -------------------------------------------

def test_classify_printer_by_vendor_and_port():
    assert classify_device_type("Unknown", "EPSON") == "printer"
    assert classify_device_type(None, None, None, [("jetdirect", 9100)]) == "printer"
    assert classify_device_type(None, None, None, [(None, 631)]) == "printer"


def test_classify_switch_router():
    assert classify_device_type("Cisco IOS 15.2") == "switch_router"
    assert classify_device_type("OpenWrt 23.05") == "switch_router"
    assert classify_device_type(None, "Ubiquiti Inc.") == "switch_router"
    assert classify_device_type(None, None, "core-switch-1") == "switch_router"


def test_classify_server_workstation_mobile():
    assert classify_device_type("Ubuntu 22.04") == "server"
    assert classify_device_type("Microsoft Windows Server 2022") == "server"
    assert classify_device_type("Linux 5.15") == "server"
    assert classify_device_type("Microsoft Windows 11 Pro") == "workstation"
    assert classify_device_type("macOS 14.2") == "workstation"
    assert classify_device_type("Apple iOS 17") == "mobile"
    assert classify_device_type("Android 14", None, "tablet-01") == "mobile"


def test_classify_iot_and_unknown():
    assert classify_device_type(None, "Espressif Inc.") == "iot"
    assert classify_device_type(None, None, None, [("mqtt", 1883)]) == "iot"
    assert classify_device_type("FreeRTOS") == "iot"
    assert classify_device_type(None, None, None, []) == "unknown"
    assert classify_device_type("SomeOS 9.9") == "unknown"


def test_classify_printer_beats_server():
    # A Linux-based printer reports "Linux" but the vendor wins.
    assert classify_device_type("Linux", "Brother Industries") == "printer"


# --- endpoint: new fields present, old shape intact -------------------

def test_topology_nodes_carry_device_type_fields(client, auth_headers, db):
    printer = _device("192.168.1.20", os_name="Linux", mac_vendor="EPSON",
                      hostname="printer-1")
    _port(printer, 9100, "jetdirect")
    server = _device("192.168.1.21", os_name="Ubuntu 22.04",
                     hostname="server-01")
    _port(server, 22, "ssh")
    unknown = _device("192.168.1.22", os_name=None, hostname="mystery")
    r = client.get("/api/v1/topology", headers=auth_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    node = {n["ip"]: n for n in body["nodes"]}
    assert node["192.168.1.20"]["device_type"] == "printer"
    assert node["192.168.1.20"]["mac_vendor"] == "EPSON"
    assert "os_confidence" in node["192.168.1.20"]
    assert node["192.168.1.21"]["device_type"] == "server"
    assert node["192.168.1.22"]["device_type"] == "unknown"
    # Existing contract intact.
    assert node["192.168.1.20"]["open_ports"] == 1
    assert node["192.168.1.20"]["subnet"] == "192.168.1.0/24"
    assert "edge_meaning" in body and "not inferred" in body["edge_meaning"]

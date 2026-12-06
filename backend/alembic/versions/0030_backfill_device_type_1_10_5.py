"""1.10.5: backfill device_type on existing devices.

Revision ID: 0030
Revises: 0029 (single head)

What it does: for every device whose device_type is NULL/empty,
derive the type from its stored os_name / mac_vendor / hostname
plus its currently-open ports (service_name, port) and store it.
Devices that already have a device_type (set by hand) are NEVER
touched, and a derivation of "unknown" is left NULL so a later
scan with better evidence can still fill it.

The derivation below is a SELF-CONTAINED copy of the 1.10.5 rules
in backend/app/services/device_type.py (classify_device_type) —
vendored here on purpose: a migration must run standalone under
Alembic (and under the SQLite test harness) without importing the
app package, and must keep deriving the 1.10.5 rules even if the
classifier later changes. tests/test_inventory_filters_1_10_5.py
asserts this copy agrees with classify_device_type() on a case
matrix, so drift is caught by the suite.

Rule order (same as the classifier — most-specific first):
  1. printer, STRONG evidence: print OS / printer vendor /
     port 9100 or 515 / service jetdirect|printer|pdl-datastream.
  2. switch_router: network OS / vendor / hostname.
  3. server: server/Linux/Unix OS.
  4. mobile: iOS/Android OS / phone hostname.
  5. workstation: desktop OS / RDP (3389 / ms-wbt-server).
     SMB (139/445) alone is NOT enough (NAS/server ambiguity).
  6. iot: IoT OS / vendor / homeassistant hostname / MQTT, CoAP,
     RTSP (554). An IoT protocol beats weak IPP evidence — a host
     speaking MQTT is IoT even if it also answers IPP on 631
     (Home Assistant 192.168.1.18, proven live 2026-11-29).
  7. printer, WEAK evidence: IPP on 631 only.
  8. unknown (left NULL).

NOTE on revision numbers: the Master Scan design brief
(the design notes/master-scan-brief.md) also planned a migration 0030.
This fix takes 0030; Master Scan's migration shifts to 0031 —
recorded in the project notes.

Data moves: UPDATE devices SET device_type = <derived> WHERE
device_type IS NULL OR device_type = '' AND derived != 'unknown'.
No rows are deleted; no other table is touched.

Downgrade: the honest inverse — for each device whose stored
device_type equals what the same derivation produces from its
current data, set device_type back to NULL (i.e. undo exactly
what the upgrade could have written). Imprecision, documented:
a device_type a user set BY HAND while on 1.10.5 to a value that
happens to equal the derived value would also be cleared on
rollback — the same class of tradeoff as 0029's downgrade, and
a downgrade is a rollback to a version where auto-filled types
did not exist, so clearing derived-equal values is the correct
rollback state. A hand-set value that DIFFERS from the derived
value is always kept.
"""
revision = "0030"
down_revision = "0029"

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

# --- Vendored 1.10.5 derivation (mirror of device_type.py) --------------
_PRINTER_SERVICES = {"jetdirect", "printer", "pdl-datastream"}
_PRINTER_PORTS = {9100, 515}
_WEAK_PRINTER_SERVICES = {"ipp"}
_WEAK_PRINTER_PORTS = {631}
_IOT_SERVICES = {"mqtt", "coap", "mdns", "rtsp"}
_IOT_PORTS = {1883, 8883, 5683, 5684, 554}
_WORKSTATION_SERVICES = {"ms-wbt-server"}
_WORKSTATION_PORTS = {3389}

_PRINTER_VENDORS = ("epson", "hewlett", "hewlett-packard", "brother",
                    "canon", "lexmark", "kyocera", "ricoh", "xerox",
                    "konica", "sharp", "oki")
_NETWORK_VENDORS = ("cisco", "tp-link", "tplink", "netgear", "d-link",
                    "dlink", "ubiquiti", "mikrotik", "aruba",
                    "hewlett packard enterprise", "hpe", "juniper",
                    "fortinet", "palo alto", "sophos", "zyxel",
                    "linksys", "asus", "unifi")
_IOT_VENDORS = ("espressif", "tuya", "amazon", "google", "ring",
                "wyze", "tapo", "sonos", "philips", "shelly",
                "xiaomi", "aqara", "ecobee", "nest labs")


def _contains(haystack: str, *needles: str) -> bool:
    return any(n in haystack for n in needles)


def _derive_device_type(os_name=None, mac_vendor=None, hostname=None,
                        services=None) -> str:
    """Vendored copy of device_type.classify_device_type (1.10.5)."""
    os_l = (os_name or "").lower()
    ven_l = (mac_vendor or "").lower()
    host_l = (hostname or "").lower()
    svc_names = {(s or "").lower() for s, _ in (services or [])}
    svc_ports = {p for _, p in (services or []) if p is not None}

    if (_contains(os_l, "print")
            or _contains(ven_l, *_PRINTER_VENDORS)
            or svc_names & _PRINTER_SERVICES
            or svc_ports & _PRINTER_PORTS):
        return "printer"
    if (_contains(os_l, "switch", "router", "cisco ios", "ios xe",
                  "ios xr", "nx-os", "nxos",
                  "junos", "opnsense", "pfsense", "openwrt", "mikrotik",
                  "routeros", "unifi", "omada", "fortios", "pan-os")
            or _contains(ven_l, *_NETWORK_VENDORS)
            or _contains(host_l, "switch", "router", "gateway", "ap-",
                         "unifi", "omada")):
        return "switch_router"
    if (_contains(os_l, "server", "ubuntu", "debian", "centos",
                  "red hat", "rhel", "fedora", "arch linux", "linux",
                  "freebsd", "openbsd", "netbsd", "truenas", "synology",
                  "qnap", "windows server")):
        return "server"
    if (_contains(os_l, "ios", "iphone", "ipad", "android")
            or _contains(host_l, "iphone", "ipad", "galaxy tab",
                         "pixel", "sm-t", "sm-g")):
        return "mobile"
    if (_contains(os_l, "windows", "mac os", "macos", "chrome os",
                  "chromeos")
            or svc_names & _WORKSTATION_SERVICES
            or svc_ports & _WORKSTATION_PORTS):
        return "workstation"
    if (_contains(os_l, "iot", "embedded", "freertos", "rtos", "esp32",
                  "esp8266", "tizen", "webos")
            or _contains(ven_l, *_IOT_VENDORS)
            or _contains(host_l, "homeassistant", "home-assistant")
            or svc_names & _IOT_SERVICES
            or svc_ports & _IOT_PORTS):
        return "iot"
    if svc_names & _WEAK_PRINTER_SERVICES or svc_ports & _WEAK_PRINTER_PORTS:
        return "printer"
    return "unknown"


def _read_devices_and_ports(bind):
    """(devices, ports-by-device-id) with ids as text (UUID-safe on
    both Postgres and SQLite)."""
    devices = bind.execute(text(
        "SELECT CAST(id AS TEXT) AS id, os_name, mac_vendor, hostname,"
        " device_type FROM devices"
    )).mappings().all()
    ports = bind.execute(text(
        "SELECT CAST(device_id AS TEXT) AS device_id, port, service_name"
        " FROM ports WHERE state = 'open'"
    )).mappings().all()
    by_device: dict[str, list] = {}
    for p in ports:
        by_device.setdefault(p["device_id"], []).append(
            (p["service_name"], p["port"]))
    return devices, by_device


def upgrade():
    bind = op.get_bind()
    devices, by_device = _read_devices_and_ports(bind)
    for d in devices:
        if (d["device_type"] or "").strip():
            continue  # hand-set value — never overwritten
        derived = _derive_device_type(
            os_name=d["os_name"], mac_vendor=d["mac_vendor"],
            hostname=d["hostname"],
            services=by_device.get(d["id"], []))
        if derived == "unknown":
            continue  # left NULL for a later scan to fill
        bind.execute(
            text("UPDATE devices SET device_type = :t"
                 " WHERE CAST(id AS TEXT) = :id"),
            {"t": derived, "id": d["id"]})


def downgrade():
    # Inverse of upgrade(): clear device_type exactly where it
    # equals what the same derivation produces from the device's
    # current data. A hand-set value that differs from the derived
    # value is kept (see module docstring for the documented edge).
    bind = op.get_bind()
    devices, by_device = _read_devices_and_ports(bind)
    for d in devices:
        current = (d["device_type"] or "").strip()
        if not current:
            continue
        derived = _derive_device_type(
            os_name=d["os_name"], mac_vendor=d["mac_vendor"],
            hostname=d["hostname"],
            services=by_device.get(d["id"], []))
        if derived != "unknown" and current == derived:
            bind.execute(
                text("UPDATE devices SET device_type = NULL"
                     " WHERE CAST(id AS TEXT) = :id"),
                {"id": d["id"]})

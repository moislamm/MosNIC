"""Asset classification + tagging (A10, Round 2, Alembic 0023).

Two halves:

1. suggest_class() — a pure, testable heuristic over the evidence a
   scan actually discovers (open ports + services, OS fingerprint,
   MAC vendor, hostname). It returns (class_name, confidence 0..1,
   reasons). Rules are ordered most-specific first, so a printer
   answering on 9100 is a printer even though it also serves HTTP,
   and a Windows Server box is a server even though it also answers
   RDP. Nothing here is ever invented: no match means (None, 0.0, [])
   — "unclassified", not a guess.

2. apply_classification() — the scan-ingest hook (called from
   scanner/nmap_runner._upsert_results, once per discovered host,
   failure-proof: any error is swallowed by the caller so a
   classification failure can never fail a scan). It reads the
   `auto_classification_mode` setting:
     * "suggest" (default): write ONLY the suggestion columns
       (suggested_asset_class_id / suggested_confidence / suggested_at).
       The device's class is never changed — real rows are untouched
       until a user (or apply mode) acts.
     * "apply": set the class (source 'auto') — but NEVER override a
       class a user set by hand (classification_source == 'manual').
   A manual class set through the API clears the suggestion fields.

Tag helpers live here too: the association table is the source of
truth for a device's tags; the legacy Device.tags JSON column is
kept in sync on write for backward compatibility (the 0023
migration backfilled it the other way).
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy.orm import Session

from ..models import AssetClass, Device, DeviceTag, Setting, Tag

# The seeded default classes (Alembic 0023, same list + descriptions
# in services/seed.py seed_asset_classes — keep the names in sync).
DEFAULT_ASSET_CLASSES = [
    ("server", "Servers — physical or virtual machines running services"),
    ("network-device", "Switches, routers, firewalls, access points"),
    ("endpoint", "Desktops, laptops, tablets, phones used by people"),
    ("iot", "Smart-home / sensor / camera devices"),
    ("printer", "Printers and multifunction devices"),
    ("storage", "NAS, SAN and other storage devices"),
    ("virtual", "Hypervisors and virtualisation hosts"),
    ("other", "Anything that fits no other class"),
]

AUTO_MODES = ("suggest", "apply")


def get_auto_mode(db: Session) -> str:
    """The auto-classification mode from settings; "suggest" unless
    the stored value is exactly "apply"."""
    row = db.query(Setting).filter(Setting.key == "auto_classification_mode").first()
    if row is not None and (row.value or "").strip().lower() == "apply":
        return "apply"
    return "suggest"


def get_or_create_class(db: Session, name: str) -> AssetClass | None:
    """Fetch an AssetClass by name (case-insensitive); create it as a
    built-in row when the name is one of the defaults, so the scanner
    can classify even before the 0023 seed ran (fresh-install
    create_all path). Unknown names return None — the API, not the
    scanner, owns custom classes."""
    name = (name or "").strip()
    if not name:
        return None
    row = (db.query(AssetClass)
           .filter(AssetClass.name.ilike(name)).first())
    if row is not None:
        return row
    if name.lower() not in {n for n, _ in DEFAULT_ASSET_CLASSES}:
        return None
    row = AssetClass(id=uuid.uuid5(uuid.NAMESPACE_DNS, f"mosnic.asset_class.{name.lower()}"),
                     name=name.lower(),
                     description=dict(DEFAULT_ASSET_CLASSES).get(name.lower()),
                     is_builtin=True)
    db.add(row)
    db.flush()
    return row


def resolve_asset_class(db: Session, value) -> AssetClass | None:
    """Resolve a class reference from the API: a UUID (id) or a name
    (case-insensitive). None in, None out; unknown value raises
    ValueError with a plain message (the API turns it into a 404)."""
    if value is None or str(value).strip() == "":
        return None
    text = str(value).strip()
    try:
        uid = uuid.UUID(text)
    except ValueError:
        uid = None
    if uid is not None:
        row = db.query(AssetClass).filter(AssetClass.id == uid).first()
        if row is None:
            raise ValueError(f"Unknown asset class: {value!r}")
        return row
    row = db.query(AssetClass).filter(AssetClass.name.ilike(text)).first()
    if row is None:
        raise ValueError(f"Unknown asset class: {value!r}")
    return row


# --- Tag helpers ---------------------------------------------------------

def normalise_tag_name(name: str) -> str:
    return (name or "").strip()


def get_or_create_tag(db: Session, name: str) -> Tag | None:
    """Fetch a Tag by name (case-insensitive); create it when missing.
    Returns None for a blank name."""
    name = normalise_tag_name(name)
    if not name:
        return None
    row = db.query(Tag).filter(Tag.name.ilike(name)).first()
    if row is not None:
        return row
    row = Tag(name=name)
    db.add(row)
    db.flush()
    return row


def tag_names_for_devices(db: Session, device_ids) -> dict:
    """{device_id: [tag names]} for a batch of devices — one query,
    used by the device list serializer so the list stays N+1-free."""
    ids = list(device_ids)
    if not ids:
        return {}
    rows = (db.query(DeviceTag.device_id, Tag.name)
            .join(Tag, Tag.id == DeviceTag.tag_id)
            .filter(DeviceTag.device_id.in_(ids)).all())
    out: dict = {i: [] for i in ids}
    for device_id, name in rows:
        out.setdefault(device_id, []).append(name)
    for names in out.values():
        names.sort(key=str.lower)
    return out


def set_device_tags(db: Session, device: Device, names) -> list[str]:
    """Replace a device's tags with `names` (creating Tag rows as
    needed, deduped case-insensitively, order preserved by first
    occurrence). The legacy Device.tags JSON column is kept in sync.
    Returns the stored names."""
    clean: list[str] = []
    seen: set[str] = set()
    for raw in names or []:
        name = normalise_tag_name(raw)
        if name and name.lower() not in seen:
            seen.add(name.lower())
            clean.append(name)
    db.query(DeviceTag).filter(DeviceTag.device_id == device.id).delete(
        synchronize_session=False)
    for name in clean:
        tag = get_or_create_tag(db, name)
        if tag is not None:
            db.add(DeviceTag(device_id=device.id, tag_id=tag.id))
    device.tags = list(clean)
    db.flush()
    return clean


def devices_matching(db: Session, asset_class=None, tag: str | None = None):
    """Device ids matching a class and/or a tag (both optional; both
    given means AND). Class is a name or UUID; tag is a name
    (case-insensitive). Returns a list of UUIDs."""
    q = db.query(Device.id).filter(Device.archived == False)  # noqa: E712
    if asset_class is not None:
        cls = resolve_asset_class(db, asset_class)
        q = q.filter(Device.asset_class_id == cls.id)
    if tag:
        name = normalise_tag_name(tag)
        q = (q.join(DeviceTag, DeviceTag.device_id == Device.id)
             .join(Tag, Tag.id == DeviceTag.tag_id)
             .filter(Tag.name.ilike(name)))
    return [r[0] for r in q.all()]


def resolve_scan_targets(db: Session, tag: str | None = None,
                         asset_class=None) -> tuple[list[str], list]:
    """IPs of the (non-archived) devices matching a tag and/or class,
    for scan-by-tag / scan-by-class. Empty list when nothing matches
    (the caller turns that into a 400 — a scan with no targets)."""
    ids = devices_matching(db, asset_class=asset_class, tag=tag)
    if not ids:
        return [], []
    rows = (db.query(Device.ip).filter(Device.id.in_(ids))
            .order_by(Device.ip).all())
    return [r[0] for r in rows], ids


# --- Auto-classification -------------------------------------------------

# (ports, services, vendor substrings, os substrings) per class, in
# match order. A rule fires when ANY of its signals is present; the
# first firing rule wins, so order is most-specific first.
_PRINTER_PORTS = {515, 631, 9100, 9101, 9102}
_PRINTER_SERVICES = {"jetdirect", "ipp", "lpd", "printer", "9100"}
_STORAGE_PORTS = {111, 2049, 3260, 5000, 5001}
_STORAGE_SERVICES = {"nfs", "iscsi", "mountd"}
_STORAGE_VENDORS = ("synology", "qnap", "truenas", "freenas", "netapp")
_VIRTUAL_PORTS = {902, 8006}
_VIRTUAL_SERVICES = {"vmware", "proxmox", "vmware-auth", "pve"}
_VIRTUAL_VENDORS = ("vmware",)
_NETWORK_PORTS = {161, 162}
_NETWORK_SERVICES = {"snmp"}
_NETWORK_VENDORS = ("cisco", "aruba", "juniper", "ubiquiti", "netgear",
                    "tp-link", "tplink", "mikrotik", "hpe", "arista",
                    "fortinet", "palo alto", "sophos", "zyxel", "d-link")
_IOT_PORTS = {1883, 5683, 554, 8883}
_IOT_SERVICES = {"mqtt", "coap", "rtsp"}
_IOT_VENDORS = ("ring", "nest", "ecobee", "sonos", "philips", "hue",
                "tapo", "eufy", "blink", "wyze", "aqara", "shelly")
_SERVER_PORTS = {25, 53, 110, 143, 389, 636, 993, 995, 3306, 5432,
                 6379, 27017, 11211, 8086}
_SERVER_SERVICES = {"dns", "smtp", "ldap", "mysql", "postgresql",
                    "postgres", "redis", "mongodb", "mongo", "memcached",
                    "influxdb", "domain"}
# Web/app serving ports and services. A non-desktop host answering on
# these is a server (routers are caught by the network-device rule
# above; desktop OSes fall through to the endpoint rule below).
_WEB_PORTS = {80, 443, 8000, 8001, 8080, 8443, 3000, 3001, 5000, 7000,
              9000, 9090}
_WEB_SERVICES = {"http", "https", "http-proxy", "https-alt", "nginx",
                 "apache", "tomcat", "gunicorn", "uvicorn"}
# OS strings that mark a desktop/laptop host rather than a server.
_DESKTOP_OS = ("windows", "mac os", "macos", "ubuntu", "debian",
               "fedora", "mint", "chromeos")
_ENDPOINT_PORTS = {135, 139, 445, 3389, 5900, 5985}
_ENDPOINT_SERVICES = {"msrpc", "netbios-ssn", "microsoft-ds", "rdp",
                      "vnc", "smb", "winrm"}


def suggest_class(ports, os_name: str | None = None,
                  mac_vendor: str | None = None,
                  hostname: str | None = None) -> tuple[str | None, float, list[str]]:
    """Suggest an asset class from discovered evidence.

    `ports` is an iterable of {port, service_name} dicts (open ports
    only — the caller passes this scan's discovered ports). Returns
    (class_name | None, confidence 0..1, reasons). No match returns
    (None, 0.0, []) — unclassified, never a guess.
    """
    open_ports: set[int] = set()
    services: set[str] = set()
    for p in ports or []:
        try:
            open_ports.add(int(p.get("port")))
        except (TypeError, ValueError, AttributeError):
            continue
        svc = (p.get("service") or p.get("service_name") or "").strip().lower()
        if svc:
            services.add(svc)
    os_text = (os_name or "").lower()
    vendor_text = (mac_vendor or "").lower()
    host_text = (hostname or "").lower()

    def _has_service(names) -> str | None:
        for s in services:
            for n in names:
                if n in s:
                    return s
        return None

    # Printer: raw printing / IPP / LPD ports are distinctive.
    if open_ports & _PRINTER_PORTS:
        port = sorted(open_ports & _PRINTER_PORTS)[0]
        return "printer", 0.92, [f"port {port} open (printing)"]
    svc = _has_service(_PRINTER_SERVICES)
    if svc:
        return "printer", 0.88, [f"service {svc}"]

    # Storage: NFS / iSCSI / NAS vendor.
    if open_ports & _STORAGE_PORTS:
        port = sorted(open_ports & _STORAGE_PORTS)[0]
        return "storage", 0.88, [f"port {port} open (storage)"]
    svc = _has_service(_STORAGE_SERVICES)
    if svc:
        return "storage", 0.85, [f"service {svc}"]
    for v in _STORAGE_VENDORS:
        if v in vendor_text:
            return "storage", 0.9, [f"vendor {v}"]

    # Virtualisation host: VMware / Proxmox ports or services.
    if open_ports & _VIRTUAL_PORTS:
        port = sorted(open_ports & _VIRTUAL_PORTS)[0]
        return "virtual", 0.88, [f"port {port} open (virtualisation)"]
    svc = _has_service(_VIRTUAL_SERVICES)
    if svc:
        return "virtual", 0.85, [f"service {svc}"]

    # Network device: SNMP, or a network vendor answering on
    # management ports (ssh/telnet/http).
    if open_ports & _NETWORK_PORTS:
        return "network-device", 0.9, ["port 161/162 open (SNMP)"]
    svc = _has_service(_NETWORK_SERVICES)
    if svc:
        return "network-device", 0.88, [f"service {svc}"]
    for v in _NETWORK_VENDORS:
        if v in vendor_text and (open_ports & {22, 23, 80, 443}):
            return "network-device", 0.85, [f"vendor {v} on management ports"]

    # IoT: MQTT / CoAP / RTSP, or a known smart-home vendor.
    if open_ports & _IOT_PORTS:
        port = sorted(open_ports & _IOT_PORTS)[0]
        return "iot", 0.82, [f"port {port} open (IoT protocol)"]
    svc = _has_service(_IOT_SERVICES)
    if svc:
        return "iot", 0.8, [f"service {svc}"]
    for v in _IOT_VENDORS:
        if v in vendor_text or v in host_text:
            return "iot", 0.82, [f"vendor/hostname {v}"]

    # Server: a server OS string, or a server-only service/port.
    if "server" in os_text:
        return "server", 0.85, [f"OS {os_name}"]
    svc = _has_service(_SERVER_SERVICES)
    if svc:
        return "server", 0.8, [f"service {svc}"]
    if open_ports & _SERVER_PORTS:
        port = sorted(open_ports & _SERVER_PORTS)[0]
        return "server", 0.78, [f"port {port} open (server service)"]
    # Server: a non-desktop host serving HTTP(S) (web/app server).
    if not any(t in os_text for t in _DESKTOP_OS):
        svc = _has_service(_WEB_SERVICES)
        if svc:
            return "server", 0.8, [f"service {svc} (web)"]
        if open_ports & _WEB_PORTS:
            port = sorted(open_ports & _WEB_PORTS)[0]
            return "server", 0.78, [f"port {port} open (web service)"]

    # Endpoint: a desktop OS, or desktop protocols (RDP/SMB/VNC).
    if any(t in os_text for t in _DESKTOP_OS) and "server" not in os_text:
        return "endpoint", 0.8, [f"OS {os_name}"]
    if open_ports & _ENDPOINT_PORTS:
        port = sorted(open_ports & _ENDPOINT_PORTS)[0]
        return "endpoint", 0.8, [f"port {port} open (desktop protocol)"]
    svc = _has_service(_ENDPOINT_SERVICES)
    if svc:
        return "endpoint", 0.78, [f"service {svc}"]

    return None, 0.0, []


def apply_classification(db: Session, device: Device, host: dict) -> dict:
    """Apply (or suggest) a class for one device from one scan's
    evidence. `host` is the parsed nmap host dict (ip/hostname/mac/
    mac_vendor/os_name/os_confidence/ports). Returns
    {"class": name|None, "confidence": float, "mode": str,
     "applied": bool, "reasons": [...]}. Never raises — callers in
    the scan pipeline wrap this anyway, but a classification failure
    must never fail a scan, so internal errors degrade to an empty
    result here too."""
    try:
        name, confidence, reasons = suggest_class(
            host.get("ports") or [], os_name=host.get("os_name") or device.os_name,
            mac_vendor=host.get("mac_vendor") or device.mac_vendor,
            hostname=host.get("hostname") or device.hostname)
        mode = get_auto_mode(db)
        if name is None:
            return {"class": None, "confidence": 0.0, "mode": mode,
                    "applied": False, "reasons": reasons}
        cls = get_or_create_class(db, name)
        if cls is None:
            return {"class": None, "confidence": 0.0, "mode": mode,
                    "applied": False, "reasons": reasons}
        now = datetime.utcnow()
        if mode == "apply":
            # Never override a class the user set by hand.
            if (device.classification_source or "") == "manual":
                device.suggested_asset_class_id = cls.id
                device.suggested_confidence = confidence
                device.suggested_at = now
                db.flush()
                return {"class": name, "confidence": confidence, "mode": mode,
                        "applied": False, "reasons": reasons + ["manual class kept"]}
            device.asset_class_id = cls.id
            device.classification_source = "auto"
            device.classification_confidence = confidence
            device.classified_at = now
            device.suggested_asset_class_id = None
            device.suggested_confidence = None
            device.suggested_at = None
            db.flush()
            return {"class": name, "confidence": confidence, "mode": mode,
                    "applied": True, "reasons": reasons}
        # Suggest-only (default): record the suggestion, change nothing.
        device.suggested_asset_class_id = cls.id
        device.suggested_confidence = confidence
        device.suggested_at = now
        db.flush()
        return {"class": name, "confidence": confidence, "mode": mode,
                "applied": False, "reasons": reasons}
    except Exception:
        return {"class": None, "confidence": 0.0, "mode": "suggest",
                "applied": False, "reasons": []}

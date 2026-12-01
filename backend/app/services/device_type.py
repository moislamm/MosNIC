"""Device-type classification (A4 topology rebuild, 2026-11-28).

Derives a plain-language device type from what the scanner actually
knows: os_name, mac_vendor, hostname, and the open (service, port)
pairs. This is a HEURISTIC — the UI labels it "inferred type" and
never presents it as a scanned fact. A device that matches nothing is
"unknown" rather than guessed.

Types: server | switch_router | printer | workstation | mobile |
iot | unknown. "switch_router" covers switches, routers, gateways and
APs (one icon family, one filter value).

1.10.5 (2026-11-29): the classifier is now also the ingest-time
source of device_type (see fill_device_type below) and the backfill
in Alembic 0030 vendors these same rules — keep the three in sync
(tests/test_inventory_filters_1_10_5.py asserts the migration's
vendored copy agrees with classify_device_type on a case matrix).

Rule notes (all evidence-first, weakest signals last):
* Printer evidence is split into STRONG (a printer vendor, a print
  OS, port 9100/515, or a jetdirect/printer service) and WEAK (port
  631 / service "ipp" alone). 631 is also CUPS on a general Linux
  host, so a host that also speaks an IoT protocol (MQTT/CoAP) is
  IoT, not a printer — proven live 2026-11-29: Home Assistant
  192.168.1.18 answers IPP on 631 AND MQTT on 1883, and is not a
  printer. A host with ONLY 631/ipp still classifies printer.
* Workstation from port evidence needs RDP (3389 / ms-wbt-server):
  SMB (139/445) alone is ambiguous — NAS boxes and servers answer
  SMB too — so it stays "unknown" rather than guessed.
* IoT from RTSP (554) as well as MQTT/CoAP: a host answering RTSP
  is a camera-class device. DNS (53) alone proves nothing.
* A hostname of homeassistant / home-assistant is an IoT host.
"""

# (service_name, port) pairs that identify a type regardless of OS.
# Strong printer evidence: a print service that is not bare IPP, or a
# print port other than 631 (see module docstring — 631 alone is weak).
_PRINTER_SERVICES = {"jetdirect", "printer", "pdl-datastream"}
_PRINTER_PORTS = {9100, 515}
# Weak printer evidence: IPP on 631. Decisive only when no IoT
# protocol is present (checked in classify_device_type below).
_WEAK_PRINTER_SERVICES = {"ipp"}
_WEAK_PRINTER_PORTS = {631}
_IOT_SERVICES = {"mqtt", "coap", "mdns", "rtsp"}
_IOT_PORTS = {1883, 8883, 5683, 5684, 554}
# RDP is the one port/service that identifies a workstation on its
# own; SMB (139/445) is deliberately NOT here (NAS/server ambiguity).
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


def classify_device_type(os_name=None, mac_vendor=None, hostname=None,
                         services=None) -> str:
    """Return one of server|switch_router|printer|workstation|mobile|
    iot|unknown.

    ``services`` is an iterable of (service_name, port) pairs for the
    device's open ports (service_name may be None).
    """
    os_l = (os_name or "").lower()
    ven_l = (mac_vendor or "").lower()
    host_l = (hostname or "").lower()
    svc_names = {(s or "").lower() for s, _ in (services or [])}
    svc_ports = {p for _, p in (services or []) if p is not None}

    # 1. Printer — STRONG evidence only: a print OS, a printer vendor,
    # a print port other than 631, or a print service other than bare
    # IPP. (Weak 631/IPP evidence is rule 6, after the IoT check.)
    if (_contains(os_l, "print")
            or _contains(ven_l, *_PRINTER_VENDORS)
            or svc_names & _PRINTER_SERVICES
            or svc_ports & _PRINTER_PORTS):
        return "printer"

    # 2. Switch / router / gateway / AP. ("ios" alone is ambiguous —
    # Apple iOS vs Cisco IOS — so only the Cisco form counts here;
    # Apple iOS is caught by the mobile rule below.)
    if (_contains(os_l, "switch", "router", "cisco ios", "ios xe",
                  "ios xr", "nx-os", "nxos",
                  "junos", "opnsense", "pfsense", "openwrt", "mikrotik",
                  "routeros", "unifi", "omada", "fortios", "pan-os")
            or _contains(ven_l, *_NETWORK_VENDORS)
            or _contains(host_l, "switch", "router", "gateway", "ap-",
                         "unifi", "omada")):
        return "switch_router"

    # 3. Server — a server OS, or a generic Linux/Unix host (NAS and
    # headless boxes report plain "Linux"; "server" is the honest
    # best guess for those, and the UI marks the type as inferred).
    if (_contains(os_l, "server", "ubuntu", "debian", "centos",
                  "red hat", "rhel", "fedora", "arch linux", "linux",
                  "freebsd", "openbsd", "netbsd", "truenas", "synology",
                  "qnap", "windows server")):
        return "server"

    # 4. Mobile — phones and tablets.
    if (_contains(os_l, "ios", "iphone", "ipad", "android")
            or _contains(host_l, "iphone", "ipad", "galaxy tab",
                         "pixel", "sm-t", "sm-g")):
        return "mobile"

    # 5. Workstation — desktop OS, or RDP (3389 / ms-wbt-server).
    # SMB (139/445) alone is NOT enough: NAS boxes and servers
    # answer SMB too, so that stays "unknown" rather than guessed.
    if (_contains(os_l, "windows", "mac os", "macos", "chrome os",
                  "chromeos")
            or svc_names & _WORKSTATION_SERVICES
            or svc_ports & _WORKSTATION_PORTS):
        return "workstation"

    # 6. IoT — IoT vendor, an embedded/RTOS OS, a home-automation
    # hostname, or an IoT protocol (MQTT/CoAP/RTSP). An IoT protocol
    # beats weak IPP evidence: a host speaking MQTT is an IoT device
    # even if it also answers IPP (CUPS on a Linux IoT host).
    if (_contains(os_l, "iot", "embedded", "freertos", "rtos", "esp32",
                  "esp8266", "tizen", "webos")
            or _contains(ven_l, *_IOT_VENDORS)
            or _contains(host_l, "homeassistant", "home-assistant")
            or svc_names & _IOT_SERVICES
            or svc_ports & _IOT_PORTS):
        return "iot"

    # 7. Printer — WEAK evidence only: IPP on 631 and nothing else
    # that identifies the host. (Reached only when no IoT signal
    # fired — see rule 6.)
    if svc_names & _WEAK_PRINTER_SERVICES or svc_ports & _WEAK_PRINTER_PORTS:
        return "printer"

    return "unknown"


DEVICE_TYPE_LABELS = {
    "server": "Server",
    "switch_router": "Switch / router",
    "printer": "Printer",
    "workstation": "Workstation",
    "mobile": "Mobile",
    "iot": "IoT",
    "unknown": "Unknown",
}


def fill_device_type(device, services=None):
    """Auto-fill device_type on a Device row, once (1.10.5).

    Derives the type from the device's stored os_name / mac_vendor /
    hostname plus the given open (service, port) pairs. Only fills
    when device_type is NULL/empty — a manually set value is NEVER
    overwritten. A derivation of "unknown" is left NULL (not stored),
    so a later scan with better evidence can still fill it. Returns
    the stored type, or None when nothing was stored. Never raises.
    """
    try:
        if device is None:
            return None
        if (getattr(device, "device_type", None) or "").strip():
            return None
        derived = classify_device_type(
            os_name=getattr(device, "os_name", None),
            mac_vendor=getattr(device, "mac_vendor", None),
            hostname=getattr(device, "hostname", None),
            services=services,
        )
        if derived == "unknown":
            return None
        device.device_type = derived
        return derived
    except Exception:
        return None


# --- Agree-rule (1.10.5) -------------------------------------------------
# A suggested asset class may only be auto-applied when TWO
# independent signals agree: the derived device_type and the
# suggested class name. Mapping device_type -> the class it agrees
# with. "unknown" never agrees; classes "storage" and "virtual"
# have no device_type counterpart and can never agree under this
# rule. Used by the suggestions-review endpoint (devices.py) and
# by the live 1.10.5 application; tested in
# tests/test_inventory_filters_1_10_5.py.
DEVICE_TYPE_AGREES_WITH_CLASS = {
    "printer": "printer",
    "server": "server",
    "switch_router": "network-device",
    "iot": "iot",
    "workstation": "endpoint",
    "mobile": "endpoint",
}


def suggestion_agrees(device_type, suggested_class_name) -> bool:
    """True only when the derived device_type and the suggested
    class name are the agreeing pair in DEVICE_TYPE_AGREES_WITH_CLASS."""
    if not device_type or not suggested_class_name:
        return False
    expected = DEVICE_TYPE_AGREES_WITH_CLASS.get(
        str(device_type).strip().lower())
    return expected is not None and expected == str(
        suggested_class_name).strip().lower()

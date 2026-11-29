"""Device-type classification (A4 topology rebuild, 2026-11-28).

Derives a plain-language device type from what the scanner actually
knows: os_name, mac_vendor, hostname, and the open (service, port)
pairs. This is a HEURISTIC — the UI labels it "inferred type" and
never presents it as a scanned fact. A device that matches nothing is
"unknown" rather than guessed.

Types: server | switch_router | printer | workstation | mobile |
iot | unknown. "switch_router" covers switches, routers, gateways and
APs (one icon family, one filter value).
"""

# (service_name, port) pairs that identify a type regardless of OS.
_PRINTER_SERVICES = {"jetdirect", "ipp", "printer", "pdl-datastream"}
_PRINTER_PORTS = {9100, 631, 515}
_IOT_SERVICES = {"mqtt", "coap", "mdns"}
_IOT_PORTS = {1883, 8883, 5683, 5684}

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

    # 1. Printer — vendor or a print service/port is decisive.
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

    # 5. Workstation — desktop OS.
    if _contains(os_l, "windows", "mac os", "macos", "chrome os",
                 "chromeos"):
        return "workstation"

    # 6. IoT — IoT vendor, an embedded/RTOS OS, or an IoT protocol.
    if (_contains(os_l, "iot", "embedded", "freertos", "rtos", "esp32",
                  "esp8266", "tizen", "webos")
            or _contains(ven_l, *_IOT_VENDORS)
            or svc_names & _IOT_SERVICES
            or svc_ports & _IOT_PORTS):
        return "iot"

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

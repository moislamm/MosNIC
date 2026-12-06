"""Collector registry (1.29.0, config-drift-brief.md §4.1).

The collector interface, in words (the implementer writes the
exact signatures — these ARE the exact signatures):

- ``collect(device, credential, timeout=30) -> CollectResult`` —
  one call, one device, one timeout (30 s SSH/API, per-network for
  Meraki). No retries inside ``collect`` except the Meraki 429
  back-off (§3.5); a failure is recorded, not retried in a loop.
- ``normalise(raw, family)`` / ``parse_scored(clean, family)`` /
  ``golden_checks(clean, role)`` — the pure functions in
  normalise.py / scored.py / golden.py (already built; the
  collectors call them, they do not re-implement them).

Collectors are registered by family string (``"cisco_ios"``,
``"opnsense"``, ``"meraki"``, ...) in COLLECTOR_REGISTRY. Adding a
vendor is one model file + one registry line + tests. There is no
``if vendor == ...`` chain in the orchestrator.

PHASE 2: every family in SUPPORTED_FAMILIES has a collector in
``backend/app/services/config_drift/vendors/`` (31 models across
the 30 registry keys — the Aruba key covers two models, ArubaOS
CX and Comware, in one file; see the phase-2 report). The vendor
modules are imported by ``vendors/__init__.py`` (pulled in from
``services/config_drift/__init__.py``), and each registers itself
at import time. A device whose family has no registered collector
is SKIPPED by the orchestrator (recorded on the run row), never
guessed, never marked "no drift".

Collector assignment (Q13, decided 2026-12-04 ~20:05): Mo picks
the collector kind per box in Settings. There is NO auto-assign
default — ``resolve_collector_family`` returns ONLY the stored
per-device pick (ConfigDriftAssignment), and a box with no pick
gets NO collector until he sets one. ``suggest_collector_family``
is a SUGGESTION ONLY: the Settings UI pre-fills the pick from
discovery data (make/model from a scan) where it is trivial, but
the suggestion is never stored and never used as a collection
decision on its own.

OPNsense reuse (Rev. 4 point 11): the phase-2 OPNsense collector
MUST reuse the firewall engine's client and credential kind —
``scanner.firewall_runner.OpnsenseApi(base_url, api_key,
api_secret, timeout=10, verify_tls=False)`` and the ``firewall_api``
vault kind (engine_credentials, identifiers api_key / api_secret /
base_url). RESOLVED in phase 2: API_ENDPOINTS in firewall_runner.py
now contains ``"config": ("GET", "/api/core/backup/download/this")``
and the client gained ``call_text()`` — the brief's §3.2
``GET /api/core/config/get`` could NOT be confirmed to return the
whole config, while the NAPALM driver and the opn_api client both
use the backup/download endpoint for get_config (it returns
/conf/config.xml byte-for-byte). The endpoint returns raw XML, so
``call()`` (which parses JSON) cannot serve it — ``call_text()``
is the accessor. This change touches scanner/firewall_runner.py,
so the scanner image changes at deploy (the ~24-minute case, not
the ~12-minute one) — phase 3 must rebuild the scanner image.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# The interface
# ---------------------------------------------------------------------------

@dataclass
class CollectResult:
    """One successful collection: the raw config exactly as received
    (SSH text, config.xml, canonical JSON for API collectors)."""
    raw: str
    collected_at: object = None  # datetime, set by the orchestrator when None
    source_scope: str | None = None  # org/network (Meraki), project (cloud), controller
    partial: bool = False  # True = SNMP-only partial (§3.9), never "no drift"


@dataclass
class CollectError:
    """One failed collection: the reason, with NO credential in it
    (the secrets rule — §0.1)."""
    reason: str


class Collector:
    """Base class for one vendor family (phase 2 subclasses this).

    ``family`` is the registry key (e.g. "cisco_ios"). ``transport``
    is "ssh" | "api" | "cloud". ``collect`` raises nothing — it
    returns CollectResult or CollectError, and the orchestrator
    turns the error into a collection_failed finding (low).
    """
    family: str = ""
    label: str = ""
    transport: str = "ssh"
    # The fixed command / endpoint list lives on the subclass (the
    # brief's §3 tables) — commands are fixed strings, never built
    # from user input.

    def collect(self, device, credential, timeout: int = 30):
        raise NotImplementedError("phase 2: implement collect() per family")


COLLECTOR_REGISTRY: dict[str, Collector] = {}


def register_collector(collector: Collector) -> None:
    """Phase-2 model files call this at import time."""
    COLLECTOR_REGISTRY[collector.family] = collector


def get_collector(family: str) -> Collector | None:
    return COLLECTOR_REGISTRY.get(family or "")


# ---------------------------------------------------------------------------
# The pick list — the 31 network models + 3 cloud collectors (§3.7).
# This is what the Settings UI offers Mo. Only network gear (Rev. 3):
# no windows.py, linux.py, vsphere.py, hyperv.py, proxmox.py,
# storage.py or ups.py, and no pywinrm / pyVmomi pins.
# ---------------------------------------------------------------------------

# family -> (label, transport, method)
SUPPORTED_FAMILIES: dict[str, tuple[str, str, str]] = {
    # Switches (§3.1)
    "cisco_ios": ("Cisco IOS / IOS-XE", "ssh", "ssh"),
    "cisco_nxos": ("Cisco NX-OS", "ssh", "ssh"),
    "juniper_junos": ("Juniper Junos", "ssh", "ssh"),
    "arista_eos": ("Arista EOS", "ssh", "ssh"),
    "aruba": ("HPE Aruba (ArubaOS / Comware)", "ssh", "ssh"),
    "dell_os10": ("Dell OS10", "ssh", "ssh"),
    "extreme": ("Extreme (EXOS / VOSS)", "ssh", "ssh"),
    "netgear": ("Netgear (managed)", "ssh", "ssh"),
    "omada": ("TP-Link Omada (switches)", "api", "api"),
    "unifi": ("Ubiquiti UniFi (switches)", "api", "api"),
    # Firewalls (§3.2)
    "opnsense": ("OPNsense", "api", "api"),
    "pfsense": ("pfSense", "api", "api"),
    "panos": ("Palo Alto PAN-OS", "api", "api"),
    "fortios": ("Fortinet FortiOS", "api", "api"),
    "asa": ("Cisco ASA / FTD", "ssh", "ssh"),
    "srx": ("Juniper SRX", "ssh", "ssh"),
    "checkpoint": ("Check Point", "api", "api"),
    "sophos": ("Sophos (XG / XGS)", "api", "api"),
    "sonicwall": ("SonicWall", "api", "api"),
    "watchguard": ("WatchGuard", "api", "api"),
    "meraki": ("Meraki MX / MR", "api", "api"),
    # Routers (§3.3 — Cisco/Juniper reuse the switch/firewall models;
    # MikroTik is the only router-only model)
    "mikrotik": ("MikroTik RouterOS", "ssh", "ssh"),
    # Wireless controllers (§3.4)
    "wlc": ("Cisco WLC / Catalyst Center", "api", "api"),
    "aruba_central": ("Aruba Central / Mobility Controller", "api", "api"),
    "mist": ("Juniper Mist", "api", "api"),
    "catalyst_center": ("Cisco Catalyst Center (cloud)", "api", "api"),
    "ruckus": ("Ruckus (SmartZone / Unleashed)", "api", "api"),
    # Cloud network config (§9.1)
    "aws_vpc": ("AWS network config", "cloud", "cloud"),
    "azure_vnet": ("Azure network config", "cloud", "cloud"),
    "gcp_vpc": ("GCP network config", "cloud", "cloud"),
}


def list_families() -> list[dict]:
    """The Settings pick list: every family, its label, transport
    and method, plus whether a collector is registered yet (phase 1:
    none are — the UI shows that plainly, it never pretends a
    collector exists)."""
    return [{"key": fam, "label": label, "transport": transport,
             "method": method, "collector_registered": fam in COLLECTOR_REGISTRY}
            for fam, (label, transport, method) in SUPPORTED_FAMILIES.items()]


# Families whose collector returns canonical JSON as its raw
# (API/cloud collectors, §3.5/§9.1) rather than text. The
# orchestrator runs normalise_json() on these instead of the text
# normaliser, and parse_scored() runs its JSON branch on them.
# Every other family returns text (CLI output or config XML).
JSON_RAW_FAMILIES: frozenset[str] = frozenset({
    "meraki", "aws_vpc", "azure_vnet", "gcp_vpc",
    "checkpoint", "sophos", "sonicwall",
    "omada", "unifi", "aruba_central", "mist",
    "catalyst_center", "ruckus",
})


# ---------------------------------------------------------------------------
# Assignment — the pick (Q13 decided). Suggestion — pre-fill only.
# ---------------------------------------------------------------------------

def resolve_collector_family(db, device) -> str | None:
    """The collector family for a device: ONLY the stored per-device
    pick (ConfigDriftAssignment). Returns None when there is no pick
    (no collector — the orchestrator skips the device) or when the
    pick is "none" (never collect). The auto-guess is NEVER consulted
    here — it is a UI suggestion only (see below)."""
    from ...models import ConfigDriftAssignment
    row = (db.query(ConfigDriftAssignment)
           .filter(ConfigDriftAssignment.device_id == device.id).first())
    if row is None:
        return None
    fam = (row.collector_family or "").strip()
    if not fam or fam == "none":
        return None
    return fam


# Trivial suggestion rules: (regex, family). Only from discovery
# data the device already carries (snmp_sysdescr, mac_vendor,
# hostname, device_type). A suggestion is a pre-fill in the Settings
# pick — it is NEVER a collection decision.
_SUGGESTION_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(?i)opnsense"), "opnsense"),
    (re.compile(r"(?i)pfsense"), "pfsense"),
    (re.compile(r"(?i)cisco\s+asa|adaptive security appliance"), "asa"),
    (re.compile(r"(?i)cisco\s+(ios|ios-xe|ios xe)"), "cisco_ios"),
    (re.compile(r"(?i)cisco.*\bnx-os\b"), "cisco_nxos"),
    (re.compile(r"(?i)juniper.*\bsrx\b"), "srx"),
    (re.compile(r"(?i)juniper|junos"), "juniper_junos"),
    (re.compile(r"(?i)arista|\beos\b"), "arista_eos"),
    (re.compile(r"(?i)aruba"), "aruba"),
    (re.compile(r"(?i)dell.*os10|dell networking"), "dell_os10"),
    (re.compile(r"(?i)extreme"), "extreme"),
    (re.compile(r"(?i)netgear"), "netgear"),
    (re.compile(r"(?i)mikrotik|routeros"), "mikrotik"),
    (re.compile(r"(?i)fortigate|fortios"), "fortios"),
    (re.compile(r"(?i)palo alto|pan-os"), "panos"),
    (re.compile(r"(?i)meraki"), "meraki"),
    (re.compile(r"(?i)unifi|ubiquiti"), "unifi"),
    (re.compile(r"(?i)omada|tp-link"), "omada"),
    (re.compile(r"(?i)sonicwall|sonicos"), "sonicwall"),
    (re.compile(r"(?i)watchguard"), "watchguard"),
    (re.compile(r"(?i)check point|checkpoint"), "checkpoint"),
    (re.compile(r"(?i)sophos"), "sophos"),
    (re.compile(r"(?i)ruckus"), "ruckus"),
]


def _normalise_vendor(vendor: str | None) -> str:
    """Vendor strings need normalising (Rev. 4 point 10): live
    mac_vendor has two TP-Link variants ('TP-Link Systems Inc.'
    vs 'TP-Link Systems Inc') for the same vendor."""
    if not vendor:
        return ""
    return vendor.strip().rstrip(".").lower()


def suggest_collector_family(device) -> str | None:
    """SUGGESTION ONLY (Q13): pre-fill the Settings pick from
    discovery data where it is trivial. Returns None when nothing
    matches — no suggestion is not an error, and the suggestion is
    never stored or acted on without Mo's pick."""
    haystacks = [
        getattr(device, "snmp_sysdescr", None) or "",
        getattr(device, "snmp_sysname", None) or "",
        getattr(device, "hostname", None) or "",
        getattr(device, "os_name", None) or "",
        _normalise_vendor(getattr(device, "mac_vendor", None)),
    ]
    text = " ".join(h for h in haystacks if h)
    if not text.strip():
        return None
    for pattern, family in _SUGGESTION_RULES:
        if pattern.search(text):
            return family
    return None


def opnsense_client():
    """The firewall engine's OPNsense API client, for the phase-2
    collector (Rev. 4 point 11): ``scanner.firewall_runner.
    OpnsenseApi``. Raises ImportError when the scanner package is
    unavailable — phase 2 must handle that as 'collector unusable',
    never as a silent skip."""
    from scanner.firewall_runner import OpnsenseApi
    return OpnsenseApi


__all__ = [
    "CollectResult", "CollectError", "Collector",
    "COLLECTOR_REGISTRY", "register_collector", "get_collector",
    "SUPPORTED_FAMILIES", "JSON_RAW_FAMILIES", "list_families",
    "resolve_collector_family", "suggest_collector_family",
    "opnsense_client",
]

"""Multi-vendor firewall registry (MosNIC 1.31.0).

One firewall engine, twelve families: OPNsense (existing collector
in scanner/firewall_runner.py) plus eleven new vendor collectors
(Palo Alto, FortiOS, ASA, FTD, SRX, Check Point, Sophos, SonicWall,
WatchGuard, Meraki MX, pfSense — ASA and FTD are separate families,
so the brief's "ten vendors / eleven families" undercounts by one;
all eleven named collectors are implemented).

Fingerprint-first: a run collects only when a signal agrees with
Mo's picked vendor. A signal naming a different vendor is recorded
and the run completes with 0 results — never collect under a
disputed fingerprint, never guess.
"""
from __future__ import annotations

import importlib

# slug -> label, credential kind, fingerprint substrings (sysDescr /
# HTTP title / API product, lower-case), drift family (config-drift
# collector reuse mapping, None when drift has no such family).
VENDORS: dict[str, dict] = {
    "opnsense": {"label": "OPNsense", "kind": "firewall_api",
                 "patterns": ("opnsense",), "drift_family": "opnsense"},
    "paloalto": {"label": "Palo Alto PAN-OS", "kind": "firewall_paloalto",
                 "patterns": ("palo alto", "pan-os", "panos"),
                 "drift_family": "panos"},
    "fortios": {"label": "Fortinet FortiOS", "kind": "firewall_fortios",
                "patterns": ("fortinet", "fortigate", "fortios"),
                "drift_family": "fortios"},
    "asa": {"label": "Cisco ASA", "kind": "firewall_asa",
            "patterns": ("adaptive security appliance", "cisco asa"),
            "drift_family": "asa"},
    "ftd": {"label": "Cisco FTD (FMC)", "kind": "firewall_ftd",
            "patterns": ("firepower", "ftd", "firewall management center"),
            "drift_family": None},
    "srx": {"label": "Juniper SRX", "kind": "firewall_srx",
            "patterns": ("juniper", "srx", "junos"),
            "drift_family": "srx"},
    "checkpoint": {"label": "Check Point", "kind": "firewall_checkpoint",
                   "patterns": ("check point", "checkpoint"),
                   "drift_family": "checkpoint"},
    "sophos": {"label": "Sophos Firewall", "kind": "firewall_sophos",
               "patterns": ("sophos",), "drift_family": "sophos"},
    "sonicwall": {"label": "SonicWall SonicOS", "kind": "firewall_sonicwall",
                  "patterns": ("sonicwall", "sonicos"),
                  "drift_family": "sonicwall"},
    "watchguard": {"label": "WatchGuard Firebox", "kind": "firewall_watchguard",
                   "patterns": ("watchguard", "firebox"),
                   "drift_family": "watchguard"},
    "meraki": {"label": "Meraki MX", "kind": "firewall_meraki",
               "patterns": ("meraki",), "drift_family": "meraki"},
    "pfsense": {"label": "pfSense", "kind": "firewall_pfsense",
                "patterns": ("pfsense",), "drift_family": "pfsense"},
}

VENDOR_SLUGS = tuple(VENDORS)
KIND_BY_VENDOR = {slug: spec["kind"] for slug, spec in VENDORS.items()}
VENDOR_BY_KIND = {spec["kind"]: slug for slug, spec in VENDORS.items()}
FIREWALL_CREDENTIAL_KINDS = tuple(KIND_BY_VENDOR.values())


def fingerprint_vendor(sysdescr: str | None = None,
                       http_title: str | None = None,
                       api_product: str | None = None) -> str | None:
    """The vendor a signal names, or None. Specific patterns first
    so e.g. 'Cisco Meraki' is Meraki, not ASA/FTD."""
    hay = " ".join(str(x or "") for x in (sysdescr, http_title, api_product)).lower()
    if not hay.strip():
        return None
    order = ("opnsense", "pfsense", "meraki", "paloalto", "fortios",
             "checkpoint", "sophos", "sonicwall", "watchguard",
             "ftd", "asa", "srx")
    for slug in order:
        if any(p in hay for p in VENDORS[slug]["patterns"]):
            return slug
    return None


def load_vendor_module(slug: str):
    """Import scanner.firewall_vendors.<slug> (never opnsense — that
    collector stays in firewall_runner)."""
    if slug not in VENDORS or slug == "opnsense":
        raise ValueError(f"no vendor collector module for {slug!r}")
    return importlib.import_module(f"scanner.firewall_vendors.{slug}")

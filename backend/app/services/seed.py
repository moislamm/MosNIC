"""Seed the 9 built-in scan profiles on startup if the table is empty."""
from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import AssetClass, ScanProfile
from .classification import DEFAULT_ASSET_CLASSES
import uuid


def seed_asset_classes(db: Session) -> int:
    """Insert any missing default asset classes (Alembic 0023, A10).
    Idempotent: existing rows are never overwritten, so a superadmin's
    rename survives a restart. Called from main.py startup (the
    fresh-install create_all path) — the migration seeds the same
    rows with the same deterministic ids for the upgrade path."""
    inserted = 0
    for name, description in DEFAULT_ASSET_CLASSES:
        existing = db.query(AssetClass).filter(AssetClass.name == name).first()
        if existing is None:
            db.add(AssetClass(
                id=uuid.uuid5(uuid.NAMESPACE_DNS, f"mosnic.asset_class.{name}"),
                name=name, description=description, is_builtin=True))
            inserted += 1
    if inserted:
        db.commit()
    return inserted

BUILTIN_PROFILES = [
    {"name": "Quick Discovery", "description": "Fast host discovery (ping sweep) of a network — finds live hosts with minimal traffic.",
     "scan_type": "quick", "ports": None, "timing": "T4", "service_detection": False, "os_detection": False,
     "traceroute": False, "dns_resolution": True, "nse_scripts": [], "extra_args": ["-sn"]},
    {"name": "Network Inventory", "description": "Inventory scan: host discovery plus top ports and basic service banners.",
     "scan_type": "standard", "ports": "top-100", "timing": "T3", "service_detection": True, "os_detection": False,
     "traceroute": False, "dns_resolution": True, "nse_scripts": ["default"], "extra_args": ["--top-ports", "100"]},
    {"name": "Standard TCP Scan", "description": "Standard TCP SYN scan of the top 1000 ports with service detection.",
     "scan_type": "standard", "ports": "top-1000", "timing": "T3", "service_detection": True, "os_detection": False,
     "traceroute": False, "dns_resolution": True, "nse_scripts": [], "extra_args": ["-sS", "--top-ports", "1000"]},
    {"name": "Full TCP Scan", "description": "Full TCP scan of all 65535 ports with service detection. Slow but thorough.",
     "scan_type": "full", "ports": "1-65535", "timing": "T3", "service_detection": True, "os_detection": False,
     "traceroute": False, "dns_resolution": True, "nse_scripts": [], "extra_args": ["-sS", "-p", "1-65535"]},
    {"name": "UDP Discovery", "description": "UDP scan of common UDP services (DNS, SNMP, DHCP, NTP) plus host discovery.",
     "scan_type": "udp", "ports": "top-100-udp", "timing": "T3", "service_detection": True, "os_detection": False,
     "traceroute": False, "dns_resolution": True, "nse_scripts": [], "extra_args": ["-sU", "--top-ports", "100"]},
    {"name": "Service Identification", "description": "Deep service and version detection with default NSE scripts and banner grabbing.",
     "scan_type": "service", "ports": "top-1000", "timing": "T3", "service_detection": True, "os_detection": False,
     "traceroute": False, "dns_resolution": True, "nse_scripts": ["default", "banner", "http-title", "ssl-cert"],
     "extra_args": ["-sV", "-sC", "--version-intensity", "5"]},
    {"name": "Operating System Discovery", "description": "OS fingerprinting with service detection and traceroute.",
     "scan_type": "os", "ports": "top-1000", "timing": "T3", "service_detection": True, "os_detection": True,
     "traceroute": True, "dns_resolution": True, "nse_scripts": ["default", "smb-os-discovery"],
     "extra_args": ["-O", "-sV"]},
    {"name": "Comprehensive Assessment", "description": "Full assessment: all TCP ports, OS + service detection, traceroute and vulnerability NSE scripts.",
     "scan_type": "comprehensive", "ports": "1-65535", "timing": "T3", "service_detection": True, "os_detection": True,
     "traceroute": True, "dns_resolution": True,
     "nse_scripts": ["default", "banner", "http-title", "ssl-cert", "ssh-auth-methods", "smb-os-discovery", "vuln"],
     "extra_args": ["-A", "-p", "1-65535"]},
    {"name": "Vulnerability Scan", "description": "NSE vulnerability scripts (--script vuln, --script-timeout 10m) with service detection on the top 1000 ports. Read-only probes; nothing destructive.",
     "scan_type": "vuln", "ports": "top-1000", "timing": "T3", "service_detection": True, "os_detection": False,
     "traceroute": False, "dns_resolution": True, "nse_scripts": ["vuln"],
     "extra_args": ["-sV", "--script-timeout", "10m"]},
]


def seed_profiles(db: Session) -> int:
    if db.query(ScanProfile).count():
        return 0
    for p in BUILTIN_PROFILES:
        db.add(ScanProfile(**p, is_builtin=True, is_active=True))
    db.commit()
    return len(BUILTIN_PROFILES)

"""Global search registries + per-kind queries (MosNIC 1.17.0,
global-search-brief.md).

One endpoint (GET /api/v1/search?q=) searches six kinds in a fixed
order — Pages, Settings, Devices, Scans, Findings, Reports — and
returns at most 5 rows per data kind with honest totals. Every kind
is gated server-side by its existing view permission before the
query runs, so a user never receives a result they cannot open.

Decision D3 (brief §4.5): the page and settings registries live
here, as Python data — the backend image does not ship frontend/,
so a shared file is impossible. They are COPIES of data that lives
in frontend/src/components/Layout.tsx (NAV_ITEMS / NAV_GROUP_DEFS)
and frontend/src/pages/Settings.tsx (SECTION_KEYS / SectionCard
titles) plus frontend/src/pages/MySettings.tsx (the five cards).
The parity test in tests/test_global_search_1_17_0.py reads those
frontend files as text and fails if they drift apart: add a page
or a section without a search entry and the test fails first.

No migration, no new RBAC key, no caching (results are live data).
"""
import re
from urllib.parse import quote

from sqlalchemy import String as SAString
from sqlalchemy import cast, func, or_
from sqlalchemy.orm import Session

from ..models import Device, Report, Scan, Setting, VulnerabilityFinding

MAX_QUERY_LEN = 100
PER_KIND_LIMIT = 5

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CVE_IN_TEXT_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Page registry — a copy of frontend/src/components/Layout.tsx NAV_ITEMS
# (42 entries) + /profile + the 13 dashboard-tab routes (1.17.7, below),
# with the group label each entry belongs to (NAV_GROUP_DEFS; Dashboard
# and My settings are top-level).
# ---------------------------------------------------------------------------
# Each entry: to / label / group / perm / admin_only / hide_when_off.
PAGE_REGISTRY: list[dict] = [
    {"to": "/", "label": "Dashboard", "group": "MosNIC", "perm": "dashboard.view"},
    {"to": "/scans/new", "label": "New Scan", "group": "Scans", "perm": "scans.create"},
    {"to": "/scans", "label": "Live Scans", "group": "Scans", "perm": "scans.view"},
    {"to": "/history", "label": "Scan History", "group": "Scans", "perm": "scans.view"},
    {"to": "/inventory", "label": "Inventory", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/tags", "label": "Tags & classes", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/ports", "label": "Port Explorer", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/services", "label": "Service Discovery", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/timeline", "label": "Timeline", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/topology", "label": "Topology", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/vulnerabilities", "label": "Vulnerabilities", "group": "Discovery", "perm": "findings.view"},
    {"to": "/exposure", "label": "External Exposure", "group": "Discovery", "perm": "findings.view"},
    {"to": "/nmap", "label": "Nmap", "group": "Discovery", "perm": "scans.create"},
    {"to": "/harvester", "label": "theHarvester", "group": "Discovery", "perm": "harvester.view"},
    {"to": "/masscan", "label": "Masscan", "group": "Discovery", "perm": "masscan.view"},
    {"to": "/amass", "label": "Amass", "group": "Discovery", "perm": "amass.view"},
    {"to": "/whatweb", "label": "WhatWeb", "group": "Discovery", "perm": "whatweb.view"},
    {"to": "/nikto", "label": "Nikto", "group": "Discovery", "perm": "nikto.view"},
    {"to": "/gobuster", "label": "Gobuster", "group": "Discovery", "perm": "gobuster.view"},
    {"to": "/ffuf", "label": "ffuf", "group": "Discovery", "perm": "ffuf.view"},
    {"to": "/snmp", "label": "SNMP", "group": "Discovery", "perm": "snmp.view"},
    {"to": "/zmap", "label": "ZMap", "group": "Discovery", "perm": "zmap.view"},
    {"to": "/prowler", "label": "Prowler", "group": "Discovery", "perm": "prowler.view", "hide_when_off": "prowler"},
    {"to": "/massdns", "label": "massdns", "group": "Discovery", "perm": "massdns.view", "hide_when_off": "massdns"},
    {"to": "/subfinder", "label": "subfinder", "group": "Discovery", "perm": "subfinder.view", "hide_when_off": "subfinder"},
    {"to": "/reports", "label": "Reports", "group": "Reports", "perm": "reports.view"},
    {"to": "/reports/branding", "label": "Report Branding", "group": "Reports", "perm": "reports.view"},
    {"to": "/reports/scheduled", "label": "Scheduled Reports", "group": "Reports", "perm": "reports.view"},
    {"to": "/integrations", "label": "API", "group": "Administration", "perm": "dashboard.view"},
    {"to": "/netbox", "label": "NetBox", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/arp-sync", "label": "ARP sync", "group": "Discovery", "perm": "arpsync.view"},
    {"to": "/syslog", "label": "Syslog / SIEM", "group": "Administration", "perm": "syslog.view"},
    {"to": "/schedules", "label": "Scheduled Scans", "group": "Scans", "perm": "schedules.manage"},
    {"to": "/profiles", "label": "Scan Profiles", "group": "Scans", "perm": "profiles.manage"},
    {"to": "/notifications", "label": "Notifications", "group": "Administration", "perm": "notifications.manage"},
    {"to": "/users", "label": "User Management", "group": "Administration", "perm": "users.view"},
    {"to": "/roles", "label": "Roles", "group": "Administration", "perm": "roles.manage"},
    {"to": "/logs", "label": "System Logs", "group": "System", "perm": "audit.view"},
    {"to": "/settings", "label": "System settings", "group": "Administration", "perm": "settings.view"},
    {"to": "/my-settings", "label": "My settings", "group": "My settings", "perm": "dashboard.view"},
    {"to": "/health", "label": "System Health", "group": "System", "perm": "system.view"},
    {"to": "/updates", "label": "Updates", "group": "Administration", "perm": "updates.manage", "admin_only": True},
    # Not in NAV_ITEMS (reached from the header chip) — the parity
    # test allows exactly this one extra entry.
    {"to": "/profile", "label": "Profile", "group": "My settings", "perm": "dashboard.view"},
    # Dashboard tabs (1.17.7): one route per engine tab, reached from
    # the tab strip on /dashboard — not in NAV_ITEMS, so the parity
    # test allows these thirteen extra entries. Labels match the tab
    # strip; hide_when_off matches the tab hiding rule.
    {"to": "/dashboard/nmap", "label": "Nmap dashboard", "group": "Dashboard", "perm": "scans.create"},
    {"to": "/dashboard/masscan", "label": "Masscan dashboard", "group": "Dashboard", "perm": "masscan.view"},
    {"to": "/dashboard/zmap", "label": "ZMap dashboard", "group": "Dashboard", "perm": "zmap.view"},
    {"to": "/dashboard/amass", "label": "Amass dashboard", "group": "Dashboard", "perm": "amass.view"},
    {"to": "/dashboard/subfinder", "label": "subfinder dashboard", "group": "Dashboard", "perm": "subfinder.view", "hide_when_off": "subfinder"},
    {"to": "/dashboard/massdns", "label": "massdns dashboard", "group": "Dashboard", "perm": "massdns.view", "hide_when_off": "massdns"},
    {"to": "/dashboard/harvester", "label": "theHarvester dashboard", "group": "Dashboard", "perm": "harvester.view"},
    {"to": "/dashboard/whatweb", "label": "WhatWeb dashboard", "group": "Dashboard", "perm": "whatweb.view"},
    {"to": "/dashboard/nikto", "label": "Nikto dashboard", "group": "Dashboard", "perm": "nikto.view"},
    {"to": "/dashboard/gobuster", "label": "Gobuster dashboard", "group": "Dashboard", "perm": "gobuster.view"},
    {"to": "/dashboard/ffuf", "label": "ffuf dashboard", "group": "Dashboard", "perm": "ffuf.view"},
    {"to": "/dashboard/snmp", "label": "SNMP dashboard", "group": "Dashboard", "perm": "snmp.view"},
    {"to": "/dashboard/prowler", "label": "Prowler dashboard", "group": "Dashboard", "perm": "prowler.view", "hide_when_off": "prowler"},
]

# ---------------------------------------------------------------------------
# Settings registry — a copy of frontend/src/pages/Settings.tsx
# SECTION_KEYS (24 sections; 'purge' joined the registry in 1.17.11
# when it gained its first settings key, arp_runs_keep_last) plus the
# five My Settings cards from frontend/src/pages/MySettings.tsx.
# Each entry: id / title / page / perm / keys (backend key names) /
# keywords (plain-language synonyms the user would type).
# The search never reads a setting VALUE — only titles, key names
# and keywords — so a secret can never leak through a result.
# ---------------------------------------------------------------------------
SETTINGS_REGISTRY: list[dict] = [
    {"id": "scan-defaults", "title": "Scan defaults", "page": "/settings", "perm": "settings.view",
     "keys": ["max_concurrent_scans", "scan_retention_days", "default_timing", "notifications_enabled",
              "rogue_alerts_enabled", "auto_classification_mode", "max_scan_hosts", "dns_search_domain", "dns_server"],
     "keywords": ["scan", "defaults", "concurrent", "retention", "timing", "notifications", "rogue",
                  "classification", "hosts", "dns", "domain", "server"]},
    {"id": "seed-discovery", "title": "Seed discovery — SNMP & WMI", "page": "/settings", "perm": "settings.view",
     "keys": ["snmp_community", "snmp_use_default_community", "wmi_username", "wmi_password", "wmi_domain"],
     "keywords": ["seed", "discovery", "snmp", "wmi", "community", "username", "password", "domain"]},
    {"id": "engine-harvester", "title": "theHarvester", "page": "/settings", "perm": "settings.view",
     "keys": ["harvester_enabled", "harvester_default_sources", "harvester_limit_per_source",
              "harvester_timeout_seconds", "harvester_dns_lookup"],
     "keywords": ["harvester", "osint", "sources", "limit", "timeout", "dns"]},
    {"id": "engine-masscan", "title": "Masscan", "page": "/settings", "perm": "settings.view",
     "keys": ["masscan_enabled", "masscan_default_rate", "masscan_timeout_seconds"],
     "keywords": ["masscan", "port scanner", "rate", "timeout"]},
    {"id": "engine-amass", "title": "Amass", "page": "/settings", "perm": "settings.view",
     "keys": ["amass_enabled", "amass_timeout_minutes", "amass_passive", "amass_brute", "amass_active"],
     "keywords": ["amass", "subdomain", "enumeration", "passive", "brute", "active"]},
    {"id": "engine-whatweb", "title": "WhatWeb", "page": "/settings", "perm": "settings.view",
     "keys": ["whatweb_enabled", "whatweb_aggression"],
     "keywords": ["whatweb", "web", "fingerprinting", "fingerprint", "aggression"]},
    {"id": "engine-nikto", "title": "Nikto", "page": "/settings", "perm": "settings.view",
     "keys": ["nikto_enabled", "nikto_tuning", "nikto_timeout_seconds"],
     "keywords": ["nikto", "web", "vulnerability", "scanner", "tuning", "timeout"]},
    {"id": "engine-gobuster", "title": "Gobuster", "page": "/settings", "perm": "settings.view",
     "keys": ["gobuster_enabled", "gobuster_threads", "gobuster_wordlist"],
     "keywords": ["gobuster", "content", "discovery", "directory", "threads", "wordlist"]},
    {"id": "engine-ffuf", "title": "ffuf", "page": "/settings", "perm": "settings.view",
     "keys": ["ffuf_enabled", "ffuf_threads", "ffuf_auto_calibrate", "ffuf_match_codes", "ffuf_wordlist"],
     "keywords": ["ffuf", "fuzzing", "fuzz", "threads", "calibrate", "match codes", "wordlist"]},
    {"id": "engine-snmp", "title": "SNMP", "page": "/settings", "perm": "settings.view",
     "keys": ["snmp_enabled", "snmp_version", "snmp_timeout_seconds", "snmp_retries", "snmp_communities"],
     "keywords": ["snmp", "snmpwalk", "onesixtyone", "version", "timeout", "retries", "communities"]},
    {"id": "engine-zmap", "title": "ZMap", "page": "/settings", "perm": "settings.view",
     "keys": ["zmap_enabled", "zmap_default_rate", "zmap_timeout_seconds", "zmap_max_runtime_seconds", "zmap_cooldown_seconds"],
     "keywords": ["zmap", "port scanner", "rate", "timeout", "runtime", "cooldown"]},
    {"id": "engine-prowler", "title": "Prowler", "page": "/settings", "perm": "settings.view",
     "keys": ["prowler_enabled", "prowler_default_severity", "prowler_providers", "prowler_timeout_seconds"],
     "keywords": ["prowler", "cloud", "security", "aws", "azure", "gcp", "providers", "severity"]},
    {"id": "engine-massdns", "title": "massdns", "page": "/settings", "perm": "settings.view",
     "keys": ["massdns_enabled", "massdns_resolvers", "massdns_custom_resolvers", "massdns_record_types",
              "massdns_retries", "massdns_timeout_seconds"],
     "keywords": ["massdns", "dns", "bulk", "resolution", "resolvers", "record types", "retries"]},
    {"id": "engine-subfinder", "title": "subfinder", "page": "/settings", "perm": "settings.view",
     "keys": ["subfinder_enabled", "subfinder_all", "subfinder_recursive", "subfinder_sources", "subfinder_timeout_seconds"],
     "keywords": ["subfinder", "subdomain", "discovery", "passive", "recursive", "sources"]},
    {"id": "engine-credentials", "title": "Engine credentials", "page": "/settings", "perm": "settings.view",
     "keys": [],
     "keywords": ["credentials", "cloud", "aws", "azure", "gcp", "keys", "secrets", "api"]},
    {"id": "radius", "title": "RADIUS authentication", "page": "/settings", "perm": "settings.view",
     "keys": ["radius_enabled", "radius_host", "radius_port", "radius_secret", "radius_timeout",
              "radius_retries", "radius_role_map"],
     "keywords": ["radius", "login", "authentication", "roles", "host", "secret"]},
    {"id": "email", "title": "Email / SMTP", "page": "/settings", "perm": "settings.view",
     "keys": ["smtp_provider", "smtp_host", "smtp_port", "smtp_use_tls", "smtp_user", "smtp_password", "smtp_from"],
     "keywords": ["email", "mail", "smtp", "yahoo", "password", "provider", "host", "port", "tls"]},
    {"id": "notifications", "title": "Notifications — system", "page": "/settings", "perm": "settings.view",
     "keys": ["telegram_bot_token"],
     "keywords": ["notifications", "telegram", "bot", "token", "alerts"]},
    {"id": "netbox", "title": "NetBox — system default", "page": "/settings", "perm": "settings.view",
     "keys": ["netbox_url", "netbox_token", "netbox_lookup_enabled"],
     "keywords": ["netbox", "ipam", "lookup", "url", "token"]},
    {"id": "syslog", "title": "Syslog / SIEM", "page": "/settings", "perm": "settings.view",
     "keys": ["syslog_enabled", "syslog_hostname", "syslog_pen", "syslog_max_queued"],
     "keywords": ["syslog", "siem", "logs", "destination", "hostname", "pen", "queue"]},
    {"id": "totp", "title": "Two-factor authentication (roles)", "page": "/settings", "perm": "settings.view",
     "keys": ["totp_required_roles"],
     "keywords": ["two-factor", "2fa", "authenticator", "roles", "totp"]},
    {"id": "arp-sources", "title": "ARP sources", "page": "/settings", "perm": "settings.view",
     "keys": [],
     "keywords": ["arp", "opnsense", "router", "mac", "sources", "sync"]},
    {"id": "purge", "title": "Data retention — purge", "page": "/settings", "perm": "settings.view",
     "keys": ["arp_runs_keep_last"],
     "keywords": ["arp", "retention", "runs", "sync", "keep", "purge", "data retention"]},
    # My Settings cards (frontend/src/pages/MySettings.tsx) — the
    # user's own settings, gated by dashboard.view, not settings.view.
    {"id": "dashboard", "title": "Dashboard", "page": "/my-settings", "perm": "dashboard.view",
     "keys": [],
     "keywords": ["dashboard", "widgets", "layout", "reset", "empty"]},
    {"id": "notifications", "title": "Notifications", "page": "/my-settings", "perm": "dashboard.view",
     "keys": [],
     "keywords": ["notifications", "alerts", "events"]},
    {"id": "telegram", "title": "Telegram", "page": "/my-settings", "perm": "dashboard.view",
     "keys": [],
     "keywords": ["telegram", "chat", "bot"]},
    {"id": "reports", "title": "Reports", "page": "/my-settings", "perm": "dashboard.view",
     "keys": [],
     "keywords": ["reports", "scheduled", "email", "tier", "detail"]},
    {"id": "integrations", "title": "Integrations — NetBox", "page": "/my-settings", "perm": "dashboard.view",
     "keys": [],
     "keywords": ["integrations", "netbox", "ipam"]},
]

# Report type slug -> the label the Reports page shows (brief §4.2
# subtitle: "Scan summary · PDF · 30 Nov 2026").
REPORT_TYPE_LABELS = {
    "inventory": "Inventory",
    "scan": "Scan results",
    "scan_summary": "Scan results",
    "vulnerability": "Vulnerability report",
    "executive": "Executive summary",
    "port-changes": "Port changes",
    "arp-inventory": "ARP inventory",
    "arp-changes": "ARP changes",
    "arp-conflicts": "ARP conflicts",
    "arp-sources": "ARP sources",
}


def _fmt_date(value) -> str:
    """en-GB date with no time, as the report titles already use."""
    if value is None:
        return ""
    try:
        return value.strftime("%d %b %Y")
    except Exception:
        return str(value)


def _engine_enabled_map(db: Session) -> dict[str, bool]:
    """{slug: enabled} from the settings table, mirroring
    GET /engines (a missing row means the engine is off)."""
    rows = {r.key: r.value for r in db.query(Setting).all()}
    return {slug: str(rows.get(f"{slug}_enabled", "false")).lower() == "true"
            for slug in ("prowler", "massdns", "subfinder")}


def _page_visible(entry: dict, perms: set[str], is_superadmin: bool,
                  engine_enabled: dict[str, bool]) -> bool:
    """The same rule as Layout.tsx isVisible(): permission first,
    then engine-off hiding for hideWhenOff entries. A page is also
    visible when the user is a superadmin and the entry is adminOnly
    (the frontend shows it for isAdmin even without the perm)."""
    slug = entry.get("hide_when_off")
    if slug and not engine_enabled.get(slug, False):
        return False
    if entry["perm"] in perms:
        return True
    return bool(entry.get("admin_only")) and is_superadmin


def search_pages(query: str, perms: set[str], is_superadmin: bool,
                 engine_enabled: dict[str, bool]) -> list[dict]:
    """Substring match on page label and group name, case-insensitive.
    Uncapped — the registry is ~41 entries and the dropdown scrolls."""
    q = query.lower()
    out = []
    for entry in PAGE_REGISTRY:
        if not _page_visible(entry, perms, is_superadmin, engine_enabled):
            continue
        if q in entry["label"].lower() or q in entry["group"].lower():
            out.append({"title": entry["label"], "subtitle": entry["group"],
                        "to": entry["to"]})
    return out


def search_settings(query: str, perms: set[str]) -> list[dict]:
    """Substring match on section title, backend key names and
    keywords, case-insensitive. Never reads a setting value."""
    q = query.lower()
    out = []
    for entry in SETTINGS_REGISTRY:
        if entry["perm"] not in perms:
            continue
        haystacks = [entry["title"].lower()]
        haystacks += [k.lower() for k in entry["keys"]]
        haystacks += [k.lower() for k in entry["keywords"]]
        if any(q in h for h in haystacks):
            subtitle_key = entry["keys"][0] if entry["keys"] else entry["title"]
            page_label = "System settings" if entry["page"] == "/settings" else "My settings"
            out.append({"title": entry["title"],
                        "subtitle": f"{page_label} · {subtitle_key}",
                        "to": entry["page"], "anchor": entry["id"]})
    return out


def _device_result(device: Device) -> dict:
    title = device.hostname or device.ip
    parts: list[str] = []
    if device.hostname:
        parts.append(device.ip)
    if device.mac_vendor:
        parts.append(device.mac_vendor)
    if not device.hostname and device.mac_address:
        parts.append(device.mac_address)
    return {"title": title, "subtitle": " · ".join(parts),
            "to": f"/devices/{device.id}"}


def search_devices(db: Session, query: str) -> tuple[int, list[dict]]:
    """IP / hostname / MAC / vendor. Case-insensitive on hostname,
    MAC and vendor (ilike); IP keeps the list endpoint's like —
    see devices.py _apply_filters, whose case-sensitive like the
    global search deliberately does NOT change."""
    like = f"%{query}%"
    q = (db.query(Device)
         .filter(Device.archived == False)  # noqa: E712 — SQLAlchemy boolean filter
         .filter(or_(Device.ip.like(like),
                     Device.hostname.ilike(like),
                     Device.mac_address.ilike(like),
                     Device.mac_vendor.ilike(like)))
         .order_by(Device.last_seen.desc()))
    total = q.count()
    rows = q.limit(PER_KIND_LIMIT).all()
    return total, [_device_result(d) for d in rows]


def _scan_title(scan: Scan) -> str:
    targets = scan.targets or []
    if isinstance(targets, str):
        targets = [targets]
    if not targets:
        return scan.scan_type or "Scan"
    first = str(targets[0])
    return first if len(targets) == 1 else f"{first} +{len(targets) - 1} more"


def _scan_result(scan: Scan) -> dict:
    status = scan.status.value if hasattr(scan.status, "value") else str(scan.status)
    date = _fmt_date(getattr(scan, "created_at", None))
    subtitle = f"{scan.scan_type} · {status.title()}"
    if date:
        subtitle += f" · {date}"
    return {"title": _scan_title(scan), "subtitle": subtitle,
            "to": f"/scans/{scan.id}"}


def search_scans(db: Session, query: str) -> tuple[int, list[dict]]:
    """Same predicates as GET /scans ?search= (targets JSON cast to
    text, status, scan_type — all ilike)."""
    like = f"%{query}%"
    q = (db.query(Scan)
         .filter(Scan.archived == False)  # noqa: E712
         .filter(or_(cast(Scan.targets, SAString).ilike(like),
                     cast(Scan.status, SAString).ilike(like),
                     Scan.scan_type.ilike(like)))
         .order_by(Scan.created_at.desc()))
    total = q.count()
    rows = q.limit(PER_KIND_LIMIT).all()
    return total, [_scan_result(s) for s in rows]


def _finding_cve(finding: VulnerabilityFinding) -> str | None:
    for text in (finding.reference or "", finding.description or ""):
        m = _CVE_IN_TEXT_RE.search(text)
        if m:
            return m.group(0).upper()
    return None


def _finding_result(finding: VulnerabilityFinding, query: str) -> dict:
    cve = _finding_cve(finding)
    severity = str(finding.severity or "").title()
    parts = ([cve] if cve else []) + [finding.host, severity]
    subtitle = " · ".join(p for p in parts if p)
    # When the query itself was a CVE, the ?cve= filter is the more
    # precise landing page (brief §4.4).
    if _CVE_RE.match(query.strip()) and cve and cve.lower() == query.strip().lower():
        to = f"/vulnerabilities?cve={quote(cve)}"
    else:
        to = f"/vulnerabilities?search={quote(finding.template_id)}"
    return {"title": finding.name, "subtitle": subtitle, "to": to}


def search_findings(db: Session, query: str) -> tuple[int, list[dict]]:
    """Same predicates as GET /findings ?search= (template id, name,
    host, matched URL — ilike) plus the CVE branch: a CVE-shaped
    query also matches the reference/description cve path."""
    like = f"%{query}%"
    conditions = [VulnerabilityFinding.template_id.ilike(like),
                  VulnerabilityFinding.name.ilike(like),
                  VulnerabilityFinding.host.ilike(like),
                  VulnerabilityFinding.matched_at.ilike(like)]
    if _CVE_RE.match(query.strip()):
        cve_like = f"%{query.strip().upper()}%"
        conditions.append(or_(
            func.coalesce(VulnerabilityFinding.reference, "").ilike(cve_like),
            func.coalesce(VulnerabilityFinding.description, "").ilike(cve_like)))
    q = (db.query(VulnerabilityFinding)
         .filter(VulnerabilityFinding.archived == False)  # noqa: E712
         .filter(or_(*conditions))
         .order_by(VulnerabilityFinding.created_at.desc()))
    total = q.count()
    rows = q.limit(PER_KIND_LIMIT).all()
    return total, [_finding_result(r, query) for r in rows]


def _report_result(report: Report) -> dict:
    label = REPORT_TYPE_LABELS.get(report.report_type, report.report_type)
    date = _fmt_date(getattr(report, "created_at", None))
    subtitle = f"{label} · {str(report.format or '').upper()}"
    if date:
        subtitle += f" · {date}"
    return {"title": report.title, "subtitle": subtitle,
            "to": f"/reports?search={quote(report.title)}"}


def search_reports(db: Session, query: str) -> tuple[int, list[dict]]:
    """Title or report type (ilike) — the same filter the new
    ?search= on GET /reports applies."""
    like = f"%{query}%"
    q = (db.query(Report)
         .filter(Report.archived == False)  # noqa: E712
         .filter(or_(Report.title.ilike(like),
                     Report.report_type.ilike(like)))
         .order_by(Report.created_at.desc()))
    total = q.count()
    rows = q.limit(PER_KIND_LIMIT).all()
    return total, [_report_result(r) for r in rows]


# show_all targets (brief §4.2): the list page with the query applied.
_SHOW_ALL_TO = {
    "device": "/inventory?search={q}",
    "scan": "/history?search={q}",
    "finding": "/vulnerabilities?search={q}",
    "report": "/reports?search={q}",
}
_SHOW_ALL_LABEL = {
    "device": "devices",
    "scan": "scans",
    "finding": "findings",
    "report": "reports",
}


def run_search(db: Session, perms: set[str], is_superadmin: bool,
               query: str) -> dict:
    """One response with all six groups, in the fixed order. A group
    with no matches is absent; a group the user has no permission
    for is absent too (never shown empty — the user must not learn
    what exists behind a permission they lack)."""
    groups: list[dict] = []

    pages = search_pages(query, perms, is_superadmin,
                         _engine_enabled_map(db))
    if pages:
        groups.append({"kind": "page", "label": "Pages", "total": len(pages),
                       "results": pages})

    settings = search_settings(query, perms)
    if settings:
        groups.append({"kind": "setting", "label": "Settings",
                       "total": len(settings), "results": settings})

    data_kinds = [
        ("device", "Devices", "inventory.view", search_devices),
        ("scan", "Scans", "scans.view", search_scans),
        ("finding", "Findings", "findings.view", search_findings),
        ("report", "Reports", "reports.view", search_reports),
    ]
    encoded_q = quote(query)
    for kind, label, perm, fn in data_kinds:
        if perm not in perms:
            continue
        total, results = fn(db, query)
        if total == 0:
            continue
        group: dict = {"kind": kind, "label": label, "total": total,
                       "results": results}
        if total > PER_KIND_LIMIT:
            group["show_all"] = {
                "label": f"Show all {total} {_SHOW_ALL_LABEL[kind]}",
                "to": _SHOW_ALL_TO[kind].format(q=encoded_q)}
        groups.append(group)

    return {"query": query, "groups": groups}

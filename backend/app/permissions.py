"""Customisable roles (RBAC) — the permission catalogue, the four
built-in roles, and the FastAPI dependencies that enforce them.

Design notes (see also backend/app/models.py Role):
- Role names and permissions are plain strings — NEVER a Postgres ENUM
  (the 0002 enum-label trap: SQLAlchemy Enum stores member NAMES, so
  adding values 500s inserts).
- Permissions are resolved from the DATABASE on every request
  (require_permission re-reads the caller's Role row and refreshes it),
  never from the JWT — the token carries only the username, so a role
  change applies to the very next request without re-login.
- The catalogue below is the fixed contract the frontend builds
  against (34 keys), PLUS two keys adopted from the WS-C API-keys work
  (auth.py KNOWN_PERMISSIONS): reports.schedule and integrations.manage.
  No contract key preserves the old ADMIN + NETWORK_ADMIN access level
  for scheduled reports / webhooks management, so they are adopted here
  as senior-level permissions (senior, manager and superadmin hold
  them); the frontend fallback catalogue should gain them too.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from .database import get_db
from .models import Role, User

# Old role names -> new role names (Alembic 000X migration mapping).
# Used by the Users API (legacy `role` field), RADIUS, and settings
# validation. The only place old role names may still appear in app code.
LEGACY_ROLE_MAP = {
    "admin": "superadmin",
    "network_admin": "senior",
    "readonly": "junior",
}

# Permission catalogue: ordered groups of {key, label, description}.
# Labels are the fixed contract wording; descriptions are short
# explanations shown in the role editor.
PERMISSION_GROUPS = [
    {
        "group": "Dashboard & System",
        "permissions": [
            {"key": "dashboard.view", "label": "View the dashboard",
             "description": "See dashboard statistics and recent activity."},
            {"key": "dashboard.customise", "label": "Customise your own dashboard",
             "description": "Change your own dashboard layout (hide/show widgets, sizes, labels), your own default date range, and create, edit and delete your own custom widgets."},
            {"key": "system.view", "label": "View system health and status",
             "description": "See system health, disk, CPU and memory."},
            {"key": "audit.view", "label": "View the audit log",
             "description": "Read the audit log of who did what and when."},
        ],
    },
    {
        "group": "Scans",
        "permissions": [
            {"key": "scans.view", "label": "View scans and scan history",
             "description": "List scans and view scan details and output."},
            {"key": "scans.create", "label": "Start new scans",
             "description": "Create and start new network scans."},
            {"key": "scans.cancel", "label": "Cancel a running scan",
             "description": "Cancel a pending or running scan."},
            {"key": "scans.restart", "label": "Restart a finished scan",
             "description": "Re-run a finished, failed or cancelled scan."},
            {"key": "scans.archive", "label": "Archive scans",
             "description": "Archive (and restore) scans."},
            {"key": "scans.delete", "label": "Delete scans",
             "description": "Permanently delete scans."},
            {"key": "scans.purge", "label": "Purge old scans in bulk",
             "description": "Bulk-purge scans by age or status."},
        ],
    },
    {
        "group": "Inventory",
        "permissions": [
            {"key": "inventory.view", "label": "View devices, ports and services",
             "description": "Browse the device inventory, ports and services."},
            {"key": "inventory.customise", "label": "Customise your own Inventory columns",
             "description": "Change your own Inventory columns (show/hide, reorder, reset) — your own view only."},
            {"key": "inventory.edit", "label": "Edit device notes and tags",
             "description": "Change a device's notes and tags."},
            {"key": "inventory.rescan", "label": "Rescan a device",
             "description": "Re-scan a single device from the inventory."},
            {"key": "inventory.archive", "label": "Archive devices",
             "description": "Archive (and restore) devices."},
            {"key": "inventory.delete", "label": "Delete devices",
             "description": "Permanently delete devices."},
        ],
    },
    {
        "group": "Vulnerabilities & pen testing",
        "permissions": [
            {"key": "findings.view", "label": "View vulnerability findings",
             "description": "Browse vulnerability findings from all tools."},
            {"key": "vuln.run", "label": "Run vulnerability scans (Nuclei and Nmap scripts)",
             "description": "Run Nuclei / NSE vulnerability scan stages."},
            {"key": "pentest.zap", "label": "Run web pen tests (OWASP ZAP)",
             "description": "Run OWASP ZAP web scans as part of a scan."},
            {"key": "pentest.metasploit.check", "label": "Run Metasploit safe checks",
             "description": "Run Metasploit check-only (auxiliary) modules."},
            {"key": "pentest.metasploit.prove", "label": "Run Metasploit prove-it tests",
             "description": "Run Metasploit prove-it exploits (non-destructive, needs confirmation)."},
            {"key": "pentest.metasploit.full", "label": "Run full Metasploit exploitation",
             "description": "Run full Metasploit exploitation (needs confirmation)."},
        ],
    },
    {
        "group": "Reports",
        "permissions": [
            {"key": "reports.view", "label": "View reports",
             "description": "List reports and download generated files."},
            {"key": "reports.generate", "label": "Generate reports (PDF and CSV)",
             "description": "Generate new PDF / CSV reports."},
            {"key": "reports.archive", "label": "Archive reports",
             "description": "Archive (and restore) reports."},
            {"key": "reports.delete", "label": "Delete reports",
             "description": "Permanently delete reports."},
            {"key": "reports.schedule", "label": "Schedule recurring reports",
             "description": "Create and manage scheduled emailed reports."},
        ],
    },
    {
        "group": "Integrations",
        "permissions": [
            {"key": "integrations.manage", "label": "Manage integrations (webhooks)",
             "description": "Create and manage webhooks and other integrations."},
        ],
    },
    {
        "group": "Schedules & profiles",
        "permissions": [
            {"key": "schedules.manage", "label": "Manage scheduled scans",
             "description": "Create, edit, delete and run scheduled scans."},
            {"key": "profiles.manage", "label": "Manage scan profiles",
             "description": "Create, edit and delete scan profiles."},
        ],
    },
    {
        "group": "Notifications",
        "permissions": [
            {"key": "notifications.manage", "label": "Manage notification settings",
             "description": "Manage notification settings and send test notifications."},
        ],
    },
    # 1.12.0 syslog / SIEM streaming: view for all roles incl.
    # junior; manage at senior (mirrors integrations.manage for
    # webhooks). Migration 0032 backfills existing roles.
    {
        "group": "SIEM / syslog",
        "permissions": [
            {"key": "syslog.view", "label": "View syslog destinations and delivery status",
             "description": "List syslog destinations and view delivery status and history."},
            {"key": "syslog.manage", "label": "Manage syslog destinations (create, edit, delete, test)",
             "description": "Create, edit, delete and test syslog destinations."},
        ],
    },
    {
        "group": "Settings",
        "permissions": [
            {"key": "settings.view", "label": "View settings",
             "description": "Read application settings (secrets stay masked)."},
            {"key": "settings.edit", "label": "Change settings (including RADIUS and email)",
             "description": "Change application settings, including RADIUS and email."},
        ],
    },
    {
        "group": "Users & roles",
        "permissions": [
            {"key": "users.view", "label": "View users",
             "description": "List users and view user details."},
            {"key": "users.manage", "label": "Manage users (create, edit, delete)",
             "description": "Create, edit, delete users and change their roles."},
            {"key": "roles.manage", "label": "Manage roles and permissions",
             "description": "Create, edit and delete roles and their permissions."},
            {"key": "profile.edit", "label": "Edit your own profile",
             "description": "Change your own display name, username, email and avatar."},
            {"key": "purge.run", "label": "Purge data in bulk (admin action)",
             "description": "Bulk-purge devices, reports, findings and audit logs."},
        ],
    },
    # 1.10.0 engines (backend/app/engines.py): uniform 7 keys per
    # engine — view for all roles incl. junior; run/cancel/import/
    # export/archive/delete at senior; superadmin gets all via
    # ALL_PERMISSIONS. Migration 0027 backfills existing roles.
    {
        "group": "OSINT — theHarvester",
        "permissions": [
            {"key": "harvester.view", "label": "View harvester runs and results",
             "description": "List theHarvester runs and view OSINT results."},
            {"key": "harvester.run", "label": "Run theHarvester scans",
             "description": "Run theHarvester OSINT scans and add results to inventory."},
            {"key": "harvester.cancel", "label": "Cancel a running harvester run",
             "description": "Cancel a pending or running harvester run."},
            {"key": "harvester.import", "label": "Import harvester result files",
             "description": "Import theHarvester .json/.jsonl/.xml output files."},
            {"key": "harvester.export", "label": "Export harvester run results",
             "description": "Export a harvester run as CSV or JSON."},
            {"key": "harvester.archive", "label": "Archive harvester runs",
             "description": "Archive (and restore) harvester runs."},
            {"key": "harvester.delete", "label": "Delete harvester runs",
             "description": "Permanently delete harvester runs."},
        ],
    },
    {
        "group": "OSINT — Amass",
        "permissions": [
            {"key": "amass.view", "label": "View Amass runs and subdomains",
             "description": "List Amass runs and view discovered subdomains."},
            {"key": "amass.run", "label": "Run Amass scans",
             "description": "Run Amass subdomain enumeration."},
            {"key": "amass.cancel", "label": "Cancel a running Amass run",
             "description": "Cancel a pending or running Amass run."},
            {"key": "amass.import", "label": "Import Amass result files",
             "description": "Import Amass .txt output files."},
            {"key": "amass.export", "label": "Export Amass run results",
             "description": "Export an Amass run as CSV or JSON."},
            {"key": "amass.archive", "label": "Archive Amass runs",
             "description": "Archive (and restore) Amass runs."},
            {"key": "amass.delete", "label": "Delete Amass runs",
             "description": "Permanently delete Amass runs."},
        ],
    },
    {
        "group": "Web — WhatWeb",
        "permissions": [
            {"key": "whatweb.view", "label": "View WhatWeb runs and technologies",
             "description": "List WhatWeb runs and view detected technologies."},
            {"key": "whatweb.run", "label": "Run WhatWeb scans",
             "description": "Run WhatWeb web fingerprinting."},
            {"key": "whatweb.cancel", "label": "Cancel a running WhatWeb run",
             "description": "Cancel a pending or running WhatWeb run."},
            {"key": "whatweb.import", "label": "Import WhatWeb result files",
             "description": "Import WhatWeb --log-json files."},
            {"key": "whatweb.export", "label": "Export WhatWeb run results",
             "description": "Export a WhatWeb run as CSV or JSON."},
            {"key": "whatweb.archive", "label": "Archive WhatWeb runs",
             "description": "Archive (and restore) WhatWeb runs."},
            {"key": "whatweb.delete", "label": "Delete WhatWeb runs",
             "description": "Permanently delete WhatWeb runs."},
        ],
    },
    {
        "group": "Web — Nikto",
        "permissions": [
            {"key": "nikto.view", "label": "View Nikto runs and findings",
             "description": "List Nikto runs and view findings."},
            {"key": "nikto.run", "label": "Run Nikto scans",
             "description": "Run Nikto web vulnerability scans."},
            {"key": "nikto.cancel", "label": "Cancel a running Nikto run",
             "description": "Cancel a pending or running Nikto run."},
            {"key": "nikto.import", "label": "Import Nikto result files",
             "description": "Import Nikto -Format xml files."},
            {"key": "nikto.export", "label": "Export Nikto run results",
             "description": "Export a Nikto run as CSV or JSON."},
            {"key": "nikto.archive", "label": "Archive Nikto runs",
             "description": "Archive (and restore) Nikto runs."},
            {"key": "nikto.delete", "label": "Delete Nikto runs",
             "description": "Permanently delete Nikto runs."},
        ],
    },
    {
        "group": "Content discovery — Gobuster",
        "permissions": [
            {"key": "gobuster.view", "label": "View Gobuster runs and paths",
             "description": "List Gobuster runs and view discovered paths."},
            {"key": "gobuster.run", "label": "Run Gobuster scans",
             "description": "Run Gobuster content discovery."},
            {"key": "gobuster.cancel", "label": "Cancel a running Gobuster run",
             "description": "Cancel a pending or running Gobuster run."},
            {"key": "gobuster.import", "label": "Import Gobuster result files",
             "description": "Import Gobuster -o text files."},
            {"key": "gobuster.export", "label": "Export Gobuster run results",
             "description": "Export a Gobuster run as CSV or JSON."},
            {"key": "gobuster.archive", "label": "Archive Gobuster runs",
             "description": "Archive (and restore) Gobuster runs."},
            {"key": "gobuster.delete", "label": "Delete Gobuster runs",
             "description": "Permanently delete Gobuster runs."},
        ],
    },
    {
        "group": "Fuzzing — ffuf",
        "permissions": [
            {"key": "ffuf.view", "label": "View ffuf runs and results",
             "description": "List ffuf runs and view fuzzing results."},
            {"key": "ffuf.run", "label": "Run ffuf scans",
             "description": "Run ffuf fuzzing."},
            {"key": "ffuf.cancel", "label": "Cancel a running ffuf run",
             "description": "Cancel a pending or running ffuf run."},
            {"key": "ffuf.import", "label": "Import ffuf result files",
             "description": "Import ffuf -of json files."},
            {"key": "ffuf.export", "label": "Export ffuf run results",
             "description": "Export an ffuf run as CSV or JSON."},
            {"key": "ffuf.archive", "label": "Archive ffuf runs",
             "description": "Archive (and restore) ffuf runs."},
            {"key": "ffuf.delete", "label": "Delete ffuf runs",
             "description": "Permanently delete ffuf runs."},
        ],
    },
    {
        "group": "SNMP",
        "permissions": [
            {"key": "snmp.view", "label": "View SNMP runs and results",
             "description": "List SNMP runs and view discovered details."},
            {"key": "snmp.run", "label": "Run SNMP scans",
             "description": "Run SNMP (snmpwalk + onesixtyone) scans."},
            {"key": "snmp.cancel", "label": "Cancel a running SNMP run",
             "description": "Cancel a pending or running SNMP run."},
            {"key": "snmp.import", "label": "Import SNMP result files",
             "description": "Import onesixtyone / snmpwalk text output."},
            {"key": "snmp.export", "label": "Export SNMP run results",
             "description": "Export an SNMP run as CSV or JSON."},
            {"key": "snmp.archive", "label": "Archive SNMP runs",
             "description": "Archive (and restore) SNMP runs."},
            {"key": "snmp.delete", "label": "Delete SNMP runs",
             "description": "Permanently delete SNMP runs."},
        ],
    },
    {
        "group": "Fast port scanning — Masscan",
        "permissions": [
            {"key": "masscan.view", "label": "View masscan runs and results",
             "description": "List masscan runs and view found ports."},
            {"key": "masscan.run", "label": "Run masscan scans",
             "description": "Run masscan fast port scans."},
            {"key": "masscan.cancel", "label": "Cancel a running masscan run",
             "description": "Cancel a pending or running masscan run."},
            {"key": "masscan.import", "label": "Import masscan result files",
             "description": "Import masscan -oJ / -oX files."},
            {"key": "masscan.export", "label": "Export masscan run results",
             "description": "Export a masscan run as CSV or JSON."},
            {"key": "masscan.archive", "label": "Archive masscan runs",
             "description": "Archive (and restore) masscan runs."},
            {"key": "masscan.delete", "label": "Delete masscan runs",
             "description": "Permanently delete masscan runs."},
        ],
    },
    {
        "group": "Fast port scanning — ZMap",
        "permissions": [
            {"key": "zmap.view", "label": "View ZMap runs and results",
             "description": "List ZMap runs and view found ports."},
            {"key": "zmap.run", "label": "Run ZMap scans",
             "description": "Run ZMap fast port scans."},
            {"key": "zmap.cancel", "label": "Cancel a running ZMap run",
             "description": "Cancel a pending or running ZMap run."},
            {"key": "zmap.import", "label": "Import ZMap result files",
             "description": "Import ZMap -O json files."},
            {"key": "zmap.export", "label": "Export ZMap run results",
             "description": "Export a ZMap run as CSV or JSON."},
            {"key": "zmap.archive", "label": "Archive ZMap runs",
             "description": "Archive (and restore) ZMap runs."},
            {"key": "zmap.delete", "label": "Delete ZMap runs",
             "description": "Permanently delete ZMap runs."},
        ],
    },
    # 1.14.0 engine pack (Prowler, massdns, subfinder): uniform 7
    # keys per engine — view for all roles incl. junior;
    # run/cancel/import/export/archive/delete at senior; superadmin
    # gets all via ALL_PERMISSIONS. Migration 0034 backfills
    # existing roles.
    {
        "group": "Cloud — Prowler",
        "permissions": [
            {"key": "prowler.view", "label": "View Prowler runs and findings",
             "description": "List Prowler runs and view cloud check findings."},
            {"key": "prowler.run", "label": "Run Prowler scans",
             "description": "Run Prowler read-only cloud security checks."},
            {"key": "prowler.cancel", "label": "Cancel a running Prowler run",
             "description": "Cancel a pending or running Prowler run."},
            {"key": "prowler.import", "label": "Import Prowler result files",
             "description": "Import Prowler JSON-OCSF output files."},
            {"key": "prowler.export", "label": "Export Prowler run results",
             "description": "Export a Prowler run as CSV or JSON."},
            {"key": "prowler.archive", "label": "Archive Prowler runs",
             "description": "Archive (and restore) Prowler runs."},
            {"key": "prowler.delete", "label": "Delete Prowler runs",
             "description": "Permanently delete Prowler runs."},
        ],
    },
    {
        "group": "DNS — massdns",
        "permissions": [
            {"key": "massdns.view", "label": "View massdns runs and answers",
             "description": "List massdns runs and view DNS answers."},
            {"key": "massdns.run", "label": "Run massdns resolutions",
             "description": "Run massdns bulk DNS resolution."},
            {"key": "massdns.cancel", "label": "Cancel a running massdns run",
             "description": "Cancel a pending or running massdns run."},
            {"key": "massdns.import", "label": "Import massdns result files",
             "description": "Import massdns NDJSON (-o J) or simple (-o S) output files."},
            {"key": "massdns.export", "label": "Export massdns run results",
             "description": "Export a massdns run as CSV or JSON."},
            {"key": "massdns.archive", "label": "Archive massdns runs",
             "description": "Archive (and restore) massdns runs."},
            {"key": "massdns.delete", "label": "Delete massdns runs",
             "description": "Permanently delete massdns runs."},
        ],
    },
    {
        "group": "OSINT — subfinder",
        "permissions": [
            {"key": "subfinder.view", "label": "View subfinder runs and subdomains",
             "description": "List subfinder runs and view discovered subdomains."},
            {"key": "subfinder.run", "label": "Run subfinder scans",
             "description": "Run subfinder passive subdomain enumeration."},
            {"key": "subfinder.cancel", "label": "Cancel a running subfinder run",
             "description": "Cancel a pending or running subfinder run."},
            {"key": "subfinder.import", "label": "Import subfinder result files",
             "description": "Import subfinder -oJ JSON or plain-list files."},
            {"key": "subfinder.export", "label": "Export subfinder run results",
             "description": "Export a subfinder run as CSV or JSON."},
            {"key": "subfinder.archive", "label": "Archive subfinder runs",
             "description": "Archive (and restore) subfinder runs."},
            {"key": "subfinder.delete", "label": "Delete subfinder runs",
             "description": "Permanently delete subfinder runs."},
        ],
    },
    # 1.10.7 ARP sync (MAC acquisition from router/firewall ARP
    # tables): view for all roles incl. junior; manage/sync at
    # senior. Migration 0031 backfills existing roles.
    {
        "group": "ARP sync",
        "permissions": [
            {"key": "arpsync.view", "label": "View ARP sources, sync runs and conflicts",
             "description": "List ARP sources and view sync runs and MAC conflicts."},
            {"key": "arpsync.manage", "label": "Add, edit, delete ARP sources and rotate credentials",
             "description": "Create, edit and delete ARP sources and rotate their credentials."},
            {"key": "arpsync.sync", "label": "Run \"Sync now\" and resolve MAC conflicts",
             "description": "Run a manual ARP sync and resolve MAC conflicts."},
        ],
    },
]

ALL_PERMISSIONS: list[str] = [
    p["key"] for g in PERMISSION_GROUPS for p in g["permissions"]
]

PERMISSION_LABELS: dict[str, str] = {
    p["key"]: p["label"] for g in PERMISSION_GROUPS for p in g["permissions"]
}

# Default permission sets for the four built-in roles. senior/manager
# are defined as junior/senior plus the listed extras, mirroring the
# contract; superadmin is every permission in the catalogue.
_JUNIOR = [
    "dashboard.view", "dashboard.customise", "profile.edit",
    "system.view", "scans.view", "scans.create",
    "scans.cancel", "findings.view", "reports.view", "reports.generate",
    "inventory.view",
    # 1.17.12 inventory columns: customise your own columns, all roles
    # incl. junior (mirrors dashboard.customise).
    "inventory.customise",
    # 1.10.0 engines: view for all roles incl. junior.
    "harvester.view", "masscan.view", "amass.view", "whatweb.view",
    "nikto.view", "gobuster.view", "ffuf.view", "snmp.view", "zmap.view",
    # 1.14.0 engine pack: view for all roles incl. junior.
    "prowler.view", "massdns.view", "subfinder.view",
    # 1.10.7 ARP sync: view for all roles incl. junior.
    "arpsync.view",
    # 1.12.0 syslog / SIEM: view for all roles incl. junior.
    "syslog.view",
]
_SENIOR_EXTRA = [
    "scans.restart", "scans.archive", "scans.delete", "inventory.edit",
    "inventory.rescan", "inventory.archive", "reports.archive", "vuln.run",
    "pentest.zap", "pentest.metasploit.check", "schedules.manage",
    "profiles.manage", "reports.schedule", "integrations.manage",
    # 1.10.0 engines: run/cancel/import/export/archive/delete at senior.
    "harvester.run", "harvester.cancel", "harvester.import",
    "harvester.export", "harvester.archive", "harvester.delete",
    "masscan.run", "masscan.cancel", "masscan.import",
    "masscan.export", "masscan.archive", "masscan.delete",
    "amass.run", "amass.cancel", "amass.import",
    "amass.export", "amass.archive", "amass.delete",
    "whatweb.run", "whatweb.cancel", "whatweb.import",
    "whatweb.export", "whatweb.archive", "whatweb.delete",
    "nikto.run", "nikto.cancel", "nikto.import",
    "nikto.export", "nikto.archive", "nikto.delete",
    "gobuster.run", "gobuster.cancel", "gobuster.import",
    "gobuster.export", "gobuster.archive", "gobuster.delete",
    "ffuf.run", "ffuf.cancel", "ffuf.import",
    "ffuf.export", "ffuf.archive", "ffuf.delete",
    "snmp.run", "snmp.cancel", "snmp.import",
    "snmp.export", "snmp.archive", "snmp.delete",
    "zmap.run", "zmap.cancel", "zmap.import",
    "zmap.export", "zmap.archive", "zmap.delete",
    # 1.14.0 engine pack: run/cancel/import/export/archive/delete at senior.
    "prowler.run", "prowler.cancel", "prowler.import",
    "prowler.export", "prowler.archive", "prowler.delete",
    "massdns.run", "massdns.cancel", "massdns.import",
    "massdns.export", "massdns.archive", "massdns.delete",
    "subfinder.run", "subfinder.cancel", "subfinder.import",
    "subfinder.export", "subfinder.archive", "subfinder.delete",
    # 1.10.7 ARP sync: manage/sync at senior.
    "arpsync.manage", "arpsync.sync",
    # 1.12.0 syslog / SIEM: manage at senior.
    "syslog.manage",
]
_MANAGER_EXTRA = [
    "reports.delete", "inventory.delete", "notifications.manage",
    "users.view", "users.manage", "purge.run", "scans.purge",
    "pentest.metasploit.prove", "pentest.metasploit.full", "settings.view",
]

BASE_ROLES: dict[str, dict] = {
    "junior": {
        "description": "Junior operator — view the dashboard and inventory, "
                       "run basic scans, view findings and generate reports.",
        "permissions": list(_JUNIOR),
    },
    "senior": {
        "description": "Senior operator — everything a junior can do, plus "
                       "managing scans, inventory, schedules, profiles and "
                       "vulnerability scans.",
        "permissions": list(_JUNIOR) + list(_SENIOR_EXTRA),
    },
    "manager": {
        "description": "Manager — everything a senior can do, plus user "
                       "management, purge actions and the advanced "
                       "Metasploit tiers.",
        "permissions": list(_JUNIOR) + list(_SENIOR_EXTRA) + list(_MANAGER_EXTRA),
    },
    "superadmin": {
        "description": "Super admin — every permission, including settings "
                       "and role management.",
        "permissions": list(ALL_PERMISSIONS),
    },
}

# Sanity: the default sets must only reference catalogue keys.
for _name, _spec in BASE_ROLES.items():
    _unknown = sorted(set(_spec["permissions"]) - set(ALL_PERMISSIONS))
    assert not _unknown, f"role {_name} references unknown permissions: {_unknown}"


def canonical_role_name(name: str | None) -> str | None:
    """Map a role name to its current (post-RBAC) name: legacy names are
    translated, current built-in names pass through unchanged. Returns
    None for anything else (callers decide the fallback)."""
    if not name:
        return None
    name = str(name).strip()
    if name in LEGACY_ROLE_MAP:
        return LEGACY_ROLE_MAP[name]
    if name in BASE_ROLES:
        return name
    return None


def user_permissions(user: User | None) -> list[str]:
    """The permission keys granted to a user via their current role
    (empty when the user has no role). Reads the loaded relationship;
    use require_permission / refresh_role_permissions for a guaranteed
    fresh DB read inside a request."""
    if user is None:
        return []
    role = getattr(user, "role", None)
    if role is None:
        return []
    return list(getattr(role, "permissions", None) or [])


def has_permission(user: User | None, key: str) -> bool:
    """True when the user's current role grants `key`."""
    return key in user_permissions(user)


def refresh_role_permissions(db: Session, user: User) -> list[str]:
    """Re-read the user's Role row from the DB (bypassing any cached
    relationship) and return its current permissions. This is what
    makes role changes apply immediately, without re-login."""
    if not getattr(user, "role_id", None):
        return []
    role = db.query(Role).filter(Role.id == user.role_id).first()
    if role is None:
        return []
    db.refresh(role)
    return list(role.permissions or [])


def require_permission(*keys: str, any_of: bool = False, scope: str | None = None):
    """FastAPI dependency: the caller must hold the given permission(s).

    All keys are required by default; pass any_of=True to accept any
    one of them. The 403 names the missing permission, e.g.
    "Requires permission 'scans.delete'". The Role row is re-read and
    refreshed from the DB on every request, so role edits apply
    immediately (the JWT carries only the username, never permissions).

    `scope` is for the WS-C API-key model only: when the caller
    authenticated with an API key, the key must additionally carry that
    scope (e.g. "reports.schedule" / "integrations.manage"). JWT
    callers are never scope-checked. Only the routers that used the
    old role-plus-scope helper pass a scope.
    """
    unknown = [k for k in keys if k not in ALL_PERMISSIONS]
    if unknown:
        raise ValueError(f"require_permission: unknown permission key(s): {unknown}")
    if not keys:
        raise ValueError("require_permission: at least one permission key is required")
    if scope is not None and scope not in ALL_PERMISSIONS:
        raise ValueError(f"require_permission: unknown scope: {scope!r}")

    # Local import: auth.py imports this module's catalogue at its top
    # level (KNOWN_PERMISSIONS), so importing get_current_user here
    # would be a cycle.
    from .auth import get_current_user

    def _dep(db: Session = Depends(get_db),
             user: User = Depends(get_current_user)) -> User:
        granted = set(refresh_role_permissions(db, user))
        missing = [k for k in keys if k not in granted]
        if any_of:
            if len(missing) == len(keys):
                detail = " or ".join(f"'{k}'" for k in keys)
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                    detail=f"Requires permission {detail}")
        elif missing:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"Requires permission '{missing[0]}'")
        scopes = getattr(user, "_api_key_scopes", None)
        if scopes is not None and scope is not None and scope not in scopes:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"API key lacks required scope: {scope}")
        return user

    return _dep


def require_any_permission(*keys: str):
    """FastAPI dependency: the caller must hold at least one of `keys`."""
    return require_permission(*keys, any_of=True)


def ensure_builtin_roles(db: Session) -> int:
    """Insert any missing built-in role (junior/senior/manager/
    superadmin) with its default permission set. Existing roles are
    never overwritten — an admin's edits to a built-in role survive a
    restart. Called from main.py startup (fresh-install create_all
    path) and defensively wherever a role is looked up by name.
    Returns the number of roles inserted."""
    inserted = 0
    for name, spec in BASE_ROLES.items():
        existing = db.query(Role).filter(Role.name == name).first()
        if existing is None:
            db.add(Role(name=name, description=spec["description"],
                        is_builtin=True, permissions=list(spec["permissions"])))
            inserted += 1
    if inserted:
        db.commit()
    return inserted


def get_role_by_name(db: Session, name: str) -> Role | None:
    """Look a role up by (current) name, seeding the built-ins first
    when the name is a built-in that is missing. Returns None when no
    such role exists (e.g. a deleted custom role)."""
    role = db.query(Role).filter(Role.name == name).first()
    if role is None and name in BASE_ROLES:
        ensure_builtin_roles(db)
        role = db.query(Role).filter(Role.name == name).first()
    return role

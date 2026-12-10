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
            # 1.28.0 authenticated deep scan (patch tracking): view
            # for all roles incl. junior — the data is the user's own
            # inventory plus public CVE data. Migration 0040 backfills
            # existing roles.
            {"key": "patch.view", "label": "View patch and update tracking",
             "description": "View patch status per device (versions judged against NVD advisories and distro trackers)."},
            {"key": "vuln.run", "label": "Run vulnerability scans (Nuclei and Nmap scripts)",
             "description": "Run Nuclei / NSE vulnerability scan stages."},
            # 1.33.1 Nuclei Full mode: manager + superadmin only.
            {"key": "vuln.nuclei.full", "label": "Run Full Nuclei scans",
             "description": "Run the Nuclei Full (disruptive) mode — all templates including DoS, brute-force and intrusive checks. Needs confirmation."},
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
    # 1.35.0 NetBox write-back: view junior, sync senior, resolve
    # manager, configure superadmin only (migration 0053 backfills).
    {
        "group": "NetBox write-back",
        "permissions": [
            {"key": "netbox.view", "label": "View NetBox write-back status, runs and unresolved queue",
             "description": "See write-back status, dry-run diffs, sync history and unresolved items."},
            {"key": "netbox.sync", "label": "Run NetBox write-back dry-runs and apply approved diffs",
             "description": "Run preflight/dry-run and apply an approved write-back diff to NetBox."},
            {"key": "netbox.resolve", "label": "Resolve NetBox write-back queue items",
             "description": "Map, ignore or otherwise resolve unresolved/conflicting write-back items."},
            {"key": "netbox.configure", "label": "Configure NetBox write-back",
             "description": "Change write-back mode, tag, defaults, mapping rules and the separate write token."},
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
    # 1.18.0 syslog ingest (inbound log collection — distinct from
    # 1.12.0 outbound syslog / SIEM streaming, which owns the
    # syslog.view / syslog.manage keys above). The slug is
    # syslog_ingest, never syslog. Migration 0036 backfills the
    # built-in roles (0027 pattern).
    {
        "group": "Syslog ingest",
        "permissions": [
            {"key": "syslog_ingest.view", "label": "View syslog sources, rollups, graphs, alerts, reviews",
             "description": "View syslog sources, rollups, graphs, alerts and review items."},
            {"key": "syslog_ingest.run", "label": "Run aggregate now / purge now / resolve top talkers",
             "description": "Run manual aggregation, purge and top-talker resolution."},
            {"key": "syslog_ingest.cancel", "label": "Cancel a running manual aggregation",
             "description": "Cancel a running manual syslog aggregation."},
            {"key": "syslog_ingest.import", "label": "Import a saved syslog file",
             "description": "Import a saved syslog file into rollups."},
            {"key": "syslog_ingest.export", "label": "Export rollups / alerts as CSV or JSON",
             "description": "Export syslog rollups and alerts as CSV or JSON."},
            {"key": "syslog_ingest.archive", "label": "Archive / acknowledge alerts and reviews",
             "description": "Acknowledge and archive syslog alerts and review items."},
            {"key": "syslog_ingest.delete", "label": "Delete rollups, alerts, reviews, sources",
             "description": "Delete syslog rollups, alerts, reviews and sources."},
            {"key": "syslog_ingest.manage", "label": "Manage syslog sources, thresholds and owned networks",
             "description": "Add, edit and delete syslog sources; change thresholds and owned networks."},
            {"key": "syslog_ingest.review", "label": "Decide review items (accept / dismiss)",
             "description": "Accept or dismiss syslog classification review items."},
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
    # 1.27.0 Deep Discovery (brief §8.1): uniform 7 keys per method —
    # view for all roles incl. junior; run/cancel/import/export/
    # archive at senior; delete is SUPERADMIN-ONLY (the brief's §8.1
    # table — not the standard senior-delete engine tier). Plus
    # firewall.rules (rule/NAT/VPN detail, senior+), the four
    # correlation keys, and discovery.credentials / discovery.polling.
    # Migration 0038 backfills existing roles.
    {
        "group": "Deep Discovery — Neighbours (CDP / LLDP)",
        "permissions": [
            {"key": "neighbours.view", "label": "View neighbour runs and results",
             "description": "List CDP/LLDP neighbour runs and view discovered neighbours."},
            {"key": "neighbours.run", "label": "Run neighbour discovery",
             "description": "Run CDP/LLDP neighbour discovery."},
            {"key": "neighbours.cancel", "label": "Cancel a running neighbour run",
             "description": "Cancel a pending or running neighbour run."},
            {"key": "neighbours.import", "label": "Import neighbour result files",
             "description": "Import neighbour result files."},
            {"key": "neighbours.export", "label": "Export neighbour run results",
             "description": "Export a neighbour run as CSV or JSON."},
            {"key": "neighbours.archive", "label": "Archive neighbour runs",
             "description": "Archive (and restore) neighbour runs."},
            {"key": "neighbours.delete", "label": "Delete neighbour runs",
             "description": "Permanently delete neighbour runs (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — WMI",
        "permissions": [
            {"key": "wmi.view", "label": "View WMI runs and inventory",
             "description": "List WMI runs and view Windows inventory."},
            {"key": "wmi.run", "label": "Run WMI inventory",
             "description": "Run WMI/WinRM Windows inventory."},
            {"key": "wmi.cancel", "label": "Cancel a running WMI run",
             "description": "Cancel a pending or running WMI run."},
            {"key": "wmi.import", "label": "Import WMI result files",
             "description": "Import WMI CSV result files."},
            {"key": "wmi.export", "label": "Export WMI run results",
             "description": "Export a WMI run as CSV or JSON."},
            {"key": "wmi.archive", "label": "Archive WMI runs",
             "description": "Archive (and restore) WMI runs."},
            {"key": "wmi.delete", "label": "Delete WMI runs",
             "description": "Permanently delete WMI runs (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — SSH (Linux inventory)",
        "permissions": [
            {"key": "ssh.view", "label": "View SSH runs and inventory",
             "description": "List SSH runs and view Linux inventory."},
            {"key": "ssh.run", "label": "Run SSH inventory",
             "description": "Run SSH Linux inventory."},
            {"key": "ssh.cancel", "label": "Cancel a running SSH run",
             "description": "Cancel a pending or running SSH run."},
            {"key": "ssh.import", "label": "Import SSH result files",
             "description": "Import SSH result files."},
            {"key": "ssh.export", "label": "Export SSH run results",
             "description": "Export an SSH run as CSV or JSON."},
            {"key": "ssh.archive", "label": "Archive SSH runs",
             "description": "Archive (and restore) SSH runs."},
            {"key": "ssh.delete", "label": "Delete SSH runs",
             "description": "Permanently delete SSH runs (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — LAN sweep",
        "permissions": [
            {"key": "sweep.view", "label": "View sweep runs and results",
             "description": "List LAN sweep runs and view alive hosts."},
            {"key": "sweep.run", "label": "Run LAN sweeps",
             "description": "Run ARP/ICMP/DNS/NetBIOS/DHCP sweeps."},
            {"key": "sweep.cancel", "label": "Cancel a running sweep",
             "description": "Cancel a pending or running sweep."},
            {"key": "sweep.import", "label": "Import sweep result files",
             "description": "Import sweep result files."},
            {"key": "sweep.export", "label": "Export sweep run results",
             "description": "Export a sweep run as CSV or JSON."},
            {"key": "sweep.archive", "label": "Archive sweep runs",
             "description": "Archive (and restore) sweep runs."},
            {"key": "sweep.delete", "label": "Delete sweep runs",
             "description": "Permanently delete sweep runs (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — mDNS / SSDP",
        "permissions": [
            {"key": "zeroconf.view", "label": "View mDNS/SSDP runs and services",
             "description": "List mDNS/SSDP runs and view advertised services."},
            {"key": "zeroconf.run", "label": "Run mDNS/SSDP listens",
             "description": "Run mDNS/Bonjour + SSDP/UPnP listens."},
            {"key": "zeroconf.cancel", "label": "Cancel a running mDNS/SSDP run",
             "description": "Cancel a pending or running mDNS/SSDP run."},
            {"key": "zeroconf.import", "label": "Import mDNS/SSDP result files",
             "description": "Import mDNS/SSDP result files."},
            {"key": "zeroconf.export", "label": "Export mDNS/SSDP run results",
             "description": "Export a mDNS/SSDP run as CSV or JSON."},
            {"key": "zeroconf.archive", "label": "Archive mDNS/SSDP runs",
             "description": "Archive (and restore) mDNS/SSDP runs."},
            {"key": "zeroconf.delete", "label": "Delete mDNS/SSDP runs",
             "description": "Permanently delete mDNS/SSDP runs (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — Banner",
        "permissions": [
            {"key": "banner.view", "label": "View banner runs and fingerprints",
             "description": "List banner runs and view SSH/HTTP fingerprints."},
            {"key": "banner.run", "label": "Run banner fingerprinting",
             "description": "Run SSH banner + host-key / HTTP banner fingerprinting."},
            {"key": "banner.cancel", "label": "Cancel a running banner run",
             "description": "Cancel a pending or running banner run."},
            {"key": "banner.import", "label": "Import banner result files",
             "description": "Import banner result files."},
            {"key": "banner.export", "label": "Export banner run results",
             "description": "Export a banner run as CSV or JSON."},
            {"key": "banner.archive", "label": "Archive banner runs",
             "description": "Archive (and restore) banner runs."},
            {"key": "banner.delete", "label": "Delete banner runs",
             "description": "Permanently delete banner runs (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — Firewall (OPNsense)",
        "permissions": [
            {"key": "firewall.view", "label": "View firewalls (existence, interfaces, up/down)",
             "description": "See that a firewall exists, its interfaces and up/down status. Rule contents need firewall.rules."},
            {"key": "firewall.rules", "label": "View firewall rules, NAT and VPN detail",
             "description": "View firewall rules, NAT, objects and VPN tunnels (senior/manager/superadmin only — junior never sees rule contents)."},
            {"key": "firewall.run", "label": "Run firewall discovery",
             "description": "Run read-only multi-vendor firewall discovery."},
            {"key": "firewall.cancel", "label": "Cancel a running firewall run",
             "description": "Cancel a pending or running firewall run."},
            {"key": "firewall.import", "label": "Import firewall result files",
             "description": "Import firewall result files."},
            {"key": "firewall.export", "label": "Export firewall run results",
             "description": "Export a firewall run as CSV or JSON."},
            {"key": "firewall.archive", "label": "Archive firewall runs",
             "description": "Archive (and restore) firewall runs."},
            {"key": "firewall.delete", "label": "Delete firewall runs",
             "description": "Permanently delete firewall runs (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — Flow listener",
        "permissions": [
            {"key": "flow.view", "label": "View flow sessions and records",
             "description": "List flow listener sessions and view flow records."},
            {"key": "flow.run", "label": "Start/stop the flow listener",
             "description": "Start and stop the NetFlow/sFlow/IPFIX listener."},
            {"key": "flow.cancel", "label": "Stop a running flow session",
             "description": "Stop a running flow listener session."},
            {"key": "flow.import", "label": "Import flow records",
             "description": "Import flow CSV records."},
            {"key": "flow.export", "label": "Export flow records",
             "description": "Export flow records as CSV or JSON."},
            {"key": "flow.archive", "label": "Archive flow sessions",
             "description": "Archive (and restore) flow sessions."},
            {"key": "flow.delete", "label": "Delete flow sessions",
             "description": "Permanently delete flow sessions (superadmin only)."},
        ],
    },
    {
        # 1.30.5 NetFlow traffic analysis (netflow-brief.md §6.1,
        # D10): two keys only. traffic.view is junior like every
        # other engine's .view key (flows show IPs and domains, and
        # junior already sees findings). traffic.manage is
        # superadmin-only — the brief leaves manager open pending
        # Mo's answer, and no answer has come, so it defaults to
        # the narrowest grant. The existing flow.* keys stay as
        # they are: flow.view/run/cancel/... own the UDP listener
        # (sessions, records, start/stop); traffic.* own the
        # rollups, the Traffic pages, collectors and retention.
        # The listener itself follows the single traffic_enabled
        # toggle (brief §6.2, migration 0046 copies flow_enabled
        # onto it) — the two key families gate different surfaces,
        # they do not duplicate each other.
        "group": "Traffic (NetFlow)",
        "permissions": [
            {"key": "traffic.view", "label": "View traffic (NetFlow) analysis",
             "description": "Traffic overview, Flow Explorer, Applications, Domains, per-host traffic and the Traffic report type."},
            {"key": "traffic.manage", "label": "Manage traffic collectors and retention",
             "description": "Add/remove collectors, rotate collector tokens, retention settings, raw-record purge and bulk delete (superadmin only)."},
        ],
    },
    {
        "group": "Deep Discovery — Correlation",
        "permissions": [
            {"key": "correlation.view", "label": "View the correlation review queue",
             "description": "List open correlation conflicts and see which device they are on."},
            {"key": "correlation.review", "label": "Resolve correlation conflicts",
             "description": "Accept new / keep old / dismiss a conflict (senior/manager/superadmin)."},
            {"key": "correlation.merge", "label": "Merge duplicate devices",
             "description": "Merge two device rows that are one device (manager/superadmin only)."},
            {"key": "correlation.export", "label": "Export correlation conflicts",
             "description": "Export the conflict queue as CSV or JSON."},
        ],
    },
    {
        "group": "Deep Discovery — Credentials & polling",
        "permissions": [
            {"key": "discovery.credentials", "label": "Manage discovery credentials",
             "description": "Create, edit, test and delete vault credentials for SNMP/WMI/SSH/firewall (senior/manager/superadmin — junior never sees the vault)."},
            {"key": "discovery.polling", "label": "Manage discovery polling",
             "description": "Manage discovery polling schedules (manager/superadmin)."},
        ],
    },
    {
        # 1.29.0 Config drift (config-drift-brief.md Rev. 4 point 3 /
        # Mo's Q12 answer): the per-engine pattern — the same 7 keys
        # every engine gets (view/run/cancel/import/export/archive/
        # delete) plus config.approve for baseline approval (manager+
        # only, brief §8.2). Total 201 -> 209. There is NO restore in
        # v1 (Mo's Q15 answer, 2026-12-04: read-only only) — approving
        # a baseline is a database-only action, not a device write.
        "group": "Config drift",
        "permissions": [
            {"key": "config_drift.view", "label": "View config drift findings and history",
             "description": "List drift findings, view config history, baselines and golden templates."},
            {"key": "config_drift.run", "label": "Run config collection",
             "description": "Run a manual config collection for one device."},
            {"key": "config_drift.cancel", "label": "Cancel a running config collection",
             "description": "Cancel a pending or running config collection run."},
            {"key": "config_drift.import", "label": "Import config drift results",
             "description": "Import config drift result files."},
            {"key": "config_drift.export", "label": "Export config drift results",
             "description": "Export config drift findings as CSV or JSON."},
            {"key": "config_drift.archive", "label": "Archive config drift findings",
             "description": "Archive (and restore) config drift findings."},
            {"key": "config_drift.delete", "label": "Delete config drift findings",
             "description": "Permanently delete config drift findings (superadmin only)."},
            {"key": "config.approve", "label": "Approve baselines and manage config credentials",
             "description": "Approve a drift change as the new baseline, dismiss a finding, edit a golden template, and manage config credentials (manager/superadmin only)."},
        ],
    },
    {
        # 1.30.0 audit G11: updates.manage lived only in the frontend
        # fallback catalogue + search registry — the Roles editor
        # (GET /roles/permissions reads this catalogue) could never
        # grant it, so /updates rested on ad-hoc adminOnly checks.
        # Superadmin-only (the nav's adminOnly gate said so).
        "group": "Updates",
        "permissions": [
            {"key": "updates.manage", "label": "Manage updates",
             "description": "Check for updates, upgrade, roll back and manage snapshots on the Updates page (superadmin only)."},
        ],
    },
    {
        # 1.30.11 Master Scan (brief §8.1): the 7-key engine pattern —
        # view for junior, run/cancel/restart/export/archive/delete
        # at senior. masterscan.view was catalogued-but-ungranted
        # since the 1.30.0 audit (G11); Master Scan has now landed,
        # so it is granted like every other engine's view key.
        "group": "Master Scan",
        "permissions": [
            {"key": "masterscan.view", "label": "View master scans and results",
             "description": "View master scans, their stages and their results."},
            {"key": "masterscan.run", "label": "Run master scans",
             "description": "Create and run master scans."},
            {"key": "masterscan.cancel", "label": "Cancel a running master scan",
             "description": "Cancel a running master scan (completed stages keep their results)."},
            {"key": "masterscan.restart", "label": "Re-run a finished master scan",
             "description": "Re-run a finished master scan from the same plan (a new run)."},
            {"key": "masterscan.export", "label": "Export master scan results",
             "description": "Export master scan results as CSV or JSON."},
            {"key": "masterscan.archive", "label": "Archive master scans",
             "description": "Archive (and restore) master scans."},
            {"key": "masterscan.delete", "label": "Delete master scans",
             "description": "Permanently delete master scans (bulk delete is superadmin only)."},
        ],
    },
    {
        # 1.32.0 NetExec (netexec-brief.md §5): uniform 7 keys plus
        # the 3 tier keys pentest.netexec.check/prove/full (219 ->
        # 229). Junior: view + check only. Senior/manager: all 10.
        # The uniform netexec.run key alone never authorises a
        # login tier — the factory checks pentest.netexec.<tier>.
        "group": "Windows / AD — NetExec",
        "permissions": [
            {"key": "netexec.view", "label": "View NetExec runs and results",
             "description": "List NetExec runs and view Windows/AD results."},
            {"key": "netexec.run", "label": "Run NetExec checks",
             "description": "Run NetExec presets (the tier key for the chosen tier is also required)."},
            {"key": "netexec.cancel", "label": "Cancel a running NetExec run",
             "description": "Cancel a pending or running NetExec run."},
            {"key": "netexec.import", "label": "Import NetExec result files",
             "description": "Import a saved nxc stdout log (credential exports are refused)."},
            {"key": "netexec.export", "label": "Export NetExec run results",
             "description": "Export a NetExec run as CSV or JSON (never contains a credential)."},
            {"key": "netexec.archive", "label": "Archive NetExec runs",
             "description": "Archive (and restore) NetExec runs."},
            {"key": "netexec.delete", "label": "Delete NetExec runs",
             "description": "Permanently delete NetExec runs."},
            {"key": "pentest.netexec.check", "label": "Run NetExec safe checks",
             "description": "Run NetExec check-tier presets (read-only, no supplied login)."},
            {"key": "pentest.netexec.prove", "label": "Run NetExec prove-it tests",
             "description": "Run NetExec prove-tier presets (tries the supplied login; needs confirmation)."},
            {"key": "pentest.netexec.full", "label": "Run full NetExec weak-password checks",
             "description": "Run NetExec full-tier weak-password spraying (can lock accounts; needs confirmation)."},
        ],
    },
    {
        # 1.33.0 BloodHound CE (bloodhound-brief.md §5): uniform 7
        # keys plus collect.scoped / collect.full / query.sensitive
        # (229 -> 239). Junior: view only (a collect enumerates the
        # whole directory — even dc_only builds the map). Senior/
        # manager: all 10. The uniform bloodhound.run key alone
        # never authorises a collect or a sensitive question.
        "group": "Passive Discovery — BloodHound",
        "permissions": [
            {"key": "bloodhound.view", "label": "View BloodHound runs and results",
             "description": "List BloodHound domains, runs and plain-language answers (sensitive answers need bloodhound.query.sensitive)."},
            {"key": "bloodhound.run", "label": "Run BloodHound collects",
             "description": "Create BloodHound collect runs (the collect key for the chosen scope is also required)."},
            {"key": "bloodhound.cancel", "label": "Cancel a running BloodHound run",
             "description": "Cancel a pending or running BloodHound collect."},
            {"key": "bloodhound.import", "label": "Import BloodHound collector ZIPs",
             "description": "Import a SharpHound / bloodhound-ce-python ZIP for a configured domain."},
            {"key": "bloodhound.export", "label": "Export BloodHound run results",
             "description": "Export a BloodHound run as CSV or JSON (top answers only — never a credential or full directory dump)."},
            {"key": "bloodhound.archive", "label": "Archive BloodHound runs",
             "description": "Archive (and restore) BloodHound runs."},
            {"key": "bloodhound.delete", "label": "Delete BloodHound runs",
             "description": "Permanently delete BloodHound runs."},
            {"key": "bloodhound.collect.scoped", "label": "Collect a domain (dc_only / standard)",
             "description": "Run dc_only and standard BloodHound collects against a configured domain."},
            {"key": "bloodhound.collect.full", "label": "Collect a domain (deep)",
             "description": "Run deep BloodHound collects (contacts every computer; needs confirmation naming the domain)."},
            {"key": "bloodhound.query.sensitive", "label": "Ask sensitive BloodHound questions",
             "description": "Ask and read sensitive questions (paths to Domain Admin, DCSync, sessions and similar)."},
        ],
    },
    # RADIUS server (FreeRADIUS), 1.37.0: view junior, test senior,
    # manage manager, secrets superadmin-only (migration 0056 backfills).
    {
        "group": "RADIUS server",
        "permissions": [
            {"key": "radius_server.view", "label": "View RADIUS server status, clients, users, policies and sessions",
             "description": "See the managed FreeRADIUS service, NAS clients, network users, groups, policies, certificates and accounting sessions (secrets masked)."},
            {"key": "radius_server.manage", "label": "Manage RADIUS server clients, users, groups, policies and certificates",
             "description": "Create, edit and delete RADIUS clients/users/groups/policies/certificates, enable/disable the service and promote or roll back generated config."},
            {"key": "radius_server.secrets", "label": "Create or rotate RADIUS shared secrets and passwords",
             "description": "Set or rotate NAS shared secrets and network-user passwords (shown once, then masked)."},
            {"key": "radius_server.test", "label": "Run RADIUS test authentication and policy simulation",
             "description": "Run local-harness test authentication and the policy simulator without sending a live request."},
        ],
    },
    # TACACS+ server (tac_plus-ng) — 1.38.0, renumber at
    # rebase: view junior, accounting senior, manage manager,
    # manage_service superadmin-only (migration placeholder 0056).
    {
        "group": "TACACS+ server",
        "permissions": [
            {"key": "tacacs.view", "label": "View TACACS+ server status, users, clients and policies",
             "description": "See the managed tac_plus-ng service, device-admin users/groups, device clients, AV profiles and command policies (secrets masked)."},
            {"key": "tacacs.manage_users", "label": "Manage TACACS+ users and groups",
             "description": "Create, edit and delete TACACS+ device-admin users/groups and set their passwords."},
            {"key": "tacacs.manage_clients", "label": "Manage TACACS+ device clients and shared secrets",
             "description": "Create, edit and delete TACACS+ device clients/groups; shared secrets shown once, then masked."},
            {"key": "tacacs.manage_policies", "label": "Manage TACACS+ command policies and AV profiles",
             "description": "Create, edit and delete per-command authorisation policies and privilege/AV-pair profiles."},
            {"key": "tacacs.manage_service", "label": "Enable TACACS+ service and promote/roll back config",
             "description": "Enable/disable the TACACS+ service, promote or roll back generated daemon config, run harness test-auth and purge old accounting."},
            {"key": "tacacs.view_accounting", "label": "View TACACS+ authentication/accounting logs",
             "description": "Search TACACS+ auth, authorisation and accounting/command logs (sensitive operational data)."},
            {"key": "tacacs.export_accounting", "label": "Export TACACS+ accounting logs",
             "description": "Export filtered TACACS+ accounting/auth logs as CSV."},
        ],
    },
    {
        "group": "Passive Discovery — Traceroute",
        "permissions": [
            {"key": "traceroute.view", "label": "View Traceroute runs and hops", "description": "List traceroute runs, paths and hop measurements."},
            {"key": "traceroute.run", "label": "Run Traceroute to private destinations", "description": "Send bounded traceroute probes to private/LAN destinations."},
            {"key": "traceroute.run.public", "label": "Run Traceroute to public destinations", "description": "Send bounded traceroute probes to a confirmed public destination when public destinations are enabled."},
            {"key": "traceroute.cancel", "label": "Cancel a running Traceroute run", "description": "Cancel a pending or running traceroute."},
            {"key": "traceroute.import", "label": "Import Traceroute result files", "description": "Import saved traceroute text output."},
            {"key": "traceroute.export", "label": "Export Traceroute run results", "description": "Export traceroute hops as CSV or JSON."},
            {"key": "traceroute.archive", "label": "Archive Traceroute runs", "description": "Archive (and restore) traceroute runs."},
            {"key": "traceroute.delete", "label": "Delete Traceroute runs", "description": "Permanently delete traceroute runs."},
        ],
    },
]

# 1.30.11: no ungranted keys remain — masterscan.view was the only
# one and Master Scan has landed. The set is kept (empty) so the
# ALL_PERMISSIONS filter below keeps working.
_UNGRANTED_KEYS = frozenset()

ALL_PERMISSIONS: list[str] = [
    p["key"] for g in PERMISSION_GROUPS for p in g["permissions"]
    if p["key"] not in _UNGRANTED_KEYS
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
    # 1.28.0 authenticated deep scan: patch.view for all roles incl.
    # junior (brief §6).
    "patch.view",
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
    # 1.18.0 syslog ingest: view for all roles incl. junior (the
    # other 8 keys are senior — §8.1 of the brief).
    "syslog_ingest.view",
    # 1.27.0 Deep Discovery: view for all roles incl. junior.
    "neighbours.view", "wmi.view", "sweep.view", "zeroconf.view",
    "banner.view", "firewall.view", "flow.view", "correlation.view",
    # 1.28.0 authenticated deep scan: ssh.view for all roles incl. junior.
    "ssh.view",
    # 1.29.0 Config drift: config_drift.view for all roles incl. junior
    # (the per-engine pattern — view keys are junior in this app).
    "config_drift.view",
    # 1.30.5 NetFlow traffic analysis: traffic.view for all roles
    # incl. junior (the same per-engine pattern; traffic.manage is
    # superadmin-only, so it is NOT here).
    "traffic.view",
    # 1.30.11 Master Scan: masterscan.view for all roles incl. junior
    # (the same per-engine pattern; the other 6 keys are senior).
    "masterscan.view",
    # 1.32.0 NetExec: view + check tier only for junior.
    "netexec.view", "pentest.netexec.check",
    # 1.33.0 BloodHound: view only for junior (no collect, no
    # sensitive questions — brief §5, deliberate).
    "bloodhound.view",
    # 1.34.0 Traceroute: junior view + private/LAN run only.
    "traceroute.view", "traceroute.run",
    # 1.35.0 NetBox write-back: view only for junior.
    "netbox.view",
    # RADIUS server (1.37.0): view only for junior.
    "radius_server.view",
    # TACACS+ server (1.38.0): view only for junior.
    "tacacs.view",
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
    # 1.18.0 syslog ingest: the other 8 keys at senior (§8.1).
    "syslog_ingest.run", "syslog_ingest.cancel", "syslog_ingest.import",
    "syslog_ingest.export", "syslog_ingest.archive", "syslog_ingest.delete",
    "syslog_ingest.manage", "syslog_ingest.review",
    # 1.27.0 Deep Discovery: run/cancel/import/export/archive at
    # senior (delete is superadmin-only, brief §8.1) + firewall.rules,
    # correlation.review/export, discovery.credentials.
    "neighbours.run", "neighbours.cancel", "neighbours.import",
    "neighbours.export", "neighbours.archive",
    "wmi.run", "wmi.cancel", "wmi.import",
    "wmi.export", "wmi.archive",
    "sweep.run", "sweep.cancel", "sweep.import",
    "sweep.export", "sweep.archive",
    "zeroconf.run", "zeroconf.cancel", "zeroconf.import",
    "zeroconf.export", "zeroconf.archive",
    "banner.run", "banner.cancel", "banner.import",
    "banner.export", "banner.archive",
    "firewall.run", "firewall.cancel", "firewall.import",
    "firewall.export", "firewall.archive", "firewall.rules",
    "flow.run", "flow.cancel", "flow.import",
    "flow.export", "flow.archive",
    "correlation.review", "correlation.export", "discovery.credentials",
    # 1.28.0 authenticated deep scan: run/cancel/import/export/archive
    # at senior (delete is superadmin-only, the 0038 precedent).
    "ssh.run", "ssh.cancel", "ssh.import",
    "ssh.export", "ssh.archive",
    # 1.29.0 Config drift: run/cancel/import/export/archive at senior
    # (delete is superadmin-only, same precedent). config.approve is
    # manager-only (brief §8.2), so it is NOT here.
    "config_drift.run", "config_drift.cancel", "config_drift.import",
    "config_drift.export", "config_drift.archive",
    # 1.30.11 Master Scan: run/cancel/restart/export/archive/delete
    # at senior (bulk delete is superadmin-only on top of delete,
    # the scans A1 pattern).
    "masterscan.run", "masterscan.cancel", "masterscan.restart",
    "masterscan.export", "masterscan.archive", "masterscan.delete",
    # 1.32.0 NetExec: senior (and manager, who inherits senior)
    # holds all 10 keys — the other 6 uniform keys plus prove/full
    # (view + check already come from _JUNIOR).
    "netexec.run", "netexec.cancel", "netexec.import",
    "netexec.export", "netexec.archive", "netexec.delete",
    "pentest.netexec.prove", "pentest.netexec.full",
    # 1.33.0 BloodHound: senior (and manager, who inherits senior)
    # holds all 10 keys — the other 6 uniform keys plus the collect
    # and sensitivity keys (view already comes from _JUNIOR).
    "bloodhound.run", "bloodhound.cancel", "bloodhound.import",
    "bloodhound.export", "bloodhound.archive", "bloodhound.delete",
    "bloodhound.collect.scoped", "bloodhound.collect.full",
    "bloodhound.query.sensitive",
    # 1.34.0 Traceroute senior: public/cancel/import/export/archive.
    "traceroute.run.public", "traceroute.cancel", "traceroute.import",
    "traceroute.export", "traceroute.archive",
    # 1.35.0 NetBox write-back: senior may dry-run/apply approved diffs.
    "netbox.sync",
    # RADIUS server (1.37.0): senior may test/simulate.
    "radius_server.test",
    # TACACS+ server (1.38.0): senior may view accounting.
    "tacacs.view_accounting",
]
_MANAGER_EXTRA = [
    "reports.delete", "inventory.delete", "notifications.manage",
    "users.view", "users.manage", "purge.run", "scans.purge",
    "pentest.metasploit.prove", "pentest.metasploit.full", "settings.view",
    # 1.33.1 Nuclei Full mode (manager + superadmin only).
    "vuln.nuclei.full",
    # 1.27.0 Deep Discovery: merge + polling at manager.
    "correlation.merge", "discovery.polling",
    # 1.29.0 Config drift: baseline/restore approval + credential
    # management at manager (brief §8.2 — approving a baseline is
    # accepting a config as correct, a manager decision).
    "config.approve",
    # 1.34.0 Traceroute delete: manager + superadmin.
    "traceroute.delete",
    # 1.35.0 NetBox write-back: manager may resolve the queue.
    "netbox.resolve",
    # RADIUS server (1.37.0): manager may manage; secrets stay
    # superadmin-only.
    "radius_server.manage",
    # TACACS+ server (1.38.0): manager manages users/clients/
    # policies + export; service enable stays superadmin-only.
    "tacacs.manage_users", "tacacs.manage_clients",
    "tacacs.manage_policies", "tacacs.export_accounting",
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

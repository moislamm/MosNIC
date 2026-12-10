"""Global search registries + per-kind queries (MosNIC 1.17.0,
global-search-brief.md).

One endpoint (GET /api/v1/search?q=) searches seven kinds in a fixed
order — Pages, Settings, Devices, Scans, Findings, Config drift,
Reports — and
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

from ..models import (ConfigDriftFinding, Device, Report, Scan, Setting,
                      VulnerabilityFinding)
from .owner_scope import (apply_findings_scope, apply_owner_scope)

MAX_QUERY_LEN = 100
PER_KIND_LIMIT = 5

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CVE_IN_TEXT_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# ---------------------------------------------------------------------------
# Page registry — a copy of frontend/src/components/Layout.tsx NAV_ITEMS
# (64 entries) + /profile + the 14 dashboard-tab routes (1.17.7, below),
# with the group label each entry belongs to (NAV_GROUP_DEFS; Dashboard,
# My settings and Help index are top-level).
# ---------------------------------------------------------------------------
# Each entry: to / label / group / perm / admin_only /
# disabled_when_off / disabled_when_setting_off. 1.30.1 D1: the nav
# greys out off engines instead of hiding them, so these fields are
# parity metadata only — search never hides a page for being off.
PAGE_REGISTRY: list[dict] = [
    {"to": "/", "label": "Dashboard", "group": "MosNIC", "perm": "dashboard.view"},
    {"to": "/scans/new", "label": "New Scan", "group": "Scans", "perm": "scans.create"},
    {"to": "/scans", "label": "Live Scans", "group": "Scans", "perm": "scans.view"},
    {"to": "/history", "label": "Scan History", "group": "Scans", "perm": "scans.view"},
    # 1.30.11 Master Scan: Discovery-group page. The nav hides it
    # while masterscan_enabled is off; search parity metadata does
    # not hide pages for being off (see header note).
    {"to": "/master-scans", "label": "Master Scan", "group": "Discovery", "perm": "masterscan.view"},
    # 1.30.12 engine re-arrangement: mode entries (distinct routes
    # rendering New Scan pre-selected). The perm is the mode's own
    # permission, matching NAV_ITEMS — search never offers a mode
    # the user cannot run.
    {"to": "/nuclei-safe", "label": "Nuclei (Safe)", "group": "Passive Discovery", "perm": "vuln.run"},
    {"to": "/nuclei-full", "label": "Nuclei (Full)", "group": "Active Discovery", "perm": "vuln.nuclei.full"},
    {"to": "/zap-active", "label": "ZAP (Active scan)", "group": "Active Discovery", "perm": "pentest.zap"},
    {"to": "/metasploit-check", "label": "Metasploit (Check)", "group": "Passive Discovery", "perm": "pentest.metasploit.check"},
    {"to": "/metasploit-prove", "label": "Metasploit (Prove)", "group": "Active Discovery", "perm": "pentest.metasploit.prove"},
    {"to": "/metasploit-full", "label": "Metasploit (Full)", "group": "Active Discovery", "perm": "pentest.metasploit.full"},
    {"to": "/default-creds", "label": "Default credentials", "group": "Active Discovery", "perm": "vuln.run"},
    {"to": "/inventory", "label": "Inventory", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/tags", "label": "Tags & classes", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/ports", "label": "Port Explorer", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/services", "label": "Service Discovery", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/timeline", "label": "Timeline", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/topology", "label": "Topology", "group": "Discovery", "perm": "inventory.view"},
    {"to": "/vulnerabilities", "label": "Vulnerabilities", "group": "Discovery", "perm": "findings.view"},
    # 1.28.0 patch tracking: the Patch page, right after
    # Vulnerabilities (its sibling — patch status is judged
    # vulnerability data). NOTE: the parity test
    # (test_global_search_1_17_0.py::test_parity_pages) requires a
    # matching "Patch tracking" NAV_ITEMS entry in frontend
    # Layout.tsx — until that lands, the parity test fails on this
    # entry alone.
    {"to": "/patches", "label": "Patch tracking", "group": "Passive Discovery", "perm": "patch.view", "disabled_when_setting_off": "patch_tracking_enabled"},
    {"to": "/exposure", "label": "External Exposure", "group": "Discovery", "perm": "findings.view"},
    # 1.30.13 CVE watch: the full feed page (findings.view, like
    # Vulnerabilities/External Exposure; independent of ioc_enabled).
    {"to": "/cve-watch", "label": "CVE watch", "group": "Discovery", "perm": "findings.view",
     "keywords": ["cve", "filter", "published", "date", "keyword", "severity", "cvss", "unread", "vendor"]},
    {"to": "/nmap", "label": "Nmap", "group": "Passive Discovery", "perm": "scans.create"},
    {"to": "/harvester", "label": "theHarvester", "group": "Passive Discovery", "perm": "harvester.view", "disabled_when_off": "harvester"},
    {"to": "/masscan", "label": "Masscan", "group": "Passive Discovery", "perm": "masscan.view", "disabled_when_off": "masscan"},
    {"to": "/amass", "label": "Amass", "group": "Passive Discovery", "perm": "amass.view", "disabled_when_off": "amass"},
    {"to": "/whatweb", "label": "WhatWeb", "group": "Passive Discovery", "perm": "whatweb.view", "disabled_when_off": "whatweb"},
    {"to": "/nikto", "label": "Nikto", "group": "Passive Discovery", "perm": "nikto.view", "disabled_when_off": "nikto"},
    {"to": "/gobuster", "label": "Gobuster", "group": "Active Discovery", "perm": "gobuster.view", "disabled_when_off": "gobuster"},
    {"to": "/ffuf", "label": "ffuf", "group": "Active Discovery", "perm": "ffuf.view", "disabled_when_off": "ffuf"},
    {"to": "/snmp", "label": "SNMP", "group": "Passive Discovery", "perm": "snmp.view", "disabled_when_off": "snmp"},
    {"to": "/zmap", "label": "ZMap", "group": "Passive Discovery", "perm": "zmap.view", "disabled_when_off": "zmap"},
    # 1.27.0 Deep Discovery: one page per method, each in the Deep
    # Discovery nav group (SNMP moved there too — same entry,
    # extended in place). disabledWhenOff mirrors Layout.tsx NAV_ITEMS;
    # correlation follows correlation_enabled instead (no engine toggle).
    {"to": "/neighbours", "label": "Neighbours", "group": "Passive Discovery", "perm": "neighbours.view", "disabled_when_off": "neighbours"},
    {"to": "/wmi", "label": "WMI", "group": "Passive Discovery", "perm": "wmi.view", "disabled_when_off": "wmi"},
    # 1.28.0 SSH collector (parallel agent's page; the frontend nav
    # row already exists — this entry is the backend half the parity
    # test requires). Label/perm/disabledWhenOff/group copied from
    # Layout.tsx NAV_ITEMS.
    {"to": "/ssh", "label": "SSH", "group": "Passive Discovery", "perm": "ssh.view", "disabled_when_off": "ssh"},
    {"to": "/sweep", "label": "LAN sweep", "group": "Passive Discovery", "perm": "sweep.view", "disabled_when_off": "sweep"},
    {"to": "/zeroconf", "label": "mDNS / SSDP", "group": "Passive Discovery", "perm": "zeroconf.view", "disabled_when_off": "zeroconf"},
    {"to": "/banner", "label": "Banner", "group": "Passive Discovery", "perm": "banner.view", "disabled_when_off": "banner"},
    {"to": "/flow", "label": "Flow", "group": "Passive Discovery", "perm": "flow.view", "disabled_when_off": "flow"},
    {"to": "/correlation", "label": "Correlation", "group": "Passive Discovery", "perm": "correlation.view", "disabled_when_setting_off": "correlation_enabled"},
    {"to": "/firewall", "label": "Firewall", "group": "Passive Discovery", "perm": "firewall.view", "disabled_when_off": "firewall"},
    {"to": "/prowler", "label": "Prowler", "group": "Passive Discovery", "perm": "prowler.view", "disabled_when_off": "prowler"},
    {"to": "/massdns", "label": "massdns", "group": "Passive Discovery", "perm": "massdns.view", "disabled_when_off": "massdns"},
    {"to": "/subfinder", "label": "subfinder", "group": "Passive Discovery", "perm": "subfinder.view", "disabled_when_off": "subfinder"},
    # 1.32.0 NetExec: Active Discovery (it tries logins above the
    # check tier), disabled_when_off mirrors the nav.
    {"to": "/netexec", "label": "NetExec", "group": "Active Discovery", "perm": "netexec.view", "disabled_when_off": "netexec"},
    # 1.33.0 BloodHound CE: Passive Discovery (read-only mapping),
    # disabled_when_off mirrors the nav.
    {"to": "/bloodhound", "label": "BloodHound", "group": "Passive Discovery", "perm": "bloodhound.view", "disabled_when_off": "bloodhound"},
    # 1.34.0 Traceroute: Passive Discovery per brief §2 (diagnostic
    # probing — it sends probe packets; the nav desc says so),
    # disabled_when_off mirrors the nav.
    {"to": "/traceroute", "label": "Traceroute", "group": "Passive Discovery", "perm": "traceroute.view", "disabled_when_off": "traceroute"},
    {"to": "/reports", "label": "Reports", "group": "Reports", "perm": "reports.view"},
    {"to": "/reports/branding", "label": "Report Branding", "group": "Reports", "perm": "reports.view"},
    {"to": "/reports/scheduled", "label": "Scheduled Reports", "group": "Reports", "perm": "reports.view"},
    {"to": "/integrations", "label": "API", "group": "Administration", "perm": "dashboard.view"},
    {"to": "/netbox", "label": "NetBox", "group": "Discovery", "perm": "inventory.view"},
    # RADIUS server (1.37.0): Administration, like the nav.
    {"to": "/radius-server", "label": "RADIUS server", "group": "Administration", "perm": "radius_server.view"},
    # TACACS+ server (1.38.0): Administration, like the nav.
    {"to": "/tacacs-server", "label": "TACACS+ server", "group": "Administration", "perm": "tacacs.view"},
    {"to": "/arp-sync", "label": "ARP sync", "group": "Discovery", "perm": "arpsync.view"},
    # 1.29.0 Config drift (parallel agent's page; the frontend nav row
    # already exists — this entry is the backend half the parity test
    # requires). Label/perm/disabledWhenOff/group copied from Layout.tsx
    # NAV_ITEMS. Like /patches, a Discovery-group page with a desc but
    # no subgroup in the nav.
    {"to": "/config-drift", "label": "Config drift", "group": "Passive Discovery", "perm": "config_drift.view", "disabled_when_off": "config_drift"},
    {"to": "/syslog", "label": "Syslog / SIEM", "group": "Administration", "perm": "syslog.view"},
    {"to": "/syslog-ingest", "label": "Syslog ingest", "group": "Passive Discovery", "perm": "syslog_ingest.view", "disabled_when_off": "syslog_ingest"},
    # 1.30.5 NetFlow traffic analysis: the Traffic page. 1.30.12:
    # Passive Discovery (observed traffic only), with Syslog ingest.
    # disabled_when_setting_off reads the single traffic_enabled
    # toggle directly — there is no "traffic" ENGINE_SPECS slug
    # (only traffic.view/traffic.manage keys exist by design, so no
    # engine row would ever resolve a disabledWhenOff slug).
    {"to": "/traffic", "label": "Traffic", "group": "Passive Discovery", "perm": "traffic.view", "disabled_when_setting_off": "traffic_enabled"},
    {"to": "/schedules", "label": "Scheduled Scans", "group": "Scans", "perm": "schedules.manage"},
    {"to": "/profiles", "label": "Scan Profiles", "group": "Scans", "perm": "profiles.manage"},
    {"to": "/notifications", "label": "Notifications", "group": "Administration", "perm": "notifications.manage"},
    {"to": "/users", "label": "User Management", "group": "Administration", "perm": "users.view"},
    {"to": "/roles", "label": "Roles", "group": "Administration", "perm": "roles.manage"},
    {"to": "/logs", "label": "System Logs", "group": "System", "perm": "audit.view"},
    {"to": "/settings", "label": "System settings", "group": "Administration", "perm": "settings.view"},
    {"to": "/my-settings", "label": "My settings", "group": "My settings", "perm": "dashboard.view"},
    # 1.30.4 Help index: top-level nav item (dashboard.view). Group
    # "MosNIC" mirrors the Dashboard — the parity test does not check
    # the group of top-level items.
    {"to": "/help", "label": "Help index", "group": "MosNIC", "perm": "dashboard.view"},
    {"to": "/health", "label": "System Health", "group": "System", "perm": "system.view"},
    {"to": "/updates", "label": "Updates", "group": "Administration", "perm": "updates.manage", "admin_only": True},
    # Not in NAV_ITEMS (reached from the header chip) — the parity
    # test allows exactly this one extra entry.
    {"to": "/profile", "label": "Profile", "group": "My settings", "perm": "dashboard.view"},
    # Dashboard tabs (1.17.7): one route per engine tab, reached from
    # the tab strip on /dashboard — not in NAV_ITEMS, so the parity
    # test allows these fourteen extra entries. Labels match the tab
    # strip; hide_when_off matches the tab hiding rule. 1.30.1 D2
    # adds the Deep Discovery group tab (no hide_when_off — the
    # /dashboard/tabs endpoint decides its visibility).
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
    {"to": "/dashboard/netexec", "label": "NetExec dashboard", "group": "Dashboard", "perm": "netexec.view", "hide_when_off": "netexec"},
    {"to": "/dashboard/bloodhound", "label": "BloodHound dashboard", "group": "Dashboard", "perm": "bloodhound.view", "hide_when_off": "bloodhound"},
    {"to": "/dashboard/traceroute", "label": "Traceroute dashboard", "group": "Dashboard", "perm": "traceroute.view", "hide_when_off": "traceroute"},
    {"to": "/dashboard/deep-discovery", "label": "Deep Discovery dashboard", "group": "Dashboard", "perm": "dashboard.view"},
]

# ---------------------------------------------------------------------------
# Settings registry — a copy of frontend/src/pages/Settings.tsx
# SECTION_KEYS (35 sections; 'purge' joined the registry in 1.17.11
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
     # 1.28.0: ssh_username / ssh_password are NOT settings keys —
     # the SSH login lives in the vault (kind ssh_password), so they
     # must never appear here: the parity test requires this list to
     # match SECTION_KEYS['seed-discovery'] exactly, and the
     # frontend deliberately leaves them out of SECTION_KEYS.
     "keywords": ["seed", "discovery", "snmp", "wmi", "ssh", "community", "username", "password", "domain"]},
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
     "keys": ["snmp_enabled", "snmp_version", "snmp_timeout_seconds", "snmp_retries", "snmp_communities",
              "snmp_mib_groups", "snmp_v3_default_user", "snmp_trap_listener", "snmp_trap_port",
              "snmp_poll_minutes"],
     "keywords": ["snmp", "snmpwalk", "onesixtyone", "version", "timeout", "retries", "communities",
                  "mib", "groups", "v3", "user", "trap", "listener", "port", "poll"]},
    # 1.27.0 Deep Discovery methods (brief §8.2) — one section per
    # method, each with its own Save. Titles are the bare engine names
    # the EngineRows carry (1.17.13 parity rule).
    {"id": "engine-neighbours", "title": "Neighbours", "page": "/settings", "perm": "settings.view",
     "keys": ["neighbours_enabled", "neighbours_cdp", "neighbours_lldp", "neighbours_capture_helper",
              "neighbours_max_hops", "neighbours_max_hosts"],
     "keywords": ["neighbours", "cdp", "lldp", "capture", "helper", "hops", "hosts", "topology", "links"]},
    {"id": "engine-wmi", "title": "WMI", "page": "/settings", "perm": "settings.view",
     "keys": ["wmi_enabled", "wmi_domain", "wmi_username", "wmi_transport_preference", "wmi_timeout_seconds"],
     "keywords": ["wmi", "windows", "winrm", "cim", "dcim", "psremoting", "domain", "username", "transport", "timeout"]},
    {"id": "engine-sweep", "title": "LAN sweep", "page": "/settings", "perm": "settings.view",
     "keys": ["sweep_enabled", "sweep_arp", "sweep_icmp", "sweep_dns", "sweep_netbios", "sweep_dhcp",
              "sweep_seeds", "sweep_exclusions", "sweep_max_hosts"],
     "keywords": ["sweep", "lan", "arp", "icmp", "dns", "netbios", "dhcp", "census", "seeds", "exclusions", "hosts"]},
    {"id": "engine-zeroconf", "title": "mDNS / SSDP", "page": "/settings", "perm": "settings.view",
     "keys": ["zeroconf_enabled", "zeroconf_listen_seconds"],
     "keywords": ["zeroconf", "mdns", "bonjour", "ssdp", "upnp", "advertised", "services", "listen"]},
    {"id": "engine-banner", "title": "Banner", "page": "/settings", "perm": "settings.view",
     "keys": ["banner_enabled", "banner_ssh_ports", "banner_http_ports"],
     "keywords": ["banner", "ssh", "http", "fingerprint", "host-key", "ports"]},
    # 1.30.5 NetFlow traffic analysis (netflow-brief.md §6.2): the
    # Traffic section replaces the Flow section — traffic_enabled is
    # the single toggle for the listener and the aggregation, and
    # flow_ports (the listener ports) lives here too so the whole
    # traffic story is one section. flow_enabled /
    # flow_retention_days / flow_max_rows are dormant after
    # migration 0046 and are not registry keys any more.
    {"id": "traffic", "title": "Traffic (NetFlow)", "page": "/settings", "perm": "settings.view",
     "keys": ["traffic_enabled", "flow_ports", "traffic_5m_retention_days", "traffic_hourly_retention_days",
              "traffic_raw_retention_hours", "traffic_raw_cap_rows", "traffic_ioc_matching"],
     "keywords": ["traffic", "netflow", "sflow", "ipfix", "flow", "listener", "collector", "rollup", "retention", "ports", "ioc"]},
    {"id": "engine-firewall", "title": "Firewall", "page": "/settings", "perm": "settings.view",
     "keys": ["firewall_enabled", "firewall_vendor", "firewall_vendor_by_device", "firewall_collection", "firewall_unused_days",
              "firewall_poll_minutes"],
     "keywords": ["firewall", "opnsense", "palo alto", "fortios", "asa", "ftd", "srx", "checkpoint", "sophos", "sonicwall", "watchguard", "meraki", "pfsense", "rules", "nat", "vpn", "objects", "collection", "unused", "poll"]},
    # 1.28.0 SSH collector (parallel agent's section; the frontend
    # SECTION_KEYS['engine-ssh'] already exists — this entry is the
    # backend half the parity test requires). Keys copied from the
    # frontend; title is the EngineRow name ('SSH').
    {"id": "engine-ssh", "title": "SSH", "page": "/settings", "perm": "settings.view",
     "keys": ["ssh_enabled", "ssh_command_timeout_seconds", "ssh_connect_timeout_seconds"],
     "keywords": ["ssh", "linux", "packages", "inventory", "timeout", "connect"]},
    # 1.28.0 patch tracking: the Updates section (Settings → Updates)
    # — patch_tracking_enabled is the kill-switch, patch_score_enabled
    # gates the posture-score component. Keys must match the frontend
    # SECTION_KEYS['updates'] exactly (parity test).
    {"id": "updates", "title": "Updates", "page": "/settings", "perm": "settings.view",
     "keys": ["patch_tracking_enabled", "patch_score_enabled"],
     "keywords": ["updates", "patch", "tracking", "score", "advisories", "nvd", "kev"]},
    # 1.29.0 Config drift: the Config drift section (Settings → Config
    # drift) — enabled is the kill-switch, hour/minute the nightly
    # run, retention the purge window. Keys must match the frontend
    # SECTION_KEYS['config-drift'] exactly (parity test).
    {"id": "config-drift", "title": "Config drift", "page": "/settings", "perm": "settings.view",
     "keys": ["config_drift_enabled", "config_drift_hour", "config_drift_minute", "config_drift_retention_days"],
     "keywords": ["config", "drift", "baseline", "golden", "collector", "credentials", "nightly", "retention", "assignment"]},
    {"id": "discovery-correlation", "title": "Correlation", "page": "/settings", "perm": "settings.view",
     "keys": ["correlation_enabled", "correlation_auto_resolve_dhcp_churn", "correlation_disappeared_polls",
              "correlation_run_on_ingest"],
     "keywords": ["correlation", "conflicts", "merge", "devices", "auto-resolve", "dhcp", "churn", "ingest"]},
    {"id": "discovery-polling", "title": "Discovery polling", "page": "/settings", "perm": "settings.view",
     "keys": ["discovery_poll_enabled", "discovery_poll_interval_minutes", "discovery_poll_targets"],
     "keywords": ["polling", "discovery", "poll", "interval", "targets", "schedule"]},
    {"id": "appearance", "title": "Appearance", "page": "/settings", "perm": "settings.view",
     "keys": [],
     "keywords": ["appearance", "theme", "dark", "light", "icons", "colour", "color"]},
    {"id": "engine-zmap", "title": "ZMap", "page": "/settings", "perm": "settings.view",
     "keys": ["zmap_enabled", "zmap_default_rate", "zmap_timeout_seconds", "zmap_max_runtime_seconds", "zmap_cooldown_seconds"],
     "keywords": ["zmap", "port scanner", "rate", "timeout", "runtime", "cooldown"]},
    {"id": "engine-prowler", "title": "Prowler", "page": "/settings", "perm": "settings.view",
     "keys": ["prowler_enabled", "prowler_default_severity", "prowler_providers", "prowler_timeout_seconds"],
     "keywords": ["prowler", "cloud", "security", "aws", "azure", "gcp", "providers", "severity"]},
    {"id": "engine-netexec", "title": "NetExec", "page": "/settings", "perm": "settings.view",
     # Keys mirror the frontend SECTION_KEYS['engine-netexec']
     # exactly (parity test); spray fail-limit/jitter are run-form
     # options, not settings-section fields.
     "keys": ["netexec_enabled", "netexec_default_tier", "netexec_default_threads",
              "netexec_timeout_seconds", "netexec_spray_gfail_limit",
              "netexec_spray_ufail_limit", "netexec_wordlist"],
     "keywords": ["netexec", "nxc", "windows", "active directory", "smb", "shares",
                  "weak password", "spray", "tier", "threads", "timeout", "wordlist"]},
    {"id": "engine-bloodhound", "title": "BloodHound", "page": "/settings", "perm": "settings.view",
     "keys": ["bloodhound_enabled", "bloodhound_default_scope",
              "bloodhound_schedule", "bloodhound_neo4j_heap",
              "bloodhound_timeout_seconds",
              "bloodhound_collect_throttle_ms"],
     "keywords": ["bloodhound", "active directory", "domain admin",
                  "kerberoast", "dcsync", "neo4j", "attack path",
                  "delegation", "scope", "schedule", "heap"]},
    {"id": "engine-traceroute", "title": "Traceroute", "page": "/settings", "perm": "settings.view",
     # Keys mirror the frontend SECTION_KEYS['engine-traceroute']
     # exactly (parity test); brief §9.3 settings.
     "keys": ["traceroute_enabled", "traceroute_public_enabled",
              "traceroute_default_probe_type",
              "traceroute_default_max_hops",
              "traceroute_default_probes_per_hop",
              "traceroute_default_timeout_seconds",
              "traceroute_default_interval_ms",
              "traceroute_default_packet_size",
              "traceroute_paris_mode", "traceroute_reverse_dns"],
     "keywords": ["traceroute", "visual traceroute", "geo map",
                  "path map", "asn path", "whois hop", "path", "hops",
                  "hop", "latency", "jitter", "loss", "icmp", "udp",
                  "tcp", "https", "dns", "mtr", "paris", "asn", "geo",
                  "public", "destination", "probe", "isp", "filters"]},
    {"id": "engine-massdns", "title": "massdns", "page": "/settings", "perm": "settings.view",
     "keys": ["massdns_enabled", "massdns_resolvers", "massdns_custom_resolvers", "massdns_record_types",
              "massdns_retries", "massdns_timeout_seconds"],
     "keywords": ["massdns", "dns", "bulk", "resolution", "resolvers", "record types", "retries"]},
    {"id": "engine-subfinder", "title": "subfinder", "page": "/settings", "perm": "settings.view",
     "keys": ["subfinder_enabled", "subfinder_all", "subfinder_recursive", "subfinder_sources", "subfinder_timeout_seconds"],
     "keywords": ["subfinder", "subdomain", "discovery", "passive", "recursive", "sources"]},
    # 1.30.1 D4: the one home for credentials (title renamed from
    # "Engine credentials" — the SectionCard title changed with
    # it, and the parity test requires the two to match).
    {"id": "engine-credentials", "title": "Credentials", "page": "/settings", "perm": "settings.view",
     "keys": [],
     "keywords": ["credentials", "cloud", "aws", "azure", "gcp", "keys", "secrets", "api",
                  "snmp", "community", "wmi", "ssh", "login", "scope", "device", "group", "tag", "engine"]},
    {"id": "authentication", "title": "Authentication", "page": "/settings", "perm": "settings.view",
     "keys": ["auth_method_order", "radius_enabled", "radius_host", "radius_port",
              "radius_secret", "radius_timeout", "radius_retries", "radius_role_map",
              "tacacs_enabled", "tacacs_host", "tacacs_port", "tacacs_secret",
              "tacacs_auth_type", "tacacs_timeout", "tacacs_retries",
              "tacacs_role_map", "tacacs_role_attr", "tacacs_priv_map",
              "entra_enabled", "entra_tenant_id", "entra_client_id",
              "entra_client_secret", "entra_public_base_url", "entra_role_map",
              "totp_required_roles"],
     "keywords": ["authentication", "login", "radius", "tacacs", "tacacs+",
                  "entra", "sso", "microsoft", "sign in", "two-factor",
                  "2fa", "authenticator", "totp", "roles", "host", "secret",
                  "method order", "tenant", "redirect"]},
    {"id": "email", "title": "Email / SMTP", "page": "/settings", "perm": "settings.view",
     "keys": ["smtp_provider", "smtp_host", "smtp_port", "smtp_use_tls", "smtp_user", "smtp_password", "smtp_from"],
     "keywords": ["email", "mail", "smtp", "yahoo", "password", "provider", "host", "port", "tls"]},
    {"id": "notifications", "title": "Notifications — system", "page": "/settings", "perm": "settings.view",
     "keys": ["telegram_bot_token"],
     "keywords": ["notifications", "telegram", "bot", "token", "alerts"]},
    {"id": "netbox", "title": "NetBox — system default", "page": "/settings", "perm": "settings.view",
     "keys": ["netbox_url", "netbox_token", "netbox_lookup_enabled",
              "netbox_writeback_enabled", "netbox_writeback_mode",
              "netbox_write_url", "netbox_write_token",
              "netbox_writeback_tag_name", "netbox_writeback_tag_slug",
              "netbox_writeback_default_site_name",
              "netbox_writeback_default_site_slug",
              "netbox_writeback_use_default_site",
              "netbox_writeback_default_tenant_name",
              "netbox_writeback_default_tenant_slug",
              "netbox_writeback_default_role_name",
              "netbox_writeback_default_role_slug",
              "netbox_writeback_placeholder_manufacturer",
              "netbox_writeback_placeholder_device_type",
              "netbox_writeback_placeholder_platform",
              "netbox_writeback_placeholder_manufacturer_slug",
              "netbox_writeback_placeholder_device_type_slug",
              "netbox_writeback_placeholder_platform_slug",
              "netbox_writeback_prefix_bootstrap",
              "netbox_writeback_neighbour_creation",
              "netbox_writeback_cable_creation",
              "netbox_writeback_auto_apply",
              "netbox_writeback_object_types"],
     "keywords": ["netbox", "ipam", "lookup", "url", "token", "write-back",
                  "writeback", "sync", "tag", "slug", "site", "tenant",
                  "role", "dry-run", "unresolved", "object types", "filter",
                  "devices", "interfaces", "prefixes", "vlans", "modules",
                  "scan inventory", "ip inventory", "scope", "subnet",
                  "cidr", "range", "preset", "preview",
                  "platforms", "neighbours", "cables", "slugs",
                  "schedule", "scheduled", "cron", "auto-apply"]},
    {"id": "syslog", "title": "Syslog / SIEM", "page": "/settings", "perm": "settings.view",
     "keys": ["syslog_enabled", "syslog_hostname", "syslog_pen", "syslog_max_queued"],
     "keywords": ["syslog", "siem", "logs", "destination", "hostname", "pen", "queue"]},
    {"id": "syslog-ingest", "title": "Syslog ingest", "page": "/settings", "perm": "settings.view",
     "keys": ["syslog_ingest_enabled", "syslog_ingest_owned_networks", "syslog_ingest_raw_retention_hours", "syslog_ingest_raw_cap_rows", "syslog_ingest_minute_retention_days", "syslog_ingest_hourly_retention_days", "syslog_ingest_rate_threshold", "syslog_ingest_rate_window_minutes", "syslog_ingest_flood_threshold", "syslog_ingest_silent_minutes", "syslog_ingest_alert_cooldown_minutes", "syslog_ingest_global_rate_cap", "syslog_ingest_dns_enabled"],
     "keywords": ["syslog", "ingest", "logs", "receiver", "owned", "rollup", "retention", "rate", "flood", "silent", "dns", "opnsense", "suricata", "unbound", "cisco-ios", "cisco-nxos", "cisco-asa", "cisco", "paloalto", "fortigate", "fortinet", "juniper", "checkpoint", "sophos", "meraki", "aruba", "vmware", "windows", "linux"]},
    {"id": "threat-intel", "title": "Threat intelligence feeds", "page": "/settings", "perm": "settings.view",
     "keys": ["ioc_enabled", "ioc.feeds", "ioc_event_max_age_days", "ioc_allowlist", "ioc_blocklist_token",
              "abusech_auth_key", "cve_watch_list", "cve_watch_min_severity"],
     "keywords": ["threat", "intelligence", "ioc", "feeds", "circl", "botvrij", "spamhaus", "drop",
                  "blocklist", "suricata", "cve", "watch", "allowlist", "token", "known bad",
                  "vendor", "severity", "floor", "minimum severity", "alerts"]},
    {"id": "arp-sources", "title": "ARP sources", "page": "/settings", "perm": "settings.view",
     "keys": [],
     "keywords": ["arp", "opnsense", "router", "mac", "sources", "sync"]},
    {"id": "purge", "title": "Data retention — purge", "page": "/settings", "perm": "settings.view",
     "keys": ["arp_runs_keep_last"],
     "keywords": ["arp", "retention", "runs", "sync", "keep", "purge", "data retention"]},
    # My Settings cards (frontend/src/pages/MySettings.tsx) — the
    # user's own settings, gated by dashboard.view, not settings.view.
    # 1.27.0 adds the Appearance card (theme + topology icon set).
    {"id": "appearance", "title": "Appearance", "page": "/my-settings", "perm": "dashboard.view",
     "keys": [],
     "keywords": ["appearance", "theme", "dark", "light", "icons", "colour", "color"]},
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
    # 1.27.0 Deep Discovery report types (brief §7).
    "topology": "Topology",
    "device-detail": "Device detail",
    "change": "Discovery changes",
    "correlation": "Correlation",
    "firewall-rules": "Firewall rules",
    "firewall-nat": "Firewall NAT",
    "firewall-security": "Firewall security",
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
                  engine_enabled: dict[str, bool] | None = None) -> bool:
    """The same rule as Layout.tsx isVisible() (1.30.1 D1):
    permission only — an off engine greys out in the nav, it never
    hides, so search never hides its page either. `engine_enabled`
    is kept (callers still pass it) but deliberately ignored; the
    disabled_when_off fields above are parity metadata only. A page
    is also visible when the user is a superadmin and the entry is
    adminOnly (the frontend shows it for isAdmin even without the
    perm)."""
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


def search_scans(db: Session, query: str, user=None) -> tuple[int, list[dict]]:
    """Same predicates as GET /scans ?search= (targets JSON cast to
    text, status, scan_type — all ilike). Per-user scoped (1.21.0)
    when `user` is given: a non-superadmin's search never surfaces
    another user's scan (the result links straight to the scan)."""
    like = f"%{query}%"
    q = (db.query(Scan)
         .filter(Scan.archived == False)  # noqa: E712
         .filter(or_(cast(Scan.targets, SAString).ilike(like),
                     cast(Scan.status, SAString).ilike(like),
                     Scan.scan_type.ilike(like)))
         .order_by(Scan.created_at.desc()))
    if user is not None:
        q = apply_owner_scope(q, Scan, db, user)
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


def search_findings(db: Session, query: str, user=None) -> tuple[int, list[dict]]:
    """Same predicates as GET /findings ?search= (template id, name,
    host, matched URL — ilike) plus the CVE branch: a CVE-shaped
    query also matches the reference/description cve path.
    Per-user scoped (1.21.0, D3) when `user` is given."""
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
    if user is not None:
        q = apply_findings_scope(q, db, user)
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


def search_reports(db: Session, query: str, user=None) -> tuple[int, list[dict]]:
    """Title or report type (ilike) — the same filter the new
    ?search= on GET /reports applies. Per-user scoped (1.21.0)
    when `user` is given."""
    like = f"%{query}%"
    q = (db.query(Report)
         .filter(Report.archived == False)  # noqa: E712
         .filter(or_(Report.title.ilike(like),
                     Report.report_type.ilike(like)))
         .order_by(Report.created_at.desc()))
    if user is not None:
        q = apply_owner_scope(q, Report, db, user)
    total = q.count()
    rows = q.limit(PER_KIND_LIMIT).all()
    return total, [_report_result(r) for r in rows]


def _drift_finding_result(finding: ConfigDriftFinding, device_label: str | None) -> dict:
    subtitle = f"{device_label or 'Unknown device'} · {finding.severity}"
    if finding.device_id:
        to = f"/config-drift?device={finding.device_id}"
    else:
        to = "/config-drift"
    return {"title": finding.change_summary, "subtitle": subtitle, "to": to}


def search_drift_findings(db: Session, query: str, user=None) -> tuple[int, list[dict]]:
    """1.29.0 Config drift: change_summary or severity (ilike),
    mirroring search_findings. Owner-scoped (1.21.0) when `user` is
    given — nightly NULL-owner findings are superadmin-only (Q11),
    exactly like GET /config-drift, so a junior never sees them in
    search either. Change summaries never carry secret values
    (phase 1), so the title is safe to show."""
    like = f"%{query}%"
    q = (db.query(ConfigDriftFinding)
         .filter(or_(ConfigDriftFinding.change_summary.ilike(like),
                     ConfigDriftFinding.severity.ilike(like)))
         .order_by(ConfigDriftFinding.created_at.desc()))
    if user is not None:
        q = apply_owner_scope(q, ConfigDriftFinding, db, user)
    total = q.count()
    rows = q.limit(PER_KIND_LIMIT).all()
    labels: dict = {}
    ids = [r.device_id for r in rows if r.device_id]
    if ids:
        for d in db.query(Device).filter(Device.id.in_(ids)).all():
            labels[d.id] = d.hostname or d.ip
    return total, [_drift_finding_result(r, labels.get(r.device_id)) for r in rows]


# show_all targets (brief §4.2): the list page with the query applied.
_SHOW_ALL_TO = {
    "device": "/inventory?search={q}",
    "scan": "/history?search={q}",
    "finding": "/vulnerabilities?search={q}",
    "report": "/reports?search={q}",
    # 1.29.0: the drift page has no free-text filter, so show-all
    # lands on the unfiltered findings list (the page IS the list).
    "drift_finding": "/config-drift",
}
_SHOW_ALL_LABEL = {
    "device": "devices",
    "scan": "scans",
    "finding": "findings",
    "report": "reports",
    "drift_finding": "drift findings",
}


def run_search(db: Session, perms: set[str], is_superadmin: bool,
               query: str, user=None) -> dict:
    """One response with all seven groups, in the fixed order. A group
    with no matches is absent; a group the user has no permission
    for is absent too (never shown empty — the user must not learn
    what exists behind a permission they lack). When `user` is given,
    the Scans/Findings/Reports/Config-drift groups are per-user scoped (1.21.0)."""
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
        # 1.29.0 Config drift findings — last, after the existing
        # kinds, so the six-kind order is untouched.
        ("drift_finding", "Config drift", "config_drift.view", search_drift_findings),
    ]
    encoded_q = quote(query)
    for kind, label, perm, fn in data_kinds:
        if perm not in perms:
            continue
        if kind in ("scan", "finding", "report", "drift_finding"):
            total, results = fn(db, query, user)
        else:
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

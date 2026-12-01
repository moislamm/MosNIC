"""1.10.0 engine registry — the nine new MosNIC engines.

One registry drives the generic run/result tables, the generic router
factory, the generic Celery task, the Updates-page rows and the generic
frontend page, so the nine engines share one code path instead of nine
forks. Engine-specific behaviour lives in the runner modules
(scanner/<engine>_runner.py) and the per-engine import parsers.

Versions (pinned in scanner/Dockerfile; re-verify at image build):
  harvester 5.0.0 (Python >=3.14 — scanner base is python:3.14-slim),
  masscan 1.3.2, amass 4.2.0 (v5 daemon broken, see brief), whatweb
  0.6.4 (git), nikto 2.6.1 (git), gobuster 3.8.2, ffuf 2.3.0,
  snmpwalk 5.9.4 / onesixtyone 0.3.4 (package reports 0.3.3),
  zmap 2.1.1 (noble apt).
  1.14.0 engine pack: prowler 5.53.0 (pip), massdns 1.1.0 (source
  build), subfinder 2.17.0 (prebuilt Go binary).

NO LIMITS (user instruction, 2026-11-29): no rate/thread/wordlist
caps anywhere. Each tool ships at its own defaults; every setting is
user-settable. UI notes about heavy settings are information only.
Targets are always the user's own network/hosts/domains: loopback,
link-local, multicast and reserved ranges stay blocked and the
1024-host cap applies to masscan/zmap target expansion.
"""
from __future__ import annotations

# slug -> spec. `table` engines get their own run+result tables
# (migration 0027); `scan` engines reuse the scans table.
ENGINE_SPECS: dict[str, dict] = {
    "harvester": {
        "label": "theHarvester", "version": "5.0.0",
        "kind": "table", "target_kind": "domain",
        "target_label": "Domain",
        "binary": "theHarvester",
        "run_table": "harvester_runs", "result_table": "harvester_results",
        "group": "OSINT — theHarvester",
        "default_sources": "certspotter,crt-name,shodanct,thc,hackertarget,rapiddns,robtex,urlscan,haveibeenpwned,hudsonrock",
        "note": "Passive OSINT only — sources are queried, the target domain itself is never contacted (except DNS lookup when -n is on).",
    },
    "amass": {
        "label": "Amass", "version": "4.2.0",
        "kind": "table", "target_kind": "domain",
        "target_label": "Domain",
        "binary": "amass",
        "run_table": "amass_runs", "result_table": "amass_subdomains",
        "group": "OSINT — Amass",
        "note": "Subdomain enumeration from passive sources. Brute-force / active modes query DNS about your own domain only.",
    },
    "whatweb": {
        "label": "WhatWeb", "version": "0.6.4",
        "kind": "table", "target_kind": "url",
        "target_label": "Target URL",
        "binary": "whatweb",
        "run_table": "whatweb_runs", "result_table": "whatweb_results",
        "group": "Web — WhatWeb",
        "note": "Identifies web technologies. Aggression 3/4 make many requests per target.",
    },
    "nikto": {
        "label": "Nikto", "version": "2.6.1",
        "kind": "table", "target_kind": "url",
        "target_label": "Target URL",
        "binary": "nikto",
        "run_table": "nikto_runs", "result_table": "nikto_results",
        "group": "Web — Nikto",
        "note": "Probes thousands of known paths per host by design (~8,000 requests). Own hosts only. Nikto reports no severity or CVSS — MosNIC assigns severity by tuning category (see runner).",
    },
    "gobuster": {
        "label": "Gobuster", "version": "3.8.2",
        "kind": "table", "target_kind": "url_or_domain",
        "target_label": "Target URL (dir/vhost) or domain (dns)",
        "binary": "gobuster",
        "run_table": "gobuster_runs", "result_table": "gobuster_results",
        "group": "Content discovery — Gobuster",
        "note": "Large wordlists take longer and make more requests — a 10,000-word list at 10 threads is roughly 10,000 requests.",
    },
    "ffuf": {
        "label": "ffuf", "version": "2.3.0",
        "kind": "table", "target_kind": "url",
        "target_label": "Target URL (must contain FUZZ)",
        "binary": "ffuf",
        "run_table": "ffuf_runs", "result_table": "ffuf_results",
        "group": "Fuzzing — ffuf",
        "note": "Auto-calibration is on by default: identical baseline responses are filtered out. Threads default 10 (ffuf's own default is 40).",
    },
    "snmp": {
        "label": "SNMP", "version": "5.9.4 / onesixtyone 0.3.4",
        "kind": "table", "target_kind": "host",
        "target_label": "Target host (IP or hostname)",
        "binary": "snmpwalk",
        "run_table": "snmp_runs", "result_table": "snmp_results",
        "group": "SNMP",
        "note": "Reads device details with SNMP. Community strings are never stored in plain text and never logged.",
    },
    "masscan": {
        "label": "Masscan", "version": "1.3.2",
        "kind": "scan", "target_kind": "targets",
        "target_label": "Targets (IPs / CIDR / ranges)",
        "binary": "masscan",
        "group": "Fast port scanning — Masscan",
        "note": "Higher rates finish faster but can flood your local network and swamp small devices (routers, cameras, printers). The rate is your choice — masscan's normal rate is 100 packets/second.",
    },
    "zmap": {
        "label": "ZMap", "version": "2.1.1",
        "kind": "scan", "target_kind": "targets",
        "target_label": "Targets (IPs / CIDR / ranges)",
        "binary": "zmap",
        "group": "Fast port scanning — ZMap",
        "note": "Designed for whole-range sweeps. A high rate can flood your local network. The rate is your choice.",
    },
    "prowler": {
        "label": "Prowler", "version": "5.53.0",
        "kind": "table", "target_kind": "cloud",
        "target_label": "Provider + account",
        "binary": "prowler",
        "run_table": "prowler_runs", "result_table": "prowler_results",
        "group": "Cloud — Prowler",
        "note": "Read-only cloud security checks (AWS / Azure / GCP). Needs a read-only credential set configured first — Prowler never runs with ambient credentials. Findings have no CVE and no CVSS is ever shown for them.",
    },
    "massdns": {
        "label": "massdns", "version": "1.1.0",
        "kind": "table", "target_kind": "domain_list",
        "target_label": "Domain or list of names",
        "binary": "massdns",
        "run_table": "massdns_runs", "result_table": "massdns_results",
        "group": "DNS — massdns",
        "note": "Bulk DNS resolver — turns a list of names into IP answers in seconds. Resolves names only; it does not scan hosts, so the 1024-host cap does not apply (max 10,000 names per run). A name that does not exist is stored as evidence, not dropped.",
    },
    "subfinder": {
        "label": "subfinder", "version": "2.17.0",
        "kind": "table", "target_kind": "domain",
        "target_label": "Domain",
        "binary": "subfinder",
        "run_table": "subfinder_runs", "result_table": "subfinder_results",
        "group": "OSINT — subfinder",
        "note": "Passive subdomain discovery from 40+ public sources — it never sends a packet to the target domain itself. Keyless sources work out of the box; keyed sources need keys in the credentials section first.",
    },
}

TABLE_ENGINES = [s for s, spec in ENGINE_SPECS.items() if spec["kind"] == "table"]
SCAN_ENGINES = [s for s, spec in ENGINE_SPECS.items() if spec["kind"] == "scan"]
ALL_ENGINES = list(ENGINE_SPECS)

# The seven RBAC keys every engine gets (uniform, harvester-brief
# tier pattern): view for all roles incl. junior; run/cancel/import/
# export/archive/delete at senior; superadmin gets all via
# ALL_PERMISSIONS.
ENGINE_ACTIONS = ("view", "run", "cancel", "import", "export", "archive", "delete")


def engine_keys(slug: str) -> list[str]:
    return [f"{slug}.{a}" for a in ENGINE_ACTIONS]


def all_engine_keys() -> list[str]:
    keys: list[str] = []
    for slug in ALL_ENGINES:
        keys.extend(engine_keys(slug))
    return keys


# Settings keys per engine (defaults live in settings.DEFAULT_SETTINGS).
# `*_enabled` defaults OFF for every engine.
ENGINE_SETTINGS: dict[str, dict[str, str]] = {
    "harvester": {
        "harvester_enabled": "false",
        "harvester_default_sources": ENGINE_SPECS["harvester"]["default_sources"],
        "harvester_limit_per_source": "500",
        "harvester_timeout_seconds": "1800",
        "harvester_dns_lookup": "false",
    },
    "masscan": {
        "masscan_enabled": "false",
        "masscan_default_rate": "100",
        # 1.10.1 item 7: 0 = no timeout (the default). The old
        # compose default of 1800 s killed long stock-rate runs.
        "masscan_timeout_seconds": "0",
    },
    "amass": {
        "amass_enabled": "false",
        "amass_timeout_minutes": "30",
        "amass_passive": "true",
        "amass_brute": "false",
        "amass_active": "false",
    },
    "whatweb": {
        "whatweb_enabled": "false",
        "whatweb_aggression": "1",
    },
    "nikto": {
        "nikto_enabled": "false",
        "nikto_tuning": "",
        "nikto_timeout_seconds": "10",
    },
    "gobuster": {
        "gobuster_enabled": "false",
        "gobuster_threads": "10",
        "gobuster_wordlist": "default",
    },
    "ffuf": {
        "ffuf_enabled": "false",
        "ffuf_threads": "10",
        "ffuf_auto_calibrate": "true",
        "ffuf_match_codes": "200,301,302,403",
        "ffuf_wordlist": "default",
    },
    "snmp": {
        "snmp_enabled": "false",
        "snmp_version": "2c",
        "snmp_timeout_seconds": "5",
        "snmp_retries": "1",
        "snmp_communities": "",
    },
    "zmap": {
        "zmap_enabled": "false",
        "zmap_default_rate": "10000",
        # 1.10.1 item 7: 0 = no timeout / no ZMap-side -t cap (the
        # defaults). The old -t default of 300 s stopped long
        # low-rate runs after 5 minutes.
        "zmap_timeout_seconds": "0",
        "zmap_max_runtime_seconds": "0",
        "zmap_cooldown_seconds": "5",
    },
    "prowler": {
        "prowler_enabled": "false",
        "prowler_default_severity": "",
        # 1.14.0: 0 = no timeout (the 1.10.1 rule — a full-account
        # scan is long and must not be killed by a stock timeout).
        "prowler_timeout_seconds": "3600",
        "prowler_providers": "aws,azure,gcp",
    },
    "massdns": {
        "massdns_enabled": "false",
        "massdns_resolvers": "system",
        "massdns_custom_resolvers": "",
        "massdns_record_types": "A,AAAA",
        # Resolve attempts per name (massdns -c, tool default 50).
        "massdns_retries": "50",
        # 0 = no timeout (the 1.10.1 rule).
        "massdns_timeout_seconds": "0",
    },
    "subfinder": {
        "subfinder_enabled": "false",
        "subfinder_all": "false",
        "subfinder_recursive": "false",
        "subfinder_sources": "",
        # 0 = no timeout (the 1.10.1 rule).
        "subfinder_timeout_seconds": "0",
    },
}


def engine_enabled_setting(slug: str) -> str:
    return f"{slug}_enabled"

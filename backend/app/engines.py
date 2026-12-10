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
        "note": "Reads device details with SNMP. Community strings are never stored in plain text and never logged. 1.27.0 Deep Discovery extends this engine in place with full MIB-group walks (interfaces, routes, ARP, bridge/FDB, VLANs, STP, LACP, PoE, ENTITY, HOST-RESOURCES, OSPF/BGP, LLDP/CDP MIBs), SNMPv3 USM and a trap listener — same engine, same tables, same nav.",
    },
    # 1.27.0 Deep Discovery (brief Rev. 4): six new table engines, one
    # listener, one service. All under the "Discovery" nav group.
    "neighbours": {
        "label": "CDP / LLDP neighbours", "version": "1.27.0",
        "kind": "table", "target_kind": "targets",
        "target_label": "Seed IPs / ranges / CIDR",
        "binary": "pysnmp",
        "run_table": "neighbour_runs", "result_table": "neighbour_results",
        "group": "Discovery — Neighbours",
        "note": "Neighbour advertisements via SNMP MIBs (primary) and raw frame capture (needs the host capture helper — without it, neighbours come from SNMP only). A CDP/LLDP advertisement is a CONFIRMED link in topology.",
    },
    "wmi": {
        "label": "Windows inventory (WMI)", "version": "1.27.0",
        "kind": "table", "target_kind": "host",
        "target_label": "Target host (IP or hostname)",
        "binary": "pywinrm / impacket",
        "run_table": "wmi_runs", "result_table": "wmi_results",
        "group": "Discovery — WMI",
        "note": "Windows inventory over WinRM/CIM first, WMI/DCOM fallback, PowerShell remoting last resort. Read-only. Needs a Windows account from the vault — a host that answers no transport says so plainly.",
    },
    # 1.28.0 authenticated deep scan (brief §3.1): the Linux
    # equivalent of WMI — packages, services, SSH server config and
    # listening services over paramiko, password auth only.
    "ssh": {
        "label": "Linux inventory (SSH)", "version": "1.28.0",
        "kind": "table", "target_kind": "host",
        "target_label": "Target host (IP or hostname)",
        "binary": "paramiko",
        "run_table": "ssh_runs", "result_table": "ssh_results",
        "group": "Discovery — SSH",
        "note": "Linux inventory over SSH. Read-only. Needs an SSH credential from the vault — password only in v1 (Q5). A host that answers no SSH says so plainly; an unknown host key is recorded and the host refused until the key is accepted once.",
    },
    "sweep": {
        "label": "LAN sweep", "version": "1.27.0",
        "kind": "table", "target_kind": "targets",
        "target_label": "IPs / ranges / CIDR",
        "binary": "icmp / snmp",
        "run_table": "sweep_runs", "result_table": "sweep_results",
        "group": "Discovery — Sweep",
        "note": "Fast census: who is alive, what answers, what names resolve, which DHCP leases exist. ARP data comes from SNMP table polling (a direct ARP sweep is not visible from this container) — every ARP row is labelled with its source.",
    },
    "zeroconf": {
        "label": "mDNS / Bonjour + SSDP", "version": "1.27.0",
        "kind": "table", "target_kind": "targets",
        "target_label": "Listen segment (CIDR)",
        "binary": "scapy (host helper)",
        "run_table": "zeroconf_runs", "result_table": "zeroconf_results",
        "group": "Discovery — mDNS / SSDP",
        "note": "Advertised services and devices that never answer a scan. Multicast does not reach this container — without the host capture helper this reports 'not visible from this container' and offers no results, never an empty network.",
    },
    "banner": {
        "label": "SSH / HTTP banner", "version": "1.27.0",
        "kind": "table", "target_kind": "host",
        "target_label": "Target host (IP or hostname)",
        "binary": "paramiko",
        "run_table": "banner_runs", "result_table": "banner_results",
        "group": "Discovery — Banner",
        "note": "Fingerprinting without logging in: SSH banner + host-key fingerprint, HTTP title/server/favicon hash. No login is ever attempted here.",
    },
    "flow": {
        "label": "NetFlow / sFlow / IPFIX listener", "version": "1.27.0",
        "kind": "listener", "target_kind": "none",
        "target_label": "Listener — exporters point at MosNIC",
        "binary": "udp-listener",
        "group": "Discovery — Flow",
        "note": "Flow records enrich topology as OBSERVED traffic — they never replace SNMP/CDP/LLDP truth and never create a device. Point exporters at this host (NetFlow 2055, sFlow 6343, IPFIX 4739). Bounded ring: oldest records drop first.",
    },
    "firewall": {
        "label": "Firewall Discovery (OPNsense)", "version": "1.27.0",
        "kind": "table", "target_kind": "host",
        "target_label": "Target host (IP or hostname)",
        "binary": "opnsense-api",
        "run_table": "firewall_runs", "result_table": "firewall_results",
        "group": "Discovery — Firewall",
        "note": "Fingerprints the picked vendor (OPNsense, Palo Alto, FortiOS, ASA, FTD, SRX, Check Point, Sophos, SonicWall, WatchGuard, Meraki MX, pfSense) and pulls rules/NAT/objects/VPN read-only via API, then SNMP, then SSH. Read-only always — MosNIC never pushes, edits, deletes or reorders a rule. Rule/NAT/VPN detail is senior/manager/superadmin only.",
    },
    "correlation": {
        "label": "Correlation Engine", "version": "1.27.0",
        "kind": "service", "target_kind": "none",
        "target_label": "No target — runs on every ingest + on demand",
        "binary": "correlation",
        "group": "Discovery — Correlation",
        "note": "Merges every engine's evidence into one device record, cross-checks IP/MAC/hostname/neighbour, and opens conflicts for review. Also runs standalone like Netdisco. Auto-resolve is OFF in v1 — every conflict waits for a human.",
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
    # 1.18.0: syslog ingest — the INBOUND log collector (devices send
    # logs TO MosNIC). kind "ingest" is deliberately neither "scan"
    # nor "table": it has no runs/results tables, so _running_count
    # and TABLE_ENGINES skip it, while GET /engines still lists it
    # (the nav's disabledWhenOff: 'syslog_ingest' reads that endpoint)
    # and its nine RBAC keys already match the engine pattern
    # (view/run/cancel/import/export/archive/delete + manage/review).
    # Its settings live in settings.DEFAULT_SETTINGS, not
    # ENGINE_SETTINGS — the per-source thresholds and owned networks
    # are not engine defaults.
    "syslog_ingest": {
        "label": "Syslog ingest", "version": "1.18.0",
        "kind": "ingest", "target_kind": "none",
        "target_label": "Log sources (your own devices)",
        "binary": "rsyslog",
        "group": "Logs — Syslog ingest",
        "note": "Collects syslog from your own devices (OPNsense, Suricata, Unbound, AegisFW or anything that speaks syslog) into per-minute rollups — raw lines are never kept past 24 hours. Owned networks decide what counts as yours.",
    },
    # 1.32.0 NetExec (netexec-brief.md): Windows / AD auditor.
    # Table engine, host_list targets, tiers check/prove/full gated
    # by pentest.netexec.* keys in the factory. Off by default;
    # credentials are transient / vault-only, never on the run row.
    "netexec": {
        "label": "NetExec", "version": "1.5.1",
        "kind": "table", "target_kind": "host_list",
        "target_label": "Computers (IPs, hostnames or CIDR, comma/space separated)",
        "binary": "nxc",
        "run_table": "netexec_runs", "result_table": "netexec_results",
        "group": "Windows / AD — NetExec",
        "note": "Windows / Active Directory auditor: fingerprints SMB and related services, lists what a login can see, and (Full tier only) checks for weak passwords. Own network only. Prove/Full try logins and are logged on the target; Full spraying can lock accounts. Credentials are never stored on a run, in a report or in an export.",
    },
    # 1.33.0 BloodHound CE (bloodhound-brief.md): Active Directory
    # attack-path map. Table engine, domain targets from the
    # bloodhound_domains table only, Passive/read-only (it reads the
    # directory; it never writes to AD, tries a login against a
    # service, or dumps credentials). Off by default; scope +
    # sensitivity keys gate collects/questions in the factory.
    "bloodhound": {
        "label": "BloodHound CE", "version": "9.10.1",
        "kind": "table", "target_kind": "bloodhound_domain",
        "target_label": "Domain (from the BloodHound domains table)",
        "binary": "bloodhound-ce-python",
        "run_table": "bloodhound_runs", "result_table": "bloodhound_results",
        "group": "Passive Discovery — BloodHound",
        "note": "Passive/read-only Active Directory map: collects who can do what to whom in your own domain (bloodhound-ce-python 1.9.1), ingests into BloodHound CE 9.10.1 + Neo4j on the internal network only, and answers plain-language questions. The graph is a complete map of who can become Domain Admin — executive reports carry counts only, never names or paths. Use a read-only domain account, never a Domain Admin credential.",
    },
    # 1.34.0 Traceroute: native bounded probes in scanner; sends packets.
    "traceroute": {
        "label": "Traceroute", "version": "native-1.34.0",
        "kind": "table", "target_kind": "traceroute_destination",
        "target_label": "Destination (one hostname, IP or http(s) URL)",
        "binary": "native",
        "run_table": "traceroute_runs", "result_table": "traceroute_hops",
        "group": "Passive Discovery — Traceroute",
        "note": "Shows the hop-by-hop path to one destination and measures reply latency, jitter and probe-reply loss. It sends probe packets (ICMP, UDP, TCP, HTTP/HTTPS port presets or DNS); public destinations need the public setting, permission and confirmation. Silent hops are shown honestly as no reply.",
    },
    # 1.29.0: config drift — the nightly config-collection service.
    # kind "ingest" is deliberately neither "scan" nor "table": it
    # has no runs/results tables in ENGINE_SPECS, so _running_count
    # and TABLE_ENGINES skip it, while GET /engines still lists it
    # (the nav's disabledWhenOff: 'config_drift' reads that endpoint)
    # — the syslog_ingest precedent (1.18.0). The drift run is
    # nightly + per-device, not a target-scoped scan, so the factory's
    # target_kind model does not fit; drift has its own router
    # (api/v1/config_drift.py) with an engine-shaped UI. The user
    # must not be able to tell the difference (brief Rev. 2 point 6).
    "config_drift": {
        "label": "Config drift", "version": "1.29.1",
        "kind": "ingest", "target_kind": "none",
        "target_label": "Devices (your own network gear)",
        "binary": "netmiko / httpx (phase 2 collectors)",
        "group": "Discovery — Config drift",
        "note": "Nightly config collection from network gear (switches, firewalls, routers, wireless controllers, cloud network config) — compares each device's config with its approved baseline and opens a drift finding when it changed. Read-only only (Mo's Q15 answer, 2026-12-04): no restore in v1 — download a stored copy and push it by hand if ever needed.",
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
ENGINE_ENABLED_KEY: dict[str, str] = {
    # 1.30.5 NetFlow (netflow-brief.md §6.2, Rev. 2): ONE toggle owns
    # both the listener and the aggregation, and it is
    # traffic_enabled — NOT flow_enabled. Every live reader of an
    # engine's enabled state must go through engine_enabled_key()
    # below, so the flow engine can never be read from the dormant
    # flow_enabled row (migration 0046 keeps that row only as
    # history). Without this, GET /engines and the Deep Discovery
    # dashboard-tab row would grey the flow engine out (or in) on a
    # value nothing else honours.
    "flow": "traffic_enabled",
}


def engine_enabled_key(slug: str) -> str:
    """The settings key that says whether engine `slug` is on.
    Normally `<slug>_enabled`; see ENGINE_ENABLED_KEY for the
    exceptions (currently only "flow" -> "traffic_enabled")."""
    return ENGINE_ENABLED_KEY.get(slug, f"{slug}_enabled")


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
        # 1.27.0 Deep Discovery: MIB groups (all on), v3 default user
        # (vault ref), trap listener, poll interval.
        "snmp_mib_groups": "system,interfaces,ip,arp,bridge,vlan,stp,lacp,poe,lldp-cdp,ospf-bgp,host-resources,wireless",
        "snmp_v3_default_user": "",
        "snmp_trap_listener": "false",
        "snmp_trap_port": "162",
        "snmp_poll_minutes": "5",
    },
    # 1.27.0 Deep Discovery settings (code default false for every
    # *_enabled — toggles are switched ON live at deploy verification,
    # the 1.10.0 pattern).
    "neighbours": {
        "neighbours_enabled": "false",
        "neighbours_cdp": "true",
        "neighbours_lldp": "true",
        "neighbours_capture_helper": "false",
        "neighbours_max_hops": "3",
        "neighbours_max_hosts": "256",
    },
    "wmi": {
        "wmi_enabled": "false",
        "wmi_domain": "",
        "wmi_username": "",
        "wmi_transport_preference": "winrm,dcim,psremoting",
        "wmi_timeout_seconds": "20",
    },
    # 1.28.0 SSH collector (brief §3.1/§3.6): connect 10 s,
    # per-command 30 s. No password lives in settings — the SSH
    # credential is a vault row (kind ssh_password). 1.30.1 D3: the
    # ssh_accepted_host_keys store was deleted (Mo 2026-12-05) — the
    # collector ignores host checks per the §0.5 override and never
    # read it; each run records the presented fingerprint instead.
    "ssh": {
        "ssh_enabled": "false",
        "ssh_connect_timeout_seconds": "10",
        "ssh_command_timeout_seconds": "30",
    },
    "sweep": {
        "sweep_enabled": "false",
        "sweep_arp": "true",
        "sweep_icmp": "true",
        "sweep_dns": "true",
        "sweep_netbios": "true",
        "sweep_dhcp": "true",
        "sweep_seeds": "",
        "sweep_exclusions": "",
        "sweep_max_hosts": "1024",
    },
    "zeroconf": {
        "zeroconf_enabled": "false",
        "zeroconf_listen_seconds": "30",
    },
    "banner": {
        "banner_enabled": "false",
        "banner_ssh_ports": "22",
        "banner_http_ports": "80,443,8080,8443",
    },
    # 1.30.5 NetFlow traffic analysis (netflow-brief.md §6.2, Rev. 2):
    # ONE toggle owns both the listener and the aggregation.
    # traffic_enabled is it; flow_enabled / flow_retention_days /
    # flow_max_rows are dormant history after migration 0046 (which
    # copies their live values onto traffic_enabled /
    # traffic_raw_retention_hours / traffic_raw_cap_rows). The Flow
    # section keeps only the listener ports. traffic_collector_port
    # is deliberately NOT a setting — flow_ports already owns the
    # ports (2055/6343/4739); a second port setting would be the
    # same silent-duplicate trap as the second toggle.
    # traffic_raw_* defaults map onto the live ring exactly (7 days
    # / 1,000,000 rows), they do not replace it — brief §3.3.
    "flow": {
        "flow_ports": "2055,6343,4739",
    },
    "traffic": {
        "traffic_enabled": "false",
        "traffic_5m_retention_days": "90",
        "traffic_hourly_retention_days": "365",
        "traffic_raw_retention_hours": "168",
        "traffic_raw_cap_rows": "1000000",
        "traffic_ioc_matching": "true",
    },
    "correlation": {
        "correlation_enabled": "false",
        # Rev. 3: auto-resolve is OFF entirely in v1 — keep the
        # per-type flag defaulting OFF, do not delete the mechanism.
        "correlation_auto_resolve_dhcp_churn": "false",
        "correlation_disappeared_polls": "3",
        "correlation_run_on_ingest": "true",
    },
    "firewall": {
        "firewall_enabled": "false",
        "firewall_vendor": "opnsense",
        # 1.31.0: per-device vendor pick (Mo picks per box), JSON
        # map of device id or IP -> vendor slug. No migration.
        "firewall_vendor_by_device": "{}",
        "firewall_collection": "api,snmp,ssh",
        "firewall_unused_days": "30",
        "firewall_poll_minutes": "60",
    },
    "discovery_poll": {
        "discovery_poll_enabled": "false",
        "discovery_poll_interval_minutes": "5",
        "discovery_poll_targets": "",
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
    # 1.32.0 NetExec (brief §2.9/§3.5): off by default, check tier
    # default, spray limits are defaults (not caps — user-settable
    # in Advanced with the lockout warning), 0 timeout = no timeout.
    "netexec": {
        "netexec_enabled": "false",
        "netexec_default_tier": "check",
        "netexec_default_threads": "0",
        "netexec_timeout_seconds": "0",
        "netexec_spray_gfail_limit": "3",
        "netexec_spray_ufail_limit": "3",
        "netexec_spray_fail_limit": "10",
        "netexec_spray_jitter_seconds": "0",
        "netexec_wordlist": "default",
    },
    # 1.33.0 BloodHound CE (brief §2.9): off by default, dc_only
    # default scope, schedule off, Neo4j heap 512m (mirrored into
    # compose via BLOODHOUND_NEO4J_HEAP — changing it needs a
    # container recreate), 0 timeout = no timeout, throttle 0 =
    # collector default (bloodhound-ce-python has no throttle flag;
    # the value is validated and recorded, never invented as a flag).
    "bloodhound": {
        "bloodhound_enabled": "false",
        "bloodhound_default_scope": "dc_only",
        "bloodhound_schedule": "off",
        "bloodhound_neo4j_heap": "512m",
        "bloodhound_timeout_seconds": "0",
        "bloodhound_collect_throttle_ms": "0",
    },
    "traceroute": {
        "traceroute_enabled": "false",
        "traceroute_public_enabled": "false",
        "traceroute_default_probe_type": "https",
        "traceroute_default_max_hops": "30",
        "traceroute_default_probes_per_hop": "10",
        "traceroute_default_timeout_seconds": "2",
        "traceroute_default_interval_ms": "50",
        "traceroute_default_packet_size": "64",
        "traceroute_paris_mode": "true",
        "traceroute_reverse_dns": "true",
    },
    # 1.29.0 Config drift (brief §8.3, Rev. 4 point 4): the kill-switch
    # defaults ON (unlike every other engine — the brief decides it),
    # nightly at 03:30, retention 90 days flat (Mo's Q7 answer).
    # Changing the hour/minute needs a scheduler restart (the
    # VULN_UPDATE_HOUR precedent); the Settings page says so. These
    # keys flow into settings.DEFAULT_SETTINGS via the merge in
    # settings.py (line ~388) AND are listed there literally too, so
    # a future merge change can never 400 a drift save (the 1.28.0
    # Bug 2 lesson, now a hard rule).
    "config_drift": {
        "config_drift_enabled": "true",
        "config_drift_hour": "3",
        "config_drift_minute": "30",
        "config_drift_retention_days": "90",
    },
}

# 1.30.11 Master Scan (brief §8.2): the master-scan settings. NOT an
# ENGINE_SETTINGS entry — Master Scan is not an engine slug (it has
# no run/result tables of its own), so it must not appear in the
# engine lists; settings.py merges this dict into DEFAULT_SETTINGS
# beside ENGINE_SETTINGS instead. Handoff defaults are the §4 table
# defaults (R15/R16 ON, R17–R20 OFF/not wired, R7/R11 OFF).
MASTER_SCAN_SETTINGS: dict[str, str] = {
    "masterscan_enabled": "false",
    "masterscan_default_mode": "smart",
    "masterscan_default_fast_scanner": "masscan",
    "masterscan_max_parallel_stages": "3",
    # Wall-clock safety bound in hours (brief §8.2 — labelled as
    # such, same language as the ZMap hard timeout).
    "masterscan_timeout_hours": "12",
    "masterscan_handoff_r1": "true",
    "masterscan_handoff_r2": "true",
    "masterscan_handoff_r3": "true",
    "masterscan_handoff_r4": "true",
    "masterscan_handoff_r5": "true",
    "masterscan_handoff_r6": "true",
    "masterscan_handoff_r7": "false",
    "masterscan_handoff_r8": "true",
    "masterscan_handoff_r9": "true",
    "masterscan_handoff_r10": "true",
    "masterscan_handoff_r11": "false",
    "masterscan_handoff_r12": "true",
    "masterscan_handoff_r13": "true",
    "masterscan_handoff_r14": "true",
    "masterscan_handoff_r15": "true",
    "masterscan_handoff_r16": "true",
    # R17/R18 are OFF and NOT WIRED (Prowler needs a cloud
    # credential that does not exist; Wifite is not built).
    # R19 (NetExec, 1.32.0) and R20 (BloodHound, 1.33.0) ARE wired
    # but OFF by default: R19 check tier only, preset P1, never a
    # credential; R20 dc_only only, no credential in the plan (the
    # domain's saved credential set is resolved at stage creation,
    # and the stage is skipped with a note when none exists).
    "masterscan_handoff_r17": "false",
    "masterscan_handoff_r18": "false",
    "masterscan_handoff_r19": "false",
    "masterscan_handoff_r20": "false",
}

# The §4 handoff rule ids, in evaluation order.
MASTER_SCAN_RULES = [f"R{i}" for i in range(1, 21)]

# Rules that are not wired in v1 (brief §4 R17–R20): enabling one in
# a plan is refused at validation, and the poller never fires them.
MASTER_SCAN_UNWIRED_RULES = frozenset({"R17", "R18"})

# Engines a master scan may stage (brief §3/§4): the table + scan
# engines that fit the on-demand stage model, plus Nmap (which is
# not in ENGINE_SPECS — it lives in the scan machinery). Prowler
# (R17, cloud — not a host/domain chain) and the Deep Discovery
# continuous collectors (neighbours, wmi, sweep, zeroconf, banner,
# flow, correlation, firewall, config_drift, syslog_ingest) are NOT
# stage engines in v1.
MASTER_SCAN_ENGINES = ("harvester", "amass", "subfinder", "massdns",
                       "masscan", "zmap", "nmap", "whatweb", "nikto",
                       "gobuster", "ffuf", "snmp", "netexec",
                       "bloodhound")

# Canonical chain order (§4.1) — the default stage order in
# sequential/smart mode, filtered to the picked engines.
MASTER_SCAN_CHAIN_ORDER = ("harvester", "amass", "subfinder", "massdns",
                           "masscan", "zmap", "nmap", "whatweb", "nikto",
                           "gobuster", "ffuf", "snmp", "netexec",
                           "bloodhound")

# Default handoff toggles (§4 table), mirroring MASTER_SCAN_SETTINGS.
MASTER_SCAN_HANDOFF_DEFAULTS: dict[str, bool] = {
    f"R{i}": MASTER_SCAN_SETTINGS[f"masterscan_handoff_r{i}"] == "true"
    for i in range(1, 21)
}

# Web ports that make R4 fire (brief §4 R4).
MASTER_SCAN_WEB_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8888, 9000})
MASTER_SCAN_WEB_SERVICES = frozenset(
    {"http", "https", "http-proxy", "http-alt", "https-alt"})


def engine_enabled_setting(slug: str) -> str:
    return f"{slug}_enabled"

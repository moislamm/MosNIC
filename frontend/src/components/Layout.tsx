import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { api, listEngines, type EngineInfo } from '../api/client'
import { fetchMyAvatarUrl } from '../api/dashboard'
import { applyTheme, currentTheme, isDarkTheme, storedTheme, subscribeTheme, toggleTheme, type ThemeId } from '../theme'
import type { AppVersionInfo } from '../api/types'
import GlobalSearch from './GlobalSearch'
import CveWatchFeed from './CveWatchFeed'
import { HelpGuideProvider } from './HelpGuide'

const iconPaths: Record<string, string> = {
  dashboard: 'M3 12l9-9 9 9M5 10v10h5v-6h4v6h5V10',
  scan: 'M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z',
  live: 'M13 2L3 14h7l-1 8 10-12h-7l1-8z',
  history: 'M12 8v4l3 3M21 12a9 9 0 11-9-9 9 9 0 019 9z',
  inventory: 'M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2',
  ports: 'M8 9l3 3-3 3M13 15h3M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  services: 'M4 7h16M4 12h16M4 17h10',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 15h.01',
  reports: 'M9 17v-6M15 17V7M3 21h18M5 3h14',
  schedules: 'M8 7V3M16 7V3M3 11h18M5 5h14a2 2 0 012 2v14a2 2 0 01-2 2H5a2 2 0 01-2-2V7a2 2 0 012-2z',
  profiles: 'M12 3l2.4 4.9 5.4.8-3.9 3.8.9 5.4-4.8-2.5-4.8 2.5.9-5.4L4.2 8.7l5.4-.8L12 3z',
  bell: 'M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9M10.3 21a2 2 0 003.4 0',
  users: 'M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75',
  logs: 'M4 6h16M4 12h16M4 18h10',
  settings: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z',
  health: 'M22 12h-4l-3 9L9 3l-3 9H2',
  update: 'M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3',
  topology: 'M12 3a2 2 0 100 4 2 2 0 000-4zM5 21a2 2 0 100-4 2 2 0 000 4zM19 21a2 2 0 100-4 2 2 0 000 4zM12 7v3M12 10l-5.5 6M12 10l5.5 6',
  tags: 'M20.59 13.41l-7.17 7.17a2 2 0 01-2.83 0L2 12V2h10l8.59 8.59a2 2 0 010 2.82zM7 7h.01',
  help: 'M9.09 9a3 3 0 015.83 1c0 2-3 3-3 3M12 17h.01M12 22a10 10 0 100-20 10 10 0 000 20z',
  rss: 'M4 11a9 9 0 019 9M4 4a16 16 0 0116 16M5 19h.01',
}

function Icon({ name, className = 'h-5 w-5' }: { name: string; className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={iconPaths[name] || iconPaths.dashboard} />
    </svg>
  )
}

export const NAV_ITEMS: { to: string; label: string; icon: string; perm: string; adminOnly?: boolean; disabledWhenOff?: string; disabledWhenSettingOff?: string; hiddenWhenSettingOff?: string; desc?: string }[] = [
  { to: '/', label: 'Dashboard', icon: 'dashboard', perm: 'dashboard.view' },
  { to: '/scans/new', label: 'New Scan', icon: 'scan', perm: 'scans.create' },
  { to: '/scans', label: 'Live Scans', icon: 'live', perm: 'scans.view' },
  { to: '/history', label: 'Scan History', icon: 'history', perm: 'scans.view' },
  { to: '/inventory', label: 'Inventory', icon: 'inventory', perm: 'inventory.view' },
  { to: '/tags', label: 'Tags & classes', icon: 'tags', perm: 'inventory.view' },
  { to: '/ports', label: 'Port Explorer', icon: 'ports', perm: 'inventory.view' },
  { to: '/services', label: 'Service Discovery', icon: 'services', perm: 'inventory.view' },
  { to: '/timeline', label: 'Timeline', icon: 'history', perm: 'inventory.view' },
  { to: '/topology', label: 'Topology', icon: 'topology', perm: 'inventory.view' },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: 'shield', perm: 'findings.view' },
  // 1.30.13 CVE watch: the full feed behind the header dropdown.
  // Not an engine — no toggle, so no greyed-out state; hidden
  // without findings.view like Vulnerabilities beside it.
  { to: '/cve-watch', label: 'CVE watch', icon: 'rss', perm: 'findings.view', desc: 'New CVEs for your watched vendors and products' },
  // 1.28.0 patch tracking: core inventory data, not an engine — no
  // engine toggle. The item greys out when the patch_tracking_enabled
  // setting is off instead (disabledWhenSettingOff reads GET /settings,
  // the patch-tracking brief §7 precedent). 1.30.1 D1: one rule for
  // every off engine — greyed out, never hidden.
  { to: '/patches', label: 'Patch tracking', icon: 'update', perm: 'patch.view', disabledWhenSettingOff: 'patch_tracking_enabled', desc: 'Which devices are behind on updates, and the CVE that makes it urgent' },
  { to: '/exposure', label: 'External Exposure', icon: 'shield', perm: 'findings.view' },
  // 1.10.0 engines: one page per engine, each
  // guarded by its own <engine>.view permission. 1.30.1 D1: every
  // engine row carries disabledWhenOff, so an off engine greys out
  // in the nav (its page shows the disabled banner) instead of
  // vanishing — the single rule for all engines.
  // 1.17.3: Nmap has no engine page of its own — it IS the New Scan
  // flow, so /nmap renders the same NewScan component (see App.tsx).
  // Engine rows carry a one-line desc AFTER perm/disabledWhenOff
  // on the same line so the parity test's to/label regex keeps
  // parsing the row. 1.30.12: the D5 subgroup headings are gone —
  // engines are grouped by mode (Passive/Active Discovery).
  // 1.30.11 Master Scan: one run chaining every tool in turn, with
  // one combined report. Unlike the engines (1.30.1 D1 greyed-out
  // rule), the master scan HIDES its nav item when masterscan_enabled
  // is off (brief §8.2) — hiddenWhenSettingOff is read by isVisible
  // below, against GET /settings.
  { to: '/master-scans', label: 'Master Scan', icon: 'scan', perm: 'masterscan.view', hiddenWhenSettingOff: 'masterscan_enabled', desc: 'Run every tool in turn against your targets — one scan, one report' },
  // 1.30.12 engine re-arrangement: mode entries are distinct routes
  // rendering NewScan with that mode pre-selected (see App.tsx /
  // NewScan preset). The nav perm is the mode's own permission, so an
  // entry the user cannot run is hidden exactly like an engine page
  // they cannot view; pre-selection never bypasses the toggle's own
  // permission/confirmation gates. Nuclei (Full) joined in 1.33.1
  // (Active Discovery); no ZAP (Passive scan) row — not built.
  { to: '/nuclei-safe', label: 'Nuclei (Safe)', icon: 'shield', perm: 'vuln.run', desc: 'Nuclei checks for known weaknesses — safe templates only, no exploitation' },
  { to: '/nuclei-full', label: 'Nuclei (Full)', icon: 'scan', perm: 'vuln.nuclei.full', desc: 'Nuclei including intrusive templates — confirmation required, can disrupt' },
  { to: '/zap-active', label: 'ZAP (Active scan)', icon: 'scan', perm: 'pentest.zap', desc: 'Website attack probes at low strength, after spider and passive scan' },
  { to: '/metasploit-check', label: 'Metasploit (Check)', icon: 'shield', perm: 'pentest.metasploit.check', desc: 'Auxiliary probes only — checks for a weakness, opens no session' },
  { to: '/metasploit-prove', label: 'Metasploit (Prove)', icon: 'scan', perm: 'pentest.metasploit.prove', desc: 'Runs exploits to prove a weakness is real — confirmation required' },
  { to: '/metasploit-full', label: 'Metasploit (Full)', icon: 'scan', perm: 'pentest.metasploit.full', desc: 'Full exploitation with sessions — confirmation required, can disrupt' },
  { to: '/default-creds', label: 'Default credentials', icon: 'shield', perm: 'vuln.run', desc: 'Tries a small set of well-known default logins on open services' },
  // 1.32.0 NetExec: active login-testing, so Active Discovery.
  // Greyed out while off (disabledWhenOff reads GET /engines).
  { to: '/netexec', label: 'NetExec', icon: 'shield', perm: 'netexec.view', disabledWhenOff: 'netexec', desc: 'Windows / AD checks in plain language — shares, users and weak logins' },
  { to: '/nmap', label: 'Nmap', icon: 'scan', perm: 'scans.create', desc: 'Port and service scan — the thorough one, host by host' },
  { to: '/harvester', label: 'theHarvester', icon: 'scan', perm: 'harvester.view', disabledWhenOff: 'harvester', desc: 'Gathers emails, names and hosts about a domain from public sources' },
  { to: '/masscan', label: 'Masscan', icon: 'ports', perm: 'masscan.view', disabledWhenOff: 'masscan', desc: 'Very fast port scan — whole subnets in seconds' },
  { to: '/amass', label: 'Amass', icon: 'topology', perm: 'amass.view', disabledWhenOff: 'amass', desc: 'Finds subdomains and maps the attack surface of an organisation' },
  { to: '/whatweb', label: 'WhatWeb', icon: 'services', perm: 'whatweb.view', disabledWhenOff: 'whatweb', desc: 'Identifies what a website is built with' },
  { to: '/nikto', label: 'Nikto', icon: 'shield', perm: 'nikto.view', disabledWhenOff: 'nikto', desc: 'Checks a web server for known problems' },
  { to: '/gobuster', label: 'Gobuster', icon: 'scan', perm: 'gobuster.view', disabledWhenOff: 'gobuster', desc: 'Finds hidden files, folders and subdomains on a website' },
  { to: '/ffuf', label: 'ffuf', icon: 'scan', perm: 'ffuf.view', disabledWhenOff: 'ffuf', desc: 'Fast web fuzzer — finds hidden pages and parameters' },
  { to: '/snmp', label: 'SNMP', icon: 'health', perm: 'snmp.view', disabledWhenOff: 'snmp', desc: 'Reads device details over SNMP' },
  { to: '/zmap', label: 'ZMap', icon: 'ports', perm: 'zmap.view', disabledWhenOff: 'zmap', desc: 'One port across whole networks, very fast' },
  // 1.27.0 Deep Discovery: one item per method, each gated by its
  // <slug>.view permission. 1.30.1 D1: the hide-when-off rule is
  // gone — an off method greys out in the nav (disabledWhenOff reads
  // GET /engines) and its page shows the disabled banner, like the
  // 1.10.0 engines. Correlation has no engine toggle; it follows
  // correlation_enabled via disabledWhenSettingOff instead.
  { to: '/neighbours', label: 'Neighbours', icon: 'topology', perm: 'neighbours.view', disabledWhenOff: 'neighbours', desc: 'CDP / LLDP neighbours — confirmed links in the topology' },
  { to: '/wmi', label: 'WMI', icon: 'services', perm: 'wmi.view', disabledWhenOff: 'wmi', desc: 'Windows inventory over WMI / WinRM / CIM' },
  // 1.33.0 BloodHound CE: read-only AD mapping, so Passive
  // Discovery, after WMI. Greyed out while off (disabledWhenOff).
  { to: '/bloodhound', label: 'BloodHound', icon: 'topology', perm: 'bloodhound.view', disabledWhenOff: 'bloodhound', desc: 'Active Directory map — who can become Domain Admin, in plain language' },
  // 1.34.0 Traceroute: diagnostic probing, so Passive Discovery
  // with the sends-probes caveat in the description. Greyed out
  // while off (disabledWhenOff).
  { to: '/traceroute', label: 'Traceroute', icon: 'topology', perm: 'traceroute.view', disabledWhenOff: 'traceroute', desc: 'Traffic path hop by hop — sends probe packets, exploits nothing' },
  // 1.28.0 SSH collector: Linux inventory over SSH — the Linux
  // equivalent of WMI. Same disabledWhenOff pattern as the other Deep
  // Discovery engines: greyed out while the engine is toggled off.
  { to: '/ssh', label: 'SSH', icon: 'services', perm: 'ssh.view', disabledWhenOff: 'ssh', desc: 'Linux inventory over SSH — packages, services and configs, read-only' },
  { to: '/sweep', label: 'LAN sweep', icon: 'scan', perm: 'sweep.view', disabledWhenOff: 'sweep', desc: 'ARP + ICMP + DNS + NetBIOS + DHCP census of the LAN' },
  { to: '/zeroconf', label: 'mDNS / SSDP', icon: 'services', perm: 'zeroconf.view', disabledWhenOff: 'zeroconf', desc: 'Advertised services — mDNS / Bonjour and SSDP / UPnP' },
  { to: '/banner', label: 'Banner', icon: 'logs', perm: 'banner.view', disabledWhenOff: 'banner', desc: 'SSH and HTTP(S) banners and host-key fingerprints, no login' },
  { to: '/flow', label: 'Flow', icon: 'health', perm: 'flow.view', disabledWhenOff: 'flow', desc: 'NetFlow / sFlow / IPFIX listener — observed traffic only' },
  { to: '/correlation', label: 'Correlation', icon: 'shield', perm: 'correlation.view', disabledWhenSettingOff: 'correlation_enabled', desc: 'Cross-checked devices — conflicts waiting for your decision' },
  { to: '/firewall', label: 'Firewall', icon: 'shield', perm: 'firewall.view', disabledWhenOff: 'firewall', desc: 'OPNsense firewall discovery — rules, NAT, objects, VPN (read-only)' },
  // 1.14.0 engine pack. 1.30.1 D1: the old hide-when-off rule
  // (the Master Scan pattern, brief §1) is gone — these rows grey
  // out like every other engine now. `disabledWhenOff` names the
  // engine slug; Layout reads GET /engines.
  { to: '/prowler', label: 'Prowler', icon: 'shield', perm: 'prowler.view', disabledWhenOff: 'prowler', desc: 'Checks cloud accounts for misconfiguration — AWS, Azure and GCP, read-only' },
  { to: '/massdns', label: 'massdns', icon: 'services', perm: 'massdns.view', disabledWhenOff: 'massdns', desc: 'Resolves thousands of names to IP addresses at once' },
  { to: '/subfinder', label: 'subfinder', icon: 'topology', perm: 'subfinder.view', disabledWhenOff: 'subfinder', desc: 'Finds subdomains from public sources, without touching the target' },
  { to: '/reports', label: 'Reports', icon: 'reports', perm: 'reports.view' },
  { to: '/reports/branding', label: 'Report Branding', icon: 'reports', perm: 'reports.view' },
  { to: '/reports/scheduled', label: 'Scheduled Reports', icon: 'reports', perm: 'reports.view' },
  { to: '/integrations', label: 'API', icon: 'settings', perm: 'dashboard.view' },
  { to: '/netbox', label: 'NetBox', icon: 'inventory', perm: 'inventory.view' },
  // 1.10.7 ARP sync: hidden when the user lacks arpsync.view (the
  // nav follows the permission; ARP sync has no engine toggle, so
  // the 1.30.1 D1 greyed-out rule does not apply to it).
  { to: '/arp-sync', label: 'ARP sync', icon: 'health', perm: 'arpsync.view' },
  // 1.29.0 Config drift: greys out when the engine is off
  // (disabledWhenOff reads GET /engines, which lists the
  // config_drift spec — 1.30.1 D1) and without config_drift.view.
  // 1.30.12: Passive Discovery group.
  { to: '/config-drift', label: 'Config drift', icon: 'health', perm: 'config_drift.view', disabledWhenOff: 'config_drift', desc: 'What changed on your network gear since the approved baseline' },
  // 1.12.0 syslog / SIEM: same pattern — hidden without syslog.view.
  { to: '/syslog', label: 'Syslog / SIEM', icon: 'logs', perm: 'syslog.view' },
  // RADIUS server (1.37.0): Administration; off by default,
  // no ports published until explicitly enabled.
  { to: '/radius-server', label: 'RADIUS server', icon: 'shield', perm: 'radius_server.view' },
  { to: '/tacacs-server', label: 'TACACS+ server', icon: 'shield', perm: 'tacacs.view' },
  // 1.18.0 syslog ingest (INBOUND log collection — the receiver).
  // Greys out when the engine is off (disabledWhenOff reads
  // GET /engines, which lists the syslog_ingest spec — 1.30.1 D1)
  // and without syslog_ingest.view.
  { to: '/syslog-ingest', label: 'Syslog ingest', icon: 'logs', perm: 'syslog_ingest.view', disabledWhenOff: 'syslog_ingest', desc: 'Collects syslog from your own devices into per-minute rollups' },
  // 1.30.5 NetFlow traffic analysis: the Traffic page. 1.30.12: it
  // sits in Passive Discovery (observed traffic only) now the Logs
  // group is gone. Greys out while traffic_enabled is
  // off (disabledWhenSettingOff reads GET /settings directly —
  // there is no "traffic" ENGINE_SPECS slug, by design: only
  // traffic.view/traffic.manage keys exist).
  { to: '/traffic', label: 'Traffic', icon: 'logs', perm: 'traffic.view', disabledWhenSettingOff: 'traffic_enabled', desc: 'NetFlow / sFlow / IPFIX traffic analysis — top talkers, apps, domains' },
  { to: '/schedules', label: 'Scheduled Scans', icon: 'schedules', perm: 'schedules.manage' },
  { to: '/profiles', label: 'Scan Profiles', icon: 'profiles', perm: 'profiles.manage' },
  { to: '/notifications', label: 'Notifications', icon: 'bell', perm: 'notifications.manage' },
  { to: '/users', label: 'User Management', icon: 'users', perm: 'users.view' },
  { to: '/roles', label: 'Roles', icon: 'shield', perm: 'roles.manage' },
  { to: '/logs', label: 'System Logs', icon: 'logs', perm: 'audit.view' },
  { to: '/settings', label: 'System settings', icon: 'settings', perm: 'settings.view' },
  { to: '/my-settings', label: 'My settings', icon: 'settings', perm: 'dashboard.view' },
  // 1.30.4 Help index: top-level with Dashboard and My settings (not
  // in any group) — every user can see it (dashboard.view), and the
  // parity test allows it as a top-level item alongside the other two.
  { to: '/help', label: 'Help index', icon: 'help', perm: 'dashboard.view' },
  { to: '/health', label: 'System Health', icon: 'health', perm: 'system.view' },
  { to: '/updates', label: 'Updates', icon: 'update', perm: 'updates.manage', adminOnly: true },
]

// Sidebar groups. Dashboard stays top-level and ungrouped; every other
// NAV_ITEMS entry belongs to exactly one group, except "My settings"
// and "Help index", which are top-level with the Dashboard (67 items
// total: 3 top-level + 64 grouped).
// 1.30.12: group order is Scans, Discovery, Passive Discovery,
// Active Discovery, Reports, Administration, System. The Deep
// Discovery and Logs groups are gone — their rows moved into Passive
// Discovery (Traffic with them: observed traffic only). Master Scan
// stays in Discovery, where 1.30.11 placed it. Syslog / SIEM
// (outbound, 1.12.0) stays in Administration. Routes,
// labels, icons and permissions all come from NAV_ITEMS — groups only
// decide ordering and grouping, so no page can be orphaned by a
// grouping change. Judgement calls:
// - "Port/service discovery under one heading": Port Explorer and Service
//   Discovery sit in Discovery alongside the other discovery pages
//   (Inventory, Topology, Timeline, Vulnerabilities, External Exposure)
//   rather than a tiny two-item group of their own.
// - Vulnerabilities / External Exposure are discovery outputs, so they
//   live in Discovery, not Reports.
// - API (was Integrations) needs only dashboard.view, so it sits in
//   Administration with the other admin pages rather than System.
// - 1.17.3: NetBox + ARP sync moved to Discovery (they are discovery
//   outputs/sources, not admin). 1.30.12: Discovery keeps the
//   results/inventory pages; the engines themselves live in Passive
//   / Active Discovery, ordered as in the re-arrangement brief §2.
// - "My settings" is top-level, not in Administration: it is every
//   user's own page (dashboard.view), while "System settings" stays in
//   Administration (settings.view, superadmin-only in practice).
const NAV_GROUP_DEFS: { id: string; label: string; icon: string; paths: string[]; subtitle?: string }[] = [
  { id: 'scans', label: 'Scans', icon: 'scan', paths: ['/scans/new', '/scans', '/history', '/profiles', '/schedules'] },
  { id: 'discovery', label: 'Discovery', icon: 'inventory', paths: ['/master-scans', '/inventory', '/tags', '/topology', '/timeline', '/ports', '/services', '/vulnerabilities', '/cve-watch', '/exposure', '/netbox', '/arp-sync'] },
  // 1.30.12 engine re-arrangement: engines grouped by mode, not tool
  // name. Passive = find a weakness, do not exploit it. Active =
  // prove it or exploit it. The subtitles carry that meaning in
  // plain words — these are intent labels, not packet labels.
  { id: 'passive-discovery', label: 'Passive Discovery', icon: 'shield', paths: ['/nmap', '/nuclei-safe', '/nikto', '/whatweb', '/prowler', '/snmp', '/neighbours', '/wmi', '/bloodhound', '/traceroute', '/ssh', '/sweep', '/zeroconf', '/banner', '/flow', '/correlation', '/firewall', '/masscan', '/zmap', '/harvester', '/amass', '/subfinder', '/massdns', '/syslog-ingest', '/traffic', '/config-drift', '/patches', '/metasploit-check'], subtitle: 'Find weaknesses — detection only, nothing is exploited' },
  { id: 'active-discovery', label: 'Active Discovery', icon: 'scan', paths: ['/nuclei-full', '/zap-active', '/metasploit-prove', '/metasploit-full', '/default-creds', '/netexec', '/gobuster', '/ffuf'], subtitle: 'Prove weaknesses — tries logins, exploits and disruptive checks' },
  { id: 'reports', label: 'Reports', icon: 'reports', paths: ['/reports', '/reports/branding', '/reports/scheduled'] },
  { id: 'admin', label: 'Administration', icon: 'settings', paths: ['/updates', '/notifications', '/users', '/roles', '/settings', '/integrations', '/syslog', '/radius-server', '/tacacs-server'] },
  { id: 'system', label: 'System', icon: 'health', paths: ['/logs', '/health'] },
]

export type NavGroup = { id: string; label: string; icon: string; subtitle?: string; items: typeof NAV_ITEMS }

export const NAV_GROUPS: NavGroup[] = NAV_GROUP_DEFS.map((g) => ({
  id: g.id,
  label: g.label,
  icon: g.icon,
  subtitle: g.subtitle,
  items: g.paths.map((p) => NAV_ITEMS.find((i) => i.to === p)!).filter(Boolean),
}))

// localStorage key for the remembered sidebar collapsed/expanded
// preference (a UI preference only — no account or scan data).
export const NAV_COLLAPSED_KEY = 'mosnic.navCollapsed'

/** Read the persisted sidebar preference. Defaults to expanded when
 *  nothing is stored or storage is unavailable/corrupt. Exported so
 *  the render test can exercise the same read path the component uses. */
export function readNavCollapsed(): boolean {
  try {
    return localStorage.getItem(NAV_COLLAPSED_KEY) === 'true'
  } catch {
    return false
  }
}

// localStorage key for remembered group open/closed state.
// 1.10.6: v2 key — the default flipped to CLOSED, so everyone
// starts with all groups collapsed (the old v1 key may hold "open"
// entries from before the change; they must not defeat the new
// default). A group holding the active route still auto-expands.
const NAV_GROUPS_KEY = 'mosnic_nav_groups_v2'

// Does this nav item cover the current route? Matches NavLink's default
// (non-`end`) prefix behaviour, so detail pages keep highlighting their
// parent list item (e.g. /scans/:id highlights Live Scans, /devices/:id
// highlights Inventory). '/' only ever matches itself.
function itemMatchesRoute(item: { to: string }, pathname: string): boolean {
  if (item.to === '/') return pathname === '/'
  return pathname === item.to || pathname.startsWith(item.to + '/')
}


// Menu search (1.35.10): all-words match over label/description/path
// (and group label/subtitle for grouped items).
export function navMatchesQuery(text: string, query: string): boolean {
  const tokens = query.toLowerCase().split(/\s+/).filter(Boolean)
  if (tokens.length === 0) return true
  const hay = text.toLowerCase()
  return tokens.every((t) => hay.includes(t))
}
export function navItemMatches(
  item: { label: string; desc?: string; to: string },
  query: string,
  groupText = '',
): boolean {
  return navMatchesQuery(`${item.label} ${item.desc ?? ''} ${item.to} ${groupText}`, query)
}

function useTheme() {
  // 1.35.2: the named per-user theme is the single source of
  // truth. The header toggle switches named themes
  // (light -> Midnight teal, dark -> Daylight) and persists to
  // /my-settings; there is no separate dark-class state or
  // legacy-key read that can disagree with AppearancePicker.
  const [theme, setTheme] = useState<ThemeId>(() => currentTheme())
  useEffect(() => subscribeTheme(setTheme), [])
  return {
    theme,
    dark: isDarkTheme(theme),
    toggle: () => {
      const next = toggleTheme()
      setTheme(next)
      // Persist for this user; local apply already happened, so a
      // transient failure must not flip the page back.
      void api.put('/my-settings', { theme: next }).catch(() => {})
    },
  }
}

export default function Layout() {
  const { user, logout, hasPermission, roleName, meLoaded, isAdmin } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const { dark, toggle } = useTheme()
  useEffect(() => { applyTheme(storedTheme()) }, [location.pathname])
  const [mobileOpen, setMobileOpen] = useState(false)
  const [menuQuery, setMenuQuery] = useState('')
  // Collapsible desktop sidebar: remembered across reloads in
  // localStorage under NAV_COLLAPSED_KEY. Collapsed = icons only
  // (labels become title tooltips + aria-labels); expanded = full
  // labels. Mobile drawer is always expanded (it has no persisted
  // state and labels are needed at that width).
  const [navCollapsed, setNavCollapsed] = useState<boolean>(readNavCollapsed)
  useEffect(() => {
    try {
      localStorage.setItem(NAV_COLLAPSED_KEY, navCollapsed ? 'true' : 'false')
    } catch {
      // Storage unavailable (e.g. private mode): the preference is
      // simply not remembered; the toggle still works for the session.
    }
  }, [navCollapsed])
  // Collapsed groups are remembered in localStorage; groups default
  // to CLOSED (no stored entry = closed, 1.10.6 — the menu begins
  // fully collapsed and the user opens what they need). A group
  // holding the active route is always expanded, even if the user
  // previously collapsed it.
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(() => {
    try {
      const saved = localStorage.getItem(NAV_GROUPS_KEY)
      if (saved) return JSON.parse(saved) as Record<string, boolean>
    } catch {
      // Corrupt/unavailable storage: fall back to all groups closed.
    }
    return {}
  })
  useEffect(() => {
    try {
      localStorage.setItem(NAV_GROUPS_KEY, JSON.stringify(openGroups))
    } catch {
      // Storage unavailable (e.g. private mode): collapse state is
      // simply not remembered; the nav still works.
    }
  }, [openGroups])
  const [version, setVersion] = useState<AppVersionInfo | null>(null)
  const [engineStates, setEngineStates] = useState<EngineInfo[] | null>(null)
  const [settings, setSettings] = useState<Record<string, string> | null>(null)
  // 1.13.0: the signed-in user's avatar (blob URL, fetched with auth —
  // a plain <img src> cannot send the Bearer token). Null = initials
  // circle, as before. The sidebar / mobile top bar / login page keep
  // the brand /mo-icon.png (D5) — only this header chip shows the avatar.
  const [avatarUrl, setAvatarUrl] = useState<string | null>(null)
  useEffect(() => {
    let alive = true
    if (!user) {
      setAvatarUrl(null)
      return
    }
    fetchMyAvatarUrl()
      .then((url) => {
        if (alive) setAvatarUrl(url)
      })
      .catch(() => {
        if (alive) setAvatarUrl(null)
      })
    return () => {
      alive = false
    }
  }, [user])
  // Bootstrap (1.35.3): version + engine states + settings in one
  // parallel fan-out, each settling independently — a failed call
  // must never break the layout. /engines and /settings are
  // TTL-cached/deduped in the API client, so the page asking for
  // them in the same tick shares these fetches. While a fetch is
  // pending (null) nav items show enabled — no-flash principle.
  // App version falls back to 'dev' when not deployed yet.
  useEffect(() => {
    let alive = true
    void Promise.allSettled([
      api.getVersion(),
      listEngines(),
      api.get<Record<string, string>>('/settings'),
    ]).then(([v, engines, s]) => {
      if (!alive) return
      setVersion(v.status === 'fulfilled' ? v.value : null)
      setEngineStates(engines.status === 'fulfilled' ? engines.value : [])
      setSettings(s.status === 'fulfilled' ? s.value : {})
    })
    return () => {
      alive = false
    }
  }, [])

  function onLogout() {
    logout()
    navigate('/login')
  }

  // Sidebar entries the user cannot use are hidden entirely. While
  // /auth/me is still loading, show the full nav rather than flashing
  // entries in and out (the route guards still enforce access). A group
  // is hidden entirely when all of its items are hidden.
  // 1.30.1 D1 — ONE nav rule for off engines: an off engine greys
  // out, it never hides. isVisible() is permission-only; isDisabled()
  // below decides the greyed-out state from GET /engines (loaded once
  // at login) and GET /settings. While a fetch is pending (null), the
  // item shows enabled — same no-flash principle.
  // 1.28.0: settings (loaded in the bootstrap above) drives
  // disabledWhenSettingOff nav items — patch tracking greys out
  // when patch_tracking_enabled is off; correlation likewise.
  const isVisible = (i: (typeof NAV_ITEMS)[number]) => {
    // 1.30.11 Master Scan: hidden (not greyed out) while its Settings
    // toggle reads 'false'. While the settings fetch is pending
    // (null), the item shows — same no-flash principle as the
    // disabled rule below.
    if (i.hiddenWhenSettingOff && settings !== null) {
      if (String(settings[i.hiddenWhenSettingOff]) === 'false') return false
    }
    // 1.30.1 D1: permission only — an off engine stays visible (greyed
    // out via isDisabled below); it is never hidden for being off.
    return !meLoaded || hasPermission(i.perm) || (i.adminOnly === true && isAdmin)
  }
  // 1.30.1 D1: the single off-engine rule. An item is disabled when
  // its engine toggle is off (GET /engines) or its settings kill-switch
  // reads 'false' (GET /settings). A disabled item still navigates —
  // its page shows the disabled banner with the way to turn it on.
  const isDisabled = (i: (typeof NAV_ITEMS)[number]) => {
    if (i.disabledWhenOff && engineStates !== null) {
      const row = engineStates.find((e) => e.slug === i.disabledWhenOff)
      if (row && !row.enabled) return true
    }
    if (i.disabledWhenSettingOff && settings !== null) {
      if (String(settings[i.disabledWhenSettingOff]) === 'false') return true
    }
    return false
  }
  const dashboardItem = NAV_ITEMS.find((i) => i.to === '/')!
  const visibleGroups = NAV_GROUPS.map((g) => ({ ...g, items: g.items.filter(isVisible) })).filter((g) => g.items.length > 0)
  // Top-level items that belong to no group (currently "My settings"
  // and "Help index"): rendered right after the Dashboard, before the
  // groups, so a page is never orphaned by being left out of every
  // group definition.
  const groupedPaths = new Set(NAV_GROUPS.flatMap((g) => g.items.map((i) => i.to)))
  const topLevelItems = NAV_ITEMS.filter((i) => i.to !== '/' && !groupedPaths.has(i.to)).filter(isVisible)

  function toggleGroup(id: string) {
    setOpenGroups((prev) => ({ ...prev, [id]: !(prev[id] ?? false) }))
  }

  function setAllGroups(open: boolean) {
    setOpenGroups(Object.fromEntries(NAV_GROUPS.map((g) => [g.id, open])))
  }

  function renderNavItem(item: (typeof NAV_ITEMS)[number], indented: boolean, collapsed: boolean) {
    // 1.17.3: an engine's one-line desc rides in the collapsed
    // tooltip so the item stays identifiable with icons only.
    // 1.30.1 D1: an off engine renders greyed out with an "Off" badge
    // (opacity-50 + aria-disabled) but still navigates — its page
    // shows the disabled banner with the way to turn it on.
    const off = isDisabled(item)
    const fullLabel = item.desc ? `${item.label} — ${item.desc}` : item.label
    const offLabel = off ? `${fullLabel} (off — enable in Settings)` : fullLabel
    if (collapsed) {
      // Icons only: the label survives as a hover tooltip (title) and
      // as the accessible name (aria-label), so the item stays
      // identifiable and screen-reader usable with no visible text.
      // Active highlighting is the same bg tint as in expanded mode.
      return (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.to === '/'}
          onClick={() => setMobileOpen(false)}
          title={offLabel}
          aria-label={offLabel}
          aria-disabled={off || undefined}
          className={({ isActive }) =>
            `flex items-center justify-center rounded-lg p-2 transition-colors ${off ? 'opacity-50' : ''} ${
              isActive
                ? 'bg-teal-600/15 text-teal-700 dark:bg-teal-500/15 dark:text-teal-300'
                : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
            }`
          }
        >
          <Icon name={item.icon} />
        </NavLink>
      )
    }
    return (
      <NavLink
        key={item.to}
        to={item.to}
        end={item.to === '/'}
        onClick={() => setMobileOpen(false)}
        aria-disabled={off || undefined}
        className={({ isActive }) =>
          `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${indented ? 'ml-4' : ''} ${off ? 'opacity-50' : ''} ${
            isActive
              ? 'bg-teal-600/15 text-teal-700 dark:bg-teal-500/15 dark:text-teal-300'
              : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
          }`
        }
      >
        <Icon name={item.icon} className="h-5 w-5 shrink-0" />
        <span className="min-w-0">
          <span className="block truncate">{item.label}</span>
          {item.desc && (
            <span className="block truncate text-xs font-normal text-slate-500 dark:text-slate-400">{item.desc}</span>
          )}
        </span>
        {off && (
          <span className="ml-auto shrink-0 rounded-full bg-slate-200 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-slate-500 dark:bg-slate-700 dark:text-slate-400">
            Off
          </span>
        )}
      </NavLink>
    )
  }

  // `collapsed` is a parameter (not the component state) because the
  // mobile drawer reuses this nav always expanded, while the desktop
  // sidebar passes the persisted preference.
  function renderNav(collapsed: boolean) {
    const searching = !collapsed && menuQuery.trim().length > 0
    const itemShown = (item: (typeof NAV_ITEMS)[number], groupText = '') =>
      !searching || navItemMatches(item, menuQuery, groupText) ||
      itemMatchesRoute(item, location.pathname)
    const shownTop = topLevelItems.filter((i) => itemShown(i))
    const shownDashboard = isVisible(dashboardItem) && itemShown(dashboardItem)
    const shownGroups = visibleGroups
      .map((group) => {
        const groupText = `${group.label} ${group.subtitle ?? ''}`
        const groupMatches = searching && navMatchesQuery(groupText, menuQuery)
        const items = group.items.filter(
          (i) => !searching || groupMatches || itemShown(i, groupText))
        return { group, items, groupMatches }
      })
      .filter(({ items }) => items.length > 0)
    const noResults = searching && !shownDashboard && shownTop.length === 0 &&
      shownGroups.length === 0
    return (
      <nav className="flex flex-col gap-1 px-3 py-4" aria-label="Main navigation">
        {!collapsed && (
          <div className="relative mb-2 px-1">
            <label htmlFor="mosnic-menu-search" className="sr-only">Search menu</label>
            <input
              id="mosnic-menu-search"
              type="search"
              value={menuQuery}
              onChange={(e) => setMenuQuery(e.target.value)}
              onKeyDown={(e) => { if (e.key === 'Escape') setMenuQuery('') }}
              placeholder="Search menu"
              autoComplete="off"
              className="w-full rounded-lg border border-slate-300 bg-white py-1.5 pl-3 pr-8 text-sm text-slate-900 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-teal-500/40 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
            />
            {menuQuery && (
              <button
                type="button"
                onClick={() => setMenuQuery('')}
                aria-label="Clear menu search"
                title="Clear menu search"
                className="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 text-slate-500 hover:text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500/40 dark:text-slate-400 dark:hover:text-white"
              >
                <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                  <path strokeLinecap="round" d="M6 6l12 12M18 6L6 18" />
                </svg>
              </button>
            )}
          </div>
        )}
        {noResults && (
          <p className="px-3 py-2 text-sm text-slate-500 dark:text-slate-400" role="status">
            No menu items match “{menuQuery.trim()}”.
          </p>
        )}
        {shownDashboard && renderNavItem(dashboardItem, false, collapsed)}
        {shownTop.map((item) => renderNavItem(item, false, collapsed))}
        {shownGroups.map(({ group, items }) => {
          // 1.10.6: closed unless explicitly stored open — EXCEPT the
          // group holding the active route, which always expands so
          // the user can see where they are. Searching auto-expands
          // matching groups without changing the persisted state.
          const groupHasActive = group.items.some((i) => itemMatchesRoute(i, location.pathname))
          const isOpen = searching || openGroups[group.id] === true || groupHasActive
          return (
            <div key={group.id} className="mt-2 first:mt-0">
              <button
                type="button"
                onClick={() => toggleGroup(group.id)}
                aria-expanded={isOpen}
                aria-controls={`mosnic-nav-group-${group.id}`}
                aria-label={`${group.label} group`}
                title={collapsed ? `${group.label} — ${isOpen ? 'collapse group' : 'expand group'}` : undefined}
                className={`flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider transition-colors focus:outline-none focus:ring-2 focus:ring-teal-500/40 ${
                  collapsed ? 'justify-center px-0' : ''
                } ${
                  groupHasActive
                    ? 'text-teal-700 dark:text-teal-300'
                    : 'text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white'
                }`}
              >
                <Icon name={group.icon} className="h-4 w-4" />
                {!collapsed && (
                  <>
                    <span className="flex-1">{group.label}</span>
                    <svg
                      className={`h-4 w-4 shrink-0 transition-transform ${isOpen ? 'rotate-90' : ''}`}
                      fill="none"
                      viewBox="0 0 24 24"
                      stroke="currentColor"
                      strokeWidth={2}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                      aria-hidden="true"
                    >
                      <path d="M9 6l6 6-6 6" />
                    </svg>
                  </>
                )}
              </button>
              {isOpen && !collapsed && group.subtitle && (
                <p className="ml-4 px-3 pt-1 text-xs font-normal normal-case tracking-normal text-slate-500 dark:text-slate-400">{group.subtitle}</p>
              )}
              {isOpen && (
                <div id={`mosnic-nav-group-${group.id}`} className="mt-1 flex flex-col gap-1">
                  {items.map((item) => (
                    <Fragment key={item.to}>{renderNavItem(item, true, collapsed)}</Fragment>
                  ))}
                </div>
              )}
            </div>
          )
        })}
      </nav>
    )
  }

  return (
    <div className="flex min-h-screen">
      {/* Desktop sidebar — collapses to icons only (w-[4.25rem]) and
          back to full labels (w-64). The aside is shrink-0 in a flex
          row and the content column is min-w-0 flex-1, so the main
          area reflows when the width changes: no overlap and no
          horizontal scroll is introduced at desktop widths.
          1.10.6: sticky top-0 h-screen — the sidebar is viewport
          height and scrolls INDEPENDENTLY of the main screen (its
          inner nav div is overflow-y-auto); before this the aside
          grew with the page and the whole page scrolled as one. */}
      <aside
        id="mosnic-sidebar"
        className={`sticky top-0 hidden h-screen shrink-0 flex-col overflow-hidden border-r border-slate-200 bg-white transition-[width] duration-200 ease-in-out dark:border-slate-800 dark:bg-slate-900 lg:flex ${
          navCollapsed ? 'w-[4.25rem]' : 'w-64'
        }`}
      >
        <div className={`border-b border-slate-200 py-4 dark:border-slate-800 ${navCollapsed ? 'px-0' : 'px-5'}`}>
          <div className={`flex items-center gap-2 ${navCollapsed ? 'justify-center' : ''}`}>
            <img src="/mo-icon.png" alt="Mo" title={navCollapsed ? "MosNIC — Mo's Network Intelligence Centre" : undefined} className="h-9 w-9 shrink-0 rounded-full object-cover ring-1 ring-slate-200 dark:ring-slate-700" />
            {!navCollapsed && (
              <div>
                <p className="text-base font-bold leading-tight">MosNIC</p>
                <p className="text-[11px] leading-tight text-slate-500 dark:text-slate-400">Mo's Network Intelligence Centre</p>
              </div>
            )}
          </div>
        </div>
        <div className="flex-1 overflow-y-auto">{renderNav(navCollapsed)}</div>
        <div className="border-t border-slate-200 px-3 py-3 dark:border-slate-800">
          <div className={`flex items-center gap-1 ${navCollapsed ? 'flex-col' : ''}`}>
          <button
            type="button"
            onClick={() => setNavCollapsed((c) => !c)}
            aria-expanded={!navCollapsed}
            aria-controls="mosnic-sidebar"
            aria-label={navCollapsed ? 'Expand navigation menu' : 'Collapse navigation menu'}
            title={navCollapsed ? 'Expand menu' : 'Collapse menu'}
            className={`flex min-w-0 flex-1 items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium text-slate-600 transition-colors hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white ${
              navCollapsed ? 'justify-center px-0' : ''
            }`}
          >
            <svg
              className="h-5 w-5 shrink-0"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              strokeWidth={2}
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              {navCollapsed ? <path d="M9 6l6 6-6 6" /> : <path d="M15 6l-6 6 6 6" />}
            </svg>
            {!navCollapsed && <span>Collapse menu</span>}
          </button>
          <button
            type="button"
            onClick={() => setAllGroups(false)}
            aria-label="Collapse all sections"
            title="Collapse all sections"
            className="shrink-0 rounded-lg px-2 py-2 text-base font-semibold leading-none text-slate-600 transition-colors hover:bg-slate-200/70 hover:text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500/40 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            −
          </button>
          <button
            type="button"
            onClick={() => setAllGroups(true)}
            aria-label="Expand all sections"
            title="Expand all sections"
            className="shrink-0 rounded-lg px-2 py-2 text-base font-semibold leading-none text-slate-600 transition-colors hover:bg-slate-200/70 hover:text-slate-900 focus:outline-none focus:ring-2 focus:ring-teal-500/40 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
          >
            +
          </button>
          </div>
          {!navCollapsed && (
            <div className="mt-2 px-3 text-xs text-slate-500 dark:text-slate-400">
              <p>Mo's network intelligence</p>
              <p
                className="mt-1"
                title={
                  version?.alembic_revision ?? version?.alembic_head
                    ? `Alembic revision ${version?.alembic_revision ?? version?.alembic_head}${version?.deployed_at ? ` · Deployed ${version.deployed_at}` : ''}`
                    : 'App version — Alembic revision unknown (upgrades API may not be deployed yet)'
                }
              >
                v{version?.version ?? 'dev'}
              </p>
            </div>
          )}
        </div>
      </aside>

      {/* Mobile sidebar — always expanded; the collapse preference
          is a desktop concern only. */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/50" onClick={() => setMobileOpen(false)} />
          <aside className="absolute left-0 top-0 h-full w-64 overflow-y-auto bg-white dark:bg-slate-900">{renderNav(false)}</aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-slate-200 bg-white/90 px-4 py-3 backdrop-blur dark:border-slate-800 dark:bg-slate-900/90">
          <button className="rounded-lg p-2 hover:bg-slate-100 dark:hover:bg-slate-800 lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open menu">
            <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <img src="/mo-icon.png" alt="Mo" className="h-7 w-7 shrink-0 rounded-full object-cover lg:hidden" />
            <p className="min-w-0 truncate text-sm font-semibold">Network Operations Centre</p>
            {/* 1.30.13 CVE watch feed: immediately right of the title,
                shrink-0 so it survives the title truncating at 390px;
                renders nothing without findings.view. */}
            <CveWatchFeed />
          </div>
          {/* 1.17.0 global search: one field, top-right, on every page. */}
          <GlobalSearch />
          <button
            onClick={toggle}
            className="rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            aria-label={dark ? 'Switch to light mode' : 'Switch to dark mode'}
            title={dark ? 'Light mode' : 'Dark mode'}
          >
            {dark ? (
              <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.36 6.36l-.71-.71M6.34 6.34l-.71-.71m12.02 0l-.71.71M6.34 17.66l-.71.71M16 12a4 4 0 11-8 0 4 4 0 018 0z" />
              </svg>
            ) : (
              <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z" />
              </svg>
            )}
          </button>
          {/* 1.13.0: the identity chip is a link to /profile (D5 — the
              sidebar brand icon stays /mo-icon.png and is not a link). */}
          <Link
            to="/profile"
            className="flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-1.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            aria-label="Your profile"
            title="Your profile"
          >
            {avatarUrl ? (
              <img src={avatarUrl} alt="" className="h-7 w-7 rounded-full object-cover" />
            ) : (
              <span className="flex h-7 w-7 items-center justify-center rounded-full bg-teal-600 text-xs font-bold text-white">
                {(user?.username || 'U').slice(0, 1).toUpperCase()}
              </span>
            )}
            <span className="hidden text-sm sm:block">
              <span className="block font-medium leading-tight">{user?.display_name || user?.username || 'User'}</span>
              <span className="block text-xs capitalize leading-tight text-slate-500 dark:text-slate-400">{roleName || 'user'}</span>
            </span>
          </Link>
          <button onClick={onLogout} className="rounded-lg bg-slate-200 px-3 py-2 text-sm font-medium hover:bg-slate-300 dark:bg-slate-700 dark:hover:bg-slate-600">
            Logout
          </button>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
          <HelpGuideProvider>
            <Outlet />
          </HelpGuideProvider>
        </main>
      </div>
    </div>
  )
}

export function PageHeader({ title, sub, actions }: { title: string; sub?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
        {sub && <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{sub}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

/**
 * Lightweight help-guide metadata (1.35.3).
 *
 * The full guide registry (guides.ts, ~135 kB of prose plus the
 * engine configs it references) is lazy-loaded only when a drawer
 * actually opens. This module carries just what the always-mounted
 * shell needs synchronously: whether a page has a guide, its title
 * for the HelpGuideLink aria-label, the section headings, and the
 * route -> guide map for the "?" shortcut. guides.test.ts asserts
 * GUIDE_TITLES matches the full registry exactly, so the two
 * cannot drift.
 */
export const GUIDE_SECTION_HEADINGS = [
  'What it does',
  'What it needs',
  'How to run it',
  'Reading the results',
  'Common problems',
] as const

export const GUIDE_TITLES: Record<string, string> = {
  "harvester": "theHarvester",
  "masscan": "Masscan",
  "amass": "Amass",
  "whatweb": "WhatWeb",
  "nikto": "Nikto",
  "gobuster": "Gobuster",
  "ffuf": "ffuf",
  "snmp": "SNMP",
  "zmap": "ZMap",
  "prowler": "Prowler",
  "massdns": "massdns",
  "subfinder": "subfinder",
  "neighbours": "Neighbours",
  "wmi": "WMI",
  "sweep": "LAN sweep",
  "zeroconf": "mDNS / SSDP",
  "banner": "Banner",
  "firewall": "Firewall",
  "ssh": "SSH",
  "netexec": "NetExec",
  "bloodhound": "BloodHound",
  "traceroute": "Traceroute",
  "dashboard": "Dashboard",
  "new-scan": "New Scan",
  "live-scans": "Live Scans",
  "scan-detail": "Scan",
  "scan-history": "Scan History",
  "inventory": "Inventory",
  "tags": "Tags & classes",
  "host-detail": "Host",
  "port-explorer": "Port Explorer",
  "service-discovery": "Service Discovery",
  "timeline": "Timeline",
  "topology": "Topology",
  "vulnerabilities": "Vulnerabilities",
  "cve-watch": "CVE watch",
  "patch-tracking": "Patch tracking",
  "config-drift": "Config drift",
  "external-exposure": "External Exposure",
  "flow": "Flow",
  "traffic": "Traffic",
  "correlation": "Correlation",
  "firewall-page": "Firewall",
  "firewall-detail": "Firewall",
  "reports": "Reports",
  "report-branding": "Report branding",
  "report-branding-templates": "Report branding templates",
  "scheduled-reports": "Scheduled reports",
  "integrations": "API",
  "netbox": "NetBox",
  "radius-server": "RADIUS server",
  "tacacs-server": "TACACS+ server",
  "arp-sync": "ARP sync",
  "syslog": "Syslog / SIEM",
  "syslog-ingest": "Syslog ingest",
  "scheduled-scans": "Scheduled Scans",
  "scan-profiles": "Scan Profiles",
  "notifications": "Notifications",
  "user-management": "User Management",
  "roles": "Roles",
  "system-logs": "System Logs",
  "system-settings": "System settings",
  "my-settings": "My settings",
  "profile": "Profile",
  "system-health": "System Health",
  "updates": "Updates",
  "help-index": "Help index",
  "master-scan": "Master Scan",
  "master-scan-detail": "Master scan",
  "nuclei-safe": "Nuclei (Safe)",
  "nuclei-full": "Nuclei (Full)",
  "zap-active": "ZAP (Active scan)",
  "metasploit-check": "Metasploit (Check)",
  "metasploit-prove": "Metasploit (Prove)",
  "metasploit-full": "Metasploit (Full)",
  "default-creds": "Default credentials",
}

const ENGINE_SLUGS = ["harvester", "masscan", "amass", "whatweb", "nikto", "gobuster", "ffuf", "snmp", "zmap", "prowler", "massdns", "subfinder", "neighbours", "wmi", "sweep", "zeroconf", "banner", "firewall", "ssh", "netexec", "bloodhound", "traceroute"]

/** Route (no params) -> guide id. Engine pages use their slug;
 *  the explicit entries override the one collision ('/firewall'
 *  is the results list page, not the engine page). */
const PATH_TO_GUIDE: Record<string, string> = {
  ...Object.fromEntries(ENGINE_SLUGS.map((slug) => [`/${slug}`, slug])),
  '/': 'dashboard',
  '/dashboard': 'dashboard',
  '/scans/new': 'new-scan',
  '/master-scans': 'master-scan',
  '/master-scans/:id': 'master-scan-detail',
  '/nmap': 'new-scan',
  '/nuclei-safe': 'nuclei-safe',
  '/nuclei-full': 'nuclei-full',
  '/zap-active': 'zap-active',
  '/metasploit-check': 'metasploit-check',
  '/metasploit-prove': 'metasploit-prove',
  '/metasploit-full': 'metasploit-full',
  '/default-creds': 'default-creds',
  '/scans': 'live-scans',
  '/history': 'scan-history',
  '/inventory': 'inventory',
  '/tags': 'tags',
  '/ports': 'port-explorer',
  '/services': 'service-discovery',
  '/timeline': 'timeline',
  '/topology': 'topology',
  '/vulnerabilities': 'vulnerabilities',
  '/cve-watch': 'cve-watch',
  '/patches': 'patch-tracking',
  '/config-drift': 'config-drift',
  '/exposure': 'external-exposure',
  '/flow': 'flow',
  '/traffic': 'traffic',
  '/correlation': 'correlation',
  '/firewall': 'firewall-page',
  '/firewall-engine': 'firewall',
  '/reports': 'reports',
  '/reports/branding': 'report-branding',
  '/reports/branding/templates': 'report-branding-templates',
  '/reports/scheduled': 'scheduled-reports',
  '/integrations': 'integrations',
  '/netbox': 'netbox',
  '/radius-server': 'radius-server',
  '/tacacs-server': 'tacacs-server',
  '/arp-sync': 'arp-sync',
  '/syslog': 'syslog',
  '/syslog-ingest': 'syslog-ingest',
  '/schedules': 'scheduled-scans',
  '/profiles': 'scan-profiles',
  '/notifications': 'notifications',
  '/users': 'user-management',
  '/roles': 'roles',
  '/logs': 'system-logs',
  '/settings': 'system-settings',
  '/my-settings': 'my-settings',
  '/profile': 'profile',
  '/health': 'system-health',
  '/updates': 'updates',
  '/help': 'help-index',
}

/** The guide for the page at this pathname, or null when the page
 *  has none (Login, Setup, NotFound). Detail pages resolve to
 *  their list page's sibling guide; /dashboard/* tabs resolve to
 *  the Dashboard guide. */
export function guideIdForPath(pathname: string): string | null {
  const direct = PATH_TO_GUIDE[pathname]
  if (direct) return direct
  if (pathname.startsWith('/dashboard/')) return 'dashboard'
  if (pathname.startsWith('/master-scans/')) return 'master-scan-detail'
  if (pathname.startsWith('/scans/')) return 'scan-detail'
  if (pathname.startsWith('/devices/')) return 'host-detail'
  if (pathname.startsWith('/firewall/')) return 'firewall-detail'
  return null
}

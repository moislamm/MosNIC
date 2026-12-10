/**
 * RBAC permission model (frontend mirror of the backend contract).
 *
 * Four base roles — junior, senior, manager, superadmin — plus custom
 * roles, each carrying a list of permission keys. /auth/me is the single
 * source of truth; this module only supplies the fallback labels, the
 * default permission sets (used when the backend still returns the old
 * role strings and no permissions list), and the legacy name mapping.
 */

export interface Role {
  id: string | number
  name: string
  description?: string | null
  is_builtin?: boolean
  permissions?: string[]
  user_count?: number
}

export interface PermissionInfo {
  key: string
  label: string
  description?: string
}

export interface PermissionGroup {
  group: string
  permissions: PermissionInfo[]
}

export type RoleName = 'junior' | 'senior' | 'manager' | 'superadmin'

export const BASE_ROLES: RoleName[] = ['junior', 'senior', 'manager', 'superadmin']

/** Plain-language summary of who each base role is for (shown on the
 *  Roles page next to the permission list). */
export const ROLE_SUMMARIES: Record<RoleName, string> = {
  junior: 'Junior — read mostly, run basic scans',
  senior: 'Senior — run and manage scans, edit inventory, run vulnerability and safe pen-test checks',
  manager: 'Manager — everything a senior can do, plus manage users and notifications and purge old data',
  superadmin: 'Superadmin — full access to everything, including roles and settings',
}

/** Fallback labels, used when the /roles/permissions catalogue is
 *  unavailable. The catalogue (when live) is authoritative. */
export const PERMISSION_LABELS: Record<string, { label: string; description: string }> = {
  'dashboard.view': { label: 'View the dashboard', description: 'See the dashboard overview, charts and recent activity.' },
  'updates.manage': { label: 'Manage updates', description: 'Check for updates, upgrade, roll back and manage snapshots on the Updates page. Superadmin only.' },
  'system.view': { label: 'View system health', description: 'See service health, uptime and resource usage.' },
  'audit.view': { label: 'View audit logs', description: 'Read the system and audit logs.' },
  'scans.view': { label: 'View scans', description: 'See live scans and scan history.' },
  'scans.create': { label: 'Start scans', description: 'Launch new scans from the New Scan page.' },
  'scans.cancel': { label: 'Cancel scans', description: 'Stop a running scan.' },
  'scans.restart': { label: 'Restart scans', description: 'Re-run a finished scan.' },
  'scans.archive': { label: 'Archive scans', description: 'Move scans to the archived list (and restore them).' },
  'scans.delete': { label: 'Delete scans', description: 'Permanently delete scans.' },
  'scans.purge': { label: 'Purge scans', description: 'Bulk-delete scans by age or status.' },
  'inventory.view': { label: 'View inventory', description: 'See discovered devices, ports and services.' },
  'inventory.edit': { label: 'Edit devices', description: 'Change device notes and tags.' },
  'inventory.rescan': { label: 'Rescan devices', description: 'Re-scan a device from the inventory.' },
  'inventory.archive': { label: 'Archive devices', description: 'Move devices to the archived list (and restore them).' },
  'inventory.delete': { label: 'Delete devices', description: 'Permanently delete devices.' },
  'findings.view': { label: 'View vulnerability findings', description: 'See Nuclei, ZAP, Metasploit and default-credential findings.' },
  'vuln.run': { label: 'Run vulnerability scans', description: 'Include the Nuclei vulnerability scan in a scan.' },
  'vuln.nuclei.full': { label: 'Run Nuclei Full mode', description: 'Include intrusive Nuclei templates (can disrupt). Confirmation required, own LAN only.' },
  'pentest.zap': { label: 'Run ZAP website checks', description: 'Check discovered websites with OWASP ZAP.' },
  'pentest.metasploit.check': { label: 'Run Metasploit checks (safe probe)', description: 'Probe whether a weakness exists, changing nothing on the target.' },
  'pentest.metasploit.prove': { label: 'Run Metasploit prove tests', description: 'Attempt safe exploitation to confirm a weakness is real.' },
  'pentest.metasploit.full': { label: 'Run full Metasploit exploitation', description: 'Full exploitation, including opening sessions on the target.' },
  'reports.view': { label: 'View reports', description: 'See generated reports and download them.' },
  'reports.generate': { label: 'Generate reports', description: 'Create new reports.' },
  'reports.archive': { label: 'Archive reports', description: 'Move reports to the archived list (and restore them).' },
  'reports.delete': { label: 'Delete reports', description: 'Permanently delete reports.' },
  'reports.schedule': { label: 'Schedule recurring reports', description: 'Create and manage scheduled emailed reports.' },
  'integrations.manage': { label: 'Manage integrations (webhooks)', description: 'Create and manage webhooks and other integrations.' },
  'schedules.manage': { label: 'Manage scheduled scans', description: 'Create, edit and delete recurring scan schedules.' },
  'profiles.manage': { label: 'Manage scan profiles', description: 'Create, edit and delete reusable scan profiles.' },
  'notifications.manage': { label: 'Manage notifications', description: 'Create, edit and delete notification settings.' },
  'settings.view': { label: 'View settings', description: 'See application and scan settings.' },
  'settings.edit': { label: 'Change settings', description: 'Change application, scan, RADIUS and email settings.' },
  'users.view': { label: 'View users', description: 'See the list of user accounts.' },
  'users.manage': { label: 'Manage users', description: 'Create, edit and delete user accounts and change their roles.' },
  'roles.manage': { label: 'Manage roles', description: 'Create, edit and delete roles and change what each role can do.' },
  'purge.run': { label: 'Purge data', description: 'Bulk-delete old data (scans, reports, devices, findings, logs).' },
  // 1.10.0 engines: uniform 7 keys per engine — view for all roles
  // incl. junior; run/cancel/import/export/archive/delete at senior.
  'harvester.view': { label: 'View harvester runs', description: 'List theHarvester runs and view OSINT results.' },
  'harvester.run': { label: 'Run theHarvester scans', description: 'Run theHarvester OSINT scans and add results to inventory.' },
  'harvester.cancel': { label: 'Cancel harvester runs', description: 'Cancel a pending or running harvester run.' },
  'harvester.import': { label: 'Import harvester files', description: 'Import theHarvester .json/.jsonl/.xml output files.' },
  'harvester.export': { label: 'Export harvester results', description: 'Export a harvester run as CSV or JSON.' },
  'harvester.archive': { label: 'Archive harvester runs', description: 'Archive (and restore) harvester runs.' },
  'harvester.delete': { label: 'Delete harvester runs', description: 'Permanently delete harvester runs.' },
  'amass.view': { label: 'View Amass runs', description: 'List Amass runs and view discovered subdomains.' },
  'amass.run': { label: 'Run Amass scans', description: 'Run Amass subdomain enumeration.' },
  'amass.cancel': { label: 'Cancel Amass runs', description: 'Cancel a pending or running Amass run.' },
  'amass.import': { label: 'Import Amass files', description: 'Import Amass .txt output files.' },
  'amass.export': { label: 'Export Amass results', description: 'Export an Amass run as CSV or JSON.' },
  'amass.archive': { label: 'Archive Amass runs', description: 'Archive (and restore) Amass runs.' },
  'amass.delete': { label: 'Delete Amass runs', description: 'Permanently delete Amass runs.' },
  'whatweb.view': { label: 'View WhatWeb runs', description: 'List WhatWeb runs and view detected technologies.' },
  'whatweb.run': { label: 'Run WhatWeb scans', description: 'Run WhatWeb web fingerprinting.' },
  'whatweb.cancel': { label: 'Cancel WhatWeb runs', description: 'Cancel a pending or running WhatWeb run.' },
  'whatweb.import': { label: 'Import WhatWeb files', description: 'Import WhatWeb --log-json files.' },
  'whatweb.export': { label: 'Export WhatWeb results', description: 'Export a WhatWeb run as CSV or JSON.' },
  'whatweb.archive': { label: 'Archive WhatWeb runs', description: 'Archive (and restore) WhatWeb runs.' },
  'whatweb.delete': { label: 'Delete WhatWeb runs', description: 'Permanently delete WhatWeb runs.' },
  'nikto.view': { label: 'View Nikto runs', description: 'List Nikto runs and view findings.' },
  'nikto.run': { label: 'Run Nikto scans', description: 'Run Nikto web vulnerability scans.' },
  'nikto.cancel': { label: 'Cancel Nikto runs', description: 'Cancel a pending or running Nikto run.' },
  'nikto.import': { label: 'Import Nikto files', description: 'Import Nikto -Format xml files.' },
  'nikto.export': { label: 'Export Nikto results', description: 'Export a Nikto run as CSV or JSON.' },
  'nikto.archive': { label: 'Archive Nikto runs', description: 'Archive (and restore) Nikto runs.' },
  'nikto.delete': { label: 'Delete Nikto runs', description: 'Permanently delete Nikto runs.' },
  'gobuster.view': { label: 'View Gobuster runs', description: 'List Gobuster runs and view discovered paths.' },
  'gobuster.run': { label: 'Run Gobuster scans', description: 'Run Gobuster content discovery.' },
  'gobuster.cancel': { label: 'Cancel Gobuster runs', description: 'Cancel a pending or running Gobuster run.' },
  'gobuster.import': { label: 'Import Gobuster files', description: 'Import Gobuster -o text files.' },
  'gobuster.export': { label: 'Export Gobuster results', description: 'Export a Gobuster run as CSV or JSON.' },
  'gobuster.archive': { label: 'Archive Gobuster runs', description: 'Archive (and restore) Gobuster runs.' },
  'gobuster.delete': { label: 'Delete Gobuster runs', description: 'Permanently delete Gobuster runs.' },
  'ffuf.view': { label: 'View ffuf runs', description: 'List ffuf runs and view fuzzing results.' },
  'ffuf.run': { label: 'Run ffuf scans', description: 'Run ffuf fuzzing.' },
  'ffuf.cancel': { label: 'Cancel ffuf runs', description: 'Cancel a pending or running ffuf run.' },
  'ffuf.import': { label: 'Import ffuf files', description: 'Import ffuf -of json files.' },
  'ffuf.export': { label: 'Export ffuf results', description: 'Export an ffuf run as CSV or JSON.' },
  'ffuf.archive': { label: 'Archive ffuf runs', description: 'Archive (and restore) ffuf runs.' },
  'ffuf.delete': { label: 'Delete ffuf runs', description: 'Permanently delete ffuf runs.' },
  'snmp.view': { label: 'View SNMP runs', description: 'List SNMP runs and view discovered details.' },
  'snmp.run': { label: 'Run SNMP scans', description: 'Run SNMP (snmpwalk + onesixtyone) scans.' },
  'snmp.cancel': { label: 'Cancel SNMP runs', description: 'Cancel a pending or running SNMP run.' },
  'snmp.import': { label: 'Import SNMP files', description: 'Import onesixtyone / snmpwalk text output.' },
  'snmp.export': { label: 'Export SNMP results', description: 'Export an SNMP run as CSV or JSON.' },
  'snmp.archive': { label: 'Archive SNMP runs', description: 'Archive (and restore) SNMP runs.' },
  'snmp.delete': { label: 'Delete SNMP runs', description: 'Permanently delete SNMP runs.' },
  'masscan.view': { label: 'View masscan runs', description: 'List masscan runs and view found ports.' },
  'masscan.run': { label: 'Run masscan scans', description: 'Run masscan fast port scans.' },
  'masscan.cancel': { label: 'Cancel masscan runs', description: 'Cancel a pending or running masscan run.' },
  'masscan.import': { label: 'Import masscan files', description: 'Import masscan -oJ / -oX files.' },
  'masscan.export': { label: 'Export masscan results', description: 'Export a masscan run as CSV or JSON.' },
  'masscan.archive': { label: 'Archive masscan runs', description: 'Archive (and restore) masscan runs.' },
  'masscan.delete': { label: 'Delete masscan runs', description: 'Permanently delete masscan runs.' },
  'zmap.view': { label: 'View ZMap runs', description: 'List ZMap runs and view found ports.' },
  'zmap.run': { label: 'Run ZMap scans', description: 'Run ZMap fast port scans.' },
  'zmap.cancel': { label: 'Cancel ZMap runs', description: 'Cancel a pending or running ZMap run.' },
  'zmap.import': { label: 'Import ZMap files', description: 'Import ZMap -O json files.' },
  'zmap.export': { label: 'Export ZMap results', description: 'Export a ZMap run as CSV or JSON.' },
  'zmap.archive': { label: 'Archive ZMap runs', description: 'Archive (and restore) ZMap runs.' },
  'zmap.delete': { label: 'Delete ZMap runs', description: 'Permanently delete ZMap runs.' },
  // 1.14.0 engine pack.
  'prowler.view': { label: 'View Prowler runs', description: 'List Prowler runs and view cloud findings.' },
  'prowler.run': { label: 'Run Prowler scans', description: 'Run Prowler cloud checks against a read-only credential.' },
  'prowler.cancel': { label: 'Cancel Prowler runs', description: 'Cancel a pending or running Prowler run.' },
  'prowler.import': { label: 'Import Prowler files', description: 'Import Prowler JSON-OCSF output files.' },
  'prowler.export': { label: 'Export Prowler results', description: 'Export a Prowler run as CSV or JSON.' },
  'prowler.archive': { label: 'Archive Prowler runs', description: 'Archive (and restore) Prowler runs.' },
  'prowler.delete': { label: 'Delete Prowler runs', description: 'Permanently delete Prowler runs.' },
  'massdns.view': { label: 'View massdns runs', description: 'List massdns runs and view resolved names and IPs.' },
  'massdns.run': { label: 'Run massdns', description: 'Run massdns bulk DNS resolution.' },
  'massdns.cancel': { label: 'Cancel massdns runs', description: 'Cancel a pending or running massdns run.' },
  'massdns.import': { label: 'Import massdns files', description: 'Import massdns NDJSON or simple output files.' },
  'massdns.export': { label: 'Export massdns results', description: 'Export a massdns run as CSV or JSON.' },
  'massdns.archive': { label: 'Archive massdns runs', description: 'Archive (and restore) massdns runs.' },
  'massdns.delete': { label: 'Delete massdns runs', description: 'Permanently delete massdns runs.' },
  'subfinder.view': { label: 'View subfinder runs', description: 'List subfinder runs and view discovered subdomains.' },
  'subfinder.run': { label: 'Run subfinder', description: 'Run subfinder passive subdomain discovery.' },
  'subfinder.cancel': { label: 'Cancel subfinder runs', description: 'Cancel a pending or running subfinder run.' },
  'subfinder.import': { label: 'Import subfinder files', description: 'Import subfinder JSON or plain-list files.' },
  'subfinder.export': { label: 'Export subfinder results', description: 'Export a subfinder run as CSV or JSON.' },
  'subfinder.archive': { label: 'Archive subfinder runs', description: 'Archive (and restore) subfinder runs.' },
  'subfinder.delete': { label: 'Delete subfinder runs', description: 'Permanently delete subfinder runs.' },
  // 1.10.7 ARP sync (mac-arp-sync-brief.md §6): view for every role
  // incl. junior; manage + sync at senior. The server catalogue is
  // the source of truth — these labels are only the offline fallback.
  'arpsync.view': { label: 'View ARP sources, sync runs and conflicts', description: 'See ARP sources, recent sync runs and MAC conflicts on the ARP sync page.' },
  'arpsync.manage': { label: 'Add, edit, delete ARP sources and rotate credentials', description: 'Create and change ARP sources (router/firewall ARP tables) and re-enter their credentials.' },
  'arpsync.sync': { label: 'Run "Sync now" and resolve MAC conflicts', description: 'Start an ARP sync now and accept or keep a MAC when a source disagrees with the stored one.' },
  // 1.12.0 syslog / SIEM: view for all roles incl. junior; manage
  // at senior. The server catalogue is the source of truth — these
  // labels are only the offline fallback.
  'syslog.view': { label: 'View syslog destinations and delivery status', description: 'List syslog destinations and view delivery status and history.' },
  'syslog.manage': { label: 'Manage syslog destinations (create, edit, delete, test)', description: 'Create, edit, delete and test syslog destinations.' },
  // 1.30.5 NetFlow traffic analysis: view for all roles incl. junior;
  // manage is superadmin only. The server catalogue is the source of
  // truth — these labels are only the offline fallback.
  'traffic.view': { label: 'View traffic (NetFlow / sFlow / IPFIX)', description: 'See traffic rollups — top talkers, applications, domains, unidentified devices — and Traffic reports.' },
  'traffic.manage': { label: 'Manage traffic collectors and rollups', description: 'Create and rotate collector tokens, run aggregation now, ignore unidentified devices, delete rollup rows. Superadmin only.' },
  // 1.30.11 Master Scan: view for all roles incl. junior; run/cancel/
  // restart/export/archive/delete at senior (bulk delete is
  // superadmin-only on top of masterscan.delete). The server
  // catalogue is the source of truth — these labels are only the
  // offline fallback.
  'masterscan.view': { label: 'View master scans', description: 'See master scans, their stages and the rules that fired.' },
  'masterscan.run': { label: 'Run master scans', description: 'Start master scans that chain every tool in turn.' },
  'masterscan.cancel': { label: 'Cancel master scans', description: 'Stop a running master scan (completed stages keep their results).' },
  'masterscan.restart': { label: 'Restart master scans', description: 'Re-run a finished master scan from the same plan.' },
  'masterscan.export': { label: 'Export master scan results', description: 'Export a master scan’s combined results and report.' },
  'masterscan.archive': { label: 'Archive master scans', description: 'Archive (and restore) master scans.' },
  'masterscan.delete': { label: 'Delete master scans', description: 'Permanently delete master scans (bulk delete is superadmin only).' },
  // 1.32.0 NetExec: uniform 7 + 3 tier keys (catalogue 219 -> 229).
  // Junior: view + check. Senior/manager: all 10. The server
  // catalogue is the source of truth — these are the offline fallback.
  'netexec.view': { label: 'View NetExec runs', description: 'List NetExec runs and view hosts, shares, users and login results.' },
  'netexec.run': { label: 'Run NetExec checks', description: 'Run NetExec checks against your own computers (the tier keys below decide how far a run may go).' },
  'netexec.cancel': { label: 'Cancel NetExec runs', description: 'Cancel a pending or running NetExec run.' },
  'netexec.import': { label: 'Import NetExec files', description: 'Import saved NetExec output logs (never credential files).' },
  'netexec.export': { label: 'Export NetExec results', description: 'Export a NetExec run as CSV or JSON (never contains a password).' },
  'netexec.archive': { label: 'Archive NetExec runs', description: 'Archive (and restore) NetExec runs.' },
  'netexec.delete': { label: 'Delete NetExec runs', description: 'Permanently delete NetExec runs.' },
  'pentest.netexec.check': { label: 'Run NetExec Check tier (reads only)', description: 'Read-only Windows checks — no supplied login is tried.' },
  'pentest.netexec.prove': { label: 'Run NetExec Prove tier (tries a login)', description: 'Try the one supplied login and list what it can see. Confirmation required.' },
  'pentest.netexec.full': { label: 'Run NetExec Full tier (weak-password check)', description: 'Check for weak / common passwords. Can lock accounts — confirmation required.' },
  // 1.33.0 BloodHound: uniform 7 + collect.scoped/full +
  // query.sensitive (catalogue 229 -> 239). Junior: view only.
  // Senior/manager: all 10. The server catalogue is the source of
  // truth — these are the offline fallback.
  'bloodhound.view': { label: 'View BloodHound runs', description: 'List BloodHound runs and view domains, answers and findings.' },
  'bloodhound.run': { label: 'Run BloodHound collects', description: 'Run BloodHound collects against your own domain (the collect keys below decide how much is collected).' },
  'bloodhound.cancel': { label: 'Cancel BloodHound runs', description: 'Cancel a pending or running BloodHound collect.' },
  'bloodhound.import': { label: 'Import BloodHound files', description: 'Import a SharpHound or bloodhound-python ZIP for a listed domain.' },
  'bloodhound.export': { label: 'Export BloodHound results', description: 'Export a BloodHound run as CSV or JSON (never contains a password or a full directory list).' },
  'bloodhound.archive': { label: 'Archive BloodHound runs', description: 'Archive (and restore) BloodHound runs.' },
  'bloodhound.delete': { label: 'Delete BloodHound runs', description: 'Permanently delete BloodHound runs.' },
  'bloodhound.collect.scoped': { label: 'Collect a domain (domain controllers / standard)', description: 'Collect from the domain controllers, or standard scope with sessions and local groups.' },
  'bloodhound.collect.full': { label: 'Collect a domain (deep)', description: 'Deep collect: every computer plus certificate services. Noisy — confirmation required.' },
  'bloodhound.query.sensitive': { label: 'Ask sensitive BloodHound questions', description: 'See attack-path answers, such as who can become Domain Admin.' },
  // 1.34.0 Traceroute: uniform 7 + run.public (8 keys). Junior:
  // view + run (LAN). Senior: + public/cancel/import/export/
  // archive. Delete is manager/superadmin only.
  'traceroute.view': { label: 'View Traceroute runs', description: 'List traceroute runs and view paths, hops and comparisons.' },
  'traceroute.run': { label: 'Run Traceroute', description: 'Run traceroute to destinations on your own network.' },
  'traceroute.run.public': { label: 'Run Traceroute to public destinations', description: 'Run traceroute to public internet destinations (also needs the public-destination setting on).' },
  'traceroute.cancel': { label: 'Cancel Traceroute runs', description: 'Cancel a pending or running traceroute.' },
  'traceroute.import': { label: 'Import Traceroute files', description: 'Import a saved traceroute result file.' },
  'traceroute.export': { label: 'Export Traceroute results', description: 'Export a traceroute run as CSV or JSON.' },
  'traceroute.archive': { label: 'Archive Traceroute runs', description: 'Archive (and restore) traceroute runs.' },
  'traceroute.delete': { label: 'Delete Traceroute runs', description: 'Permanently delete traceroute runs.' },
  // 1.35.0 NetBox write-back (catalogue 248 -> 252).
  'netbox.view': { label: 'View NetBox write-back status, runs and unresolved queue', description: 'See write-back status, dry-run diffs, sync history and unresolved items.' },
  'netbox.sync': { label: 'Run NetBox write-back dry-runs and apply approved diffs', description: 'Run preflight/dry-run and apply an approved write-back diff to NetBox.' },
  'netbox.resolve': { label: 'Resolve NetBox write-back queue items', description: 'Map, ignore or otherwise resolve unresolved/conflicting write-back items.' },
  'netbox.configure': { label: 'Configure NetBox write-back', description: 'Change write-back mode, tag, defaults, mapping rules and the separate write token.' },
  // RADIUS server (1.37.0; catalogue 252 -> 256).
  'radius_server.view': { label: 'View RADIUS server status, clients, users, policies and sessions', description: 'See the managed FreeRADIUS service, NAS clients, network users, groups, policies, certificates and accounting sessions (secrets masked).' },
  'radius_server.manage': { label: 'Manage RADIUS server clients, users, groups, policies and certificates', description: 'Create, edit and delete RADIUS clients/users/groups/policies/certificates, enable/disable the service and promote or roll back generated config.' },
  'radius_server.secrets': { label: 'Create or rotate RADIUS shared secrets and passwords', description: 'Set or rotate NAS shared secrets and network-user passwords (shown once, then masked).' },
  'radius_server.test': { label: 'Run RADIUS test authentication and policy simulation', description: 'Run local-harness test authentication and the policy simulator without sending a live request.' },
  'tacacs.view': { label: 'View TACACS+ server status, users, clients and policies', description: 'See the managed tac_plus-ng service, device-admin users/groups, device clients, AV profiles and command policies (secrets masked).' },
  'tacacs.manage_users': { label: 'Manage TACACS+ users and groups', description: 'Create, edit and delete TACACS+ device-admin users/groups and set their passwords.' },
  'tacacs.manage_clients': { label: 'Manage TACACS+ device clients and shared secrets', description: 'Create, edit and delete TACACS+ device clients/groups; shared secrets shown once, then masked.' },
  'tacacs.manage_policies': { label: 'Manage TACACS+ command policies and AV profiles', description: 'Create, edit and delete per-command authorisation policies and privilege/AV-pair profiles.' },
  'tacacs.manage_service': { label: 'Enable TACACS+ service and promote/roll back config', description: 'Enable/disable the TACACS+ service, promote or roll back generated daemon config, run harness test-auth and purge old accounting.' },
  'tacacs.view_accounting': { label: 'View TACACS+ authentication/accounting logs', description: 'Search TACACS+ auth, authorisation and accounting/command logs (sensitive operational data).' },
  'tacacs.export_accounting': { label: 'Export TACACS+ accounting logs', description: 'Export filtered TACACS+ accounting/auth logs as CSV.' },
}

export function permissionLabel(key: string): string {
  return PERMISSION_LABELS[key]?.label ?? key
}

export function permissionDescription(key: string): string {
  return PERMISSION_LABELS[key]?.description ?? ''
}

/** The catalogue groups, in display order. Keys not listed in a group
 *  the API returns are appended under "Other" by the Roles page. */
export const PERMISSION_GROUP_ORDER = [
  'Dashboard & System',
  'Scans',
  'Master Scan',
  'Inventory',
  'Vulnerabilities & pen testing',
  'Reports',
  'Integrations',
  'RADIUS server',
  'Schedules & profiles',
  'Notifications',
  'Settings',
  'Users & roles',
  // 1.10.0 engines
  'OSINT — theHarvester',
  'OSINT — Amass',
  'Web — WhatWeb',
  'Web — Nikto',
  'Content discovery — Gobuster',
  'Fuzzing — ffuf',
  'SNMP',
  'Fast port scanning — Masscan',
  'Fast port scanning — ZMap',
  // 1.10.7 ARP sync
  'ARP sync',
  // 1.12.0 syslog / SIEM
  'SIEM / syslog',
  // 1.32.0 NetExec
  'Windows / AD — NetExec',
  // 1.33.0 BloodHound
  'Windows / AD — BloodHound',
  // 1.34.0 Traceroute
  'Passive Discovery — Traceroute',
  'NetBox write-back',
]

/** Fallback catalogue built from the labels above (same grouping as the
 *  contract), used only if GET /roles/permissions fails. */
export const FALLBACK_CATALOGUE: PermissionGroup[] = [
  {
    group: 'Dashboard & System',
    permissions: ['dashboard.view', 'updates.manage', 'system.view', 'audit.view'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Scans',
    permissions: ['scans.view', 'scans.create', 'scans.cancel', 'scans.restart', 'scans.archive', 'scans.delete', 'scans.purge'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Master Scan',
    permissions: ['masterscan.view', 'masterscan.run', 'masterscan.cancel', 'masterscan.restart', 'masterscan.export', 'masterscan.archive', 'masterscan.delete'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Inventory',
    permissions: ['inventory.view', 'inventory.edit', 'inventory.rescan', 'inventory.archive', 'inventory.delete'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Vulnerabilities & pen testing',
    permissions: ['findings.view', 'vuln.run', 'vuln.nuclei.full', 'pentest.zap', 'pentest.metasploit.check', 'pentest.metasploit.prove', 'pentest.metasploit.full'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Reports',
    permissions: ['reports.view', 'reports.generate', 'reports.archive', 'reports.delete', 'reports.schedule'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Integrations',
    permissions: ['integrations.manage'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Schedules & profiles',
    permissions: ['schedules.manage', 'profiles.manage'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Notifications',
    permissions: ['notifications.manage'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'SIEM / syslog',
    permissions: ['syslog.view', 'syslog.manage'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Settings',
    permissions: ['settings.view', 'settings.edit'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Users & roles',
    permissions: ['users.view', 'users.manage', 'roles.manage', 'purge.run'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  // 1.10.0 engines (same grouping as the backend catalogue).
  {
    group: 'OSINT — theHarvester',
    permissions: ['harvester.view', 'harvester.run', 'harvester.cancel', 'harvester.import', 'harvester.export', 'harvester.archive', 'harvester.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'OSINT — Amass',
    permissions: ['amass.view', 'amass.run', 'amass.cancel', 'amass.import', 'amass.export', 'amass.archive', 'amass.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'Web — WhatWeb',
    permissions: ['whatweb.view', 'whatweb.run', 'whatweb.cancel', 'whatweb.import', 'whatweb.export', 'whatweb.archive', 'whatweb.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'Web — Nikto',
    permissions: ['nikto.view', 'nikto.run', 'nikto.cancel', 'nikto.import', 'nikto.export', 'nikto.archive', 'nikto.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'Content discovery — Gobuster',
    permissions: ['gobuster.view', 'gobuster.run', 'gobuster.cancel', 'gobuster.import', 'gobuster.export', 'gobuster.archive', 'gobuster.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'Fuzzing — ffuf',
    permissions: ['ffuf.view', 'ffuf.run', 'ffuf.cancel', 'ffuf.import', 'ffuf.export', 'ffuf.archive', 'ffuf.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'SNMP',
    permissions: ['snmp.view', 'snmp.run', 'snmp.cancel', 'snmp.import', 'snmp.export', 'snmp.archive', 'snmp.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'Fast port scanning — Masscan',
    permissions: ['masscan.view', 'masscan.run', 'masscan.cancel', 'masscan.import', 'masscan.export', 'masscan.archive', 'masscan.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'Fast port scanning — ZMap',
    permissions: ['zmap.view', 'zmap.run', 'zmap.cancel', 'zmap.import', 'zmap.export', 'zmap.archive', 'zmap.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  // 1.14.0 engine pack (same grouping as the backend catalogue).
  {
    group: 'Cloud — Prowler',
    permissions: ['prowler.view', 'prowler.run', 'prowler.cancel', 'prowler.import', 'prowler.export', 'prowler.archive', 'prowler.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'DNS — massdns',
    permissions: ['massdns.view', 'massdns.run', 'massdns.cancel', 'massdns.import', 'massdns.export', 'massdns.archive', 'massdns.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'OSINT — subfinder',
    permissions: ['subfinder.view', 'subfinder.run', 'subfinder.cancel', 'subfinder.import', 'subfinder.export', 'subfinder.archive', 'subfinder.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  // 1.10.7 ARP sync (same grouping as the backend catalogue).
  {
    group: 'ARP sync',
    permissions: ['arpsync.view', 'arpsync.manage', 'arpsync.sync'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  // 1.30.5 NetFlow traffic analysis (same grouping as the backend
  // catalogue): view for every role incl. junior, manage superadmin.
  {
    group: 'Traffic (NetFlow)',
    permissions: ['traffic.view', 'traffic.manage'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  // 1.32.0 NetExec (uniform 7 + 3 tier keys; catalogue 219 -> 229).
  {
    group: 'Windows / AD — NetExec',
    permissions: ['netexec.view', 'netexec.run', 'netexec.cancel', 'netexec.import', 'netexec.export', 'netexec.archive', 'netexec.delete', 'pentest.netexec.check', 'pentest.netexec.prove', 'pentest.netexec.full'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  // 1.33.0 BloodHound (uniform 7 + 3 scope/sensitivity keys;
  // catalogue 229 -> 239).
  {
    group: 'Windows / AD — BloodHound',
    permissions: ['bloodhound.view', 'bloodhound.run', 'bloodhound.cancel', 'bloodhound.import', 'bloodhound.export', 'bloodhound.archive', 'bloodhound.delete', 'bloodhound.collect.scoped', 'bloodhound.collect.full', 'bloodhound.query.sensitive'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  // 1.34.0 Traceroute (uniform 7 + run.public).
  {
    group: 'Passive Discovery — Traceroute',
    permissions: ['traceroute.view', 'traceroute.run', 'traceroute.run.public', 'traceroute.cancel', 'traceroute.import', 'traceroute.export', 'traceroute.archive', 'traceroute.delete'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
  {
    group: 'NetBox write-back',
    permissions: ['netbox.view', 'netbox.sync', 'netbox.resolve', 'netbox.configure'].map((key) => ({
      key, label: permissionLabel(key), description: permissionDescription(key),
    })),
  },
]

/** Every permission key in the contract (the superadmin set). */
export const ALL_PERMISSIONS: string[] = FALLBACK_CATALOGUE.flatMap((g) => g.permissions.map((p) => p.key))

const JUNIOR_PERMISSIONS = [
  'dashboard.view',
  'system.view',
  'scans.view',
  'scans.create',
  'scans.cancel',
  'findings.view',
  'reports.view',
  'reports.generate',
  'inventory.view',
  // 1.10.0 engines: view for all roles incl. junior.
  'harvester.view',
  'masscan.view',
  'amass.view',
  'whatweb.view',
  'nikto.view',
  'gobuster.view',
  'ffuf.view',
  'snmp.view',
  'zmap.view',
  // 1.14.0 engine pack: view for all roles incl. junior.
  'prowler.view',
  'massdns.view',
  'subfinder.view',
  // 1.10.7 ARP sync: view for all roles incl. junior.
  'arpsync.view',
  // 1.12.0 syslog / SIEM: view for all roles incl. junior.
  'syslog.view',
  // 1.30.5 NetFlow traffic analysis: view for all roles incl. junior.
  'traffic.view',
  // 1.30.11 Master Scan: view for all roles incl. junior.
  'masterscan.view',
  // 1.32.0 NetExec: view + Check tier for junior (brief §5).
  'netexec.view',
  'pentest.netexec.check',
  // 1.33.0 BloodHound: view only for junior (brief §5) — no
  // collect key, no sensitive-question key.
  'bloodhound.view',
  // 1.34.0 Traceroute: junior view + LAN run.
  'traceroute.view', 'traceroute.run',
  'netbox.view',
]

const SENIOR_EXTRA = [
  'scans.restart',
  'scans.archive',
  'scans.delete',
  'inventory.edit',
  'inventory.rescan',
  'inventory.archive',
  'reports.archive',
  'reports.schedule',
  'integrations.manage',
  'vuln.run',
  'pentest.zap',
  'pentest.metasploit.check',
  'schedules.manage',
  'profiles.manage',
  // 1.10.0 engines: run/cancel/import/export/archive/delete at senior.
  'harvester.run', 'harvester.cancel', 'harvester.import', 'harvester.export', 'harvester.archive', 'harvester.delete',
  'masscan.run', 'masscan.cancel', 'masscan.import', 'masscan.export', 'masscan.archive', 'masscan.delete',
  'amass.run', 'amass.cancel', 'amass.import', 'amass.export', 'amass.archive', 'amass.delete',
  'whatweb.run', 'whatweb.cancel', 'whatweb.import', 'whatweb.export', 'whatweb.archive', 'whatweb.delete',
  'nikto.run', 'nikto.cancel', 'nikto.import', 'nikto.export', 'nikto.archive', 'nikto.delete',
  'gobuster.run', 'gobuster.cancel', 'gobuster.import', 'gobuster.export', 'gobuster.archive', 'gobuster.delete',
  'ffuf.run', 'ffuf.cancel', 'ffuf.import', 'ffuf.export', 'ffuf.archive', 'ffuf.delete',
  'snmp.run', 'snmp.cancel', 'snmp.import', 'snmp.export', 'snmp.archive', 'snmp.delete',
  'zmap.run', 'zmap.cancel', 'zmap.import', 'zmap.export', 'zmap.archive', 'zmap.delete',
  // 1.14.0 engine pack: run/cancel/import/export/archive/delete at senior.
  'prowler.run', 'prowler.cancel', 'prowler.import', 'prowler.export', 'prowler.archive', 'prowler.delete',
  'massdns.run', 'massdns.cancel', 'massdns.import', 'massdns.export', 'massdns.archive', 'massdns.delete',
  'subfinder.run', 'subfinder.cancel', 'subfinder.import', 'subfinder.export', 'subfinder.archive', 'subfinder.delete',
  // 1.10.7 ARP sync: manage + sync at senior.
  'arpsync.manage', 'arpsync.sync',
  // 1.12.0 syslog / SIEM: manage at senior.
  'syslog.manage',
  // 1.30.11 Master Scan: run/cancel/restart/export/archive/delete at senior.
  'masterscan.run', 'masterscan.cancel', 'masterscan.restart', 'masterscan.export', 'masterscan.archive', 'masterscan.delete',
  // 1.32.0 NetExec: senior/manager hold all 7 + Prove/Full (brief §5).
  'netexec.run', 'netexec.cancel', 'netexec.import', 'netexec.export', 'netexec.archive', 'netexec.delete',
  'pentest.netexec.prove', 'pentest.netexec.full',
  // 1.33.0 BloodHound: senior/manager hold all 7 + collect/sensitive.
  'bloodhound.run', 'bloodhound.cancel', 'bloodhound.import', 'bloodhound.export', 'bloodhound.archive', 'bloodhound.delete',
  'bloodhound.collect.scoped', 'bloodhound.collect.full', 'bloodhound.query.sensitive',
  // 1.34.0 Traceroute: senior adds public/cancel/import/export/
  // archive — delete stays manager/superadmin.
  'traceroute.run.public', 'traceroute.cancel', 'traceroute.import', 'traceroute.export', 'traceroute.archive',
  'netbox.sync',
]

const MANAGER_EXTRA = [
  // 1.34.0 Traceroute delete is manager/superadmin only.
  'traceroute.delete',
  'netbox.resolve',
  'reports.delete',
  'inventory.delete',
  'notifications.manage',
  'users.view',
  'users.manage',
  'purge.run',
  'scans.purge',
  'pentest.metasploit.prove',
  'pentest.metasploit.full',
  'vuln.nuclei.full',
  'settings.view',
]

/** Default permission set for each base role (per the contract). */
export const DEFAULT_ROLE_PERMISSIONS: Record<RoleName, string[]> = {
  junior: [...JUNIOR_PERMISSIONS],
  senior: [...JUNIOR_PERMISSIONS, ...SENIOR_EXTRA],
  manager: [...JUNIOR_PERMISSIONS, ...SENIOR_EXTRA, ...MANAGER_EXTRA],
  superadmin: [...ALL_PERMISSIONS],
}

/** Old role names (pre-RBAC backend) mapped to the new base roles. */
export const LEGACY_ROLE_MAP: Record<string, RoleName> = {
  admin: 'superadmin',
  network_admin: 'senior',
  readonly: 'junior',
}

/** Normalise any role name the backend may return to a display name:
 *  new base/custom names pass through; old names map to the new ones. */
export function displayRoleName(name: string | null | undefined): string {
  if (!name) return '—'
  return LEGACY_ROLE_MAP[name] ?? name
}

/** True when the name is one of the four base roles (new or legacy). */
export function isBaseRoleName(name: string | null | undefined): boolean {
  if (!name) return false
  const mapped = LEGACY_ROLE_MAP[name] ?? name
  return (BASE_ROLES as string[]).includes(mapped)
}

/** Permission set to fall back on when /auth/me carries no permissions
 *  list (old backend): derived from the (possibly legacy) role name. */
export function permissionsForRoleName(name: string | null | undefined): string[] {
  if (!name) return []
  const mapped = LEGACY_ROLE_MAP[name] ?? name
  if ((BASE_ROLES as string[]).includes(mapped)) return DEFAULT_ROLE_PERMISSIONS[mapped as RoleName]
  return []
}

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
  'Inventory',
  'Vulnerabilities & pen testing',
  'Reports',
  'Integrations',
  'Schedules & profiles',
  'Notifications',
  'Settings',
  'Users & roles',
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
    group: 'Inventory',
    permissions: ['inventory.view', 'inventory.edit', 'inventory.rescan', 'inventory.archive', 'inventory.delete'].map((key) => ({
      key,
      label: permissionLabel(key),
      description: permissionDescription(key),
    })),
  },
  {
    group: 'Vulnerabilities & pen testing',
    permissions: ['findings.view', 'vuln.run', 'pentest.zap', 'pentest.metasploit.check', 'pentest.metasploit.prove', 'pentest.metasploit.full'].map((key) => ({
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
]

const MANAGER_EXTRA = [
  'reports.delete',
  'inventory.delete',
  'notifications.manage',
  'users.view',
  'users.manage',
  'purge.run',
  'scans.purge',
  'pentest.metasploit.prove',
  'pentest.metasploit.full',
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

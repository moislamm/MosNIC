import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { api, asArray, getErrorMessage } from '../api/client'
import { Badge, Button, Card, ErrorBox, Field, Skeleton, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PageHeader } from '../components/Layout'

import { useAuth } from '../context/AuthContext'
import { PermissionNote } from '../components/Access'
import TotpSection from '../components/TotpSection'

/**
 * Real backend keys (GET/PUT /settings, all stored as strings):
 *   max_concurrent_scans, default_timing, scan_retention_days,
 *   notifications_enabled, max_scan_hosts (integer, default "1024",
 *   the host cap — still enforced). allowed_target_networks and
 *   allow_public_targets are INERT since 2026-11-29 (public scope
 *   checks removed): still stored server-side, never enforced, and
 *   no longer shown or edited here.
 *   radius_enabled, radius_host, radius_port, radius_secret,
 *   radius_timeout, radius_retries, radius_role_map (JSON object).
 *   smtp_provider (gmail | yahoo | custom, default yahoo),
 *   smtp_host, smtp_port, smtp_use_tls, smtp_user, smtp_password,
 *   smtp_from. Default provider is Yahoo Mail (smtp.mail.yahoo.com:587,
 *   STARTTLS) — the user only
 *   enters a Yahoo app password. Gmail is the alternative.
 *   telegram_bot_token (system-level, Alembic 0025): the shared
 *   Telegram bot token for every user's alerts. netbox_url /
 *   netbox_token here are the SYSTEM DEFAULT NetBox connection, used
 *   only by users who never connected their own in My settings.
 *   Per-user settings (chat ids, report email, own NetBox) live in
 *   My settings, not here.
 * Defaults come from the backend when no row is stored yet.
 * NOTE: scan_timeout_seconds is NOT a backend key — it is not offered here.
 * NOTE: radius_secret is never returned by the backend; a stored secret
 * comes back as "********" and sending that back keeps it unchanged.
 * NOTE: smtp_password follows the same rule — the backend never returns
 * it, a stored password comes back as "********", and sending that back
 * (or an empty value) keeps the stored app password.
 */

interface SettingsResponse {
  [key: string]: unknown
}

function toNum(value: unknown, fallback: number): number {
  const n = Number(value)
  return Number.isFinite(n) ? n : fallback
}

const MASKED_SECRET = '********'

/** Collapsible Settings sections (1.8.1): every main section on the
 *  System Settings page collapses, and each one saves on its own.
 *  Collapse state lives in localStorage (same pattern as the nav
 *  collapse, `mosnic.navCollapsed`) — a layout preference, not a
 *  setting, so it is per browser, not per user. */
const SETTINGS_COLLAPSED_KEY = 'mosnic.settingsCollapsed'

type SettingsSectionId =
  | 'scan-defaults' | 'seed-discovery'
  | 'radius' | 'email' | 'notifications' | 'netbox' | 'totp' | 'purge'

/** Backend keys each section saves. PUT /settings merges, so a
 *  section sends only its own keys and nothing else changes.
 *  The host cap (max_scan_hosts) and the DNS settings live in
 *  "Scan defaults" now — the "Scan allowlist" and "Scanning scope"
 *  sections were removed 2026-11-29 with the public scope checks. */
const SECTION_KEYS: Record<Exclude<SettingsSectionId, 'purge'>, string[]> = {
  'scan-defaults': ['max_concurrent_scans', 'scan_retention_days', 'default_timing', 'notifications_enabled', 'rogue_alerts_enabled', 'auto_classification_mode', 'max_scan_hosts', 'dns_search_domain', 'dns_server'],
  'seed-discovery': ['snmp_community', 'snmp_use_default_community', 'wmi_username', 'wmi_password', 'wmi_domain'],
  radius: ['radius_enabled', 'radius_host', 'radius_port', 'radius_secret', 'radius_timeout', 'radius_retries', 'radius_role_map'],
  email: ['smtp_provider', 'smtp_host', 'smtp_port', 'smtp_use_tls', 'smtp_user', 'smtp_password', 'smtp_from'],
  notifications: ['telegram_bot_token'],
  netbox: ['netbox_url', 'netbox_token'],
  totp: ['totp_required_roles'],
}

type SectionFeedback = { kind: 'success' | 'error'; text: string } | undefined

/** One collapsible section with its own Save button. The header
 *  (title + Save) is always visible; the body collapses. Feedback
 *  from that section's own save shows under the header, on the
 *  section it belongs to. */
function SectionCard({
  id, title, collapsed, onToggle, onSave, saving, saveDisabled, feedback, children,
}: {
  id: string
  title: string
  collapsed: boolean
  onToggle: (id: string) => void
  onSave?: () => void
  saving?: boolean
  saveDisabled?: boolean
  feedback?: SectionFeedback
  children: ReactNode
}) {
  return (
    <Card className="p-6">
      <div className="mb-4 flex items-start justify-between gap-3">
        <button
          type="button"
          onClick={() => onToggle(id)}
          aria-expanded={!collapsed}
          aria-label={collapsed ? `Expand ${title}` : `Collapse ${title}`}
          title={collapsed ? `Expand ${title}` : `Collapse ${title}`}
          className="flex min-w-0 items-center gap-2 text-left"
        >
          <svg
            className={`h-4 w-4 shrink-0 text-slate-500 transition-transform dark:text-slate-400 ${collapsed ? '' : 'rotate-90'}`}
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
          <h2 className="text-base font-semibold">{title}</h2>
        </button>
        {onSave && (
          <Button type="button" variant="secondary" disabled={saving || saveDisabled} onClick={onSave}>
            {saving ? 'Saving…' : 'Save'}
          </Button>
        )}
      </div>
      {feedback && (
        <p
          role={feedback.kind === 'error' ? 'alert' : 'status'}
          className={feedback.kind === 'error' ? 'mb-4 text-sm text-red-600 dark:text-red-400' : 'mb-4 text-sm text-emerald-700 dark:text-emerald-400'}
        >
          {feedback.text}
        </p>
      )}
      {!collapsed && <div>{children}</div>}
    </Card>
  )
}
/** Roles a RADIUS group can map to (new RBAC names). Old names the
 *  backend may still return are mapped for display: admin -> superadmin,
 *  network_admin -> senior, readonly -> junior. */
const ROLES = ['junior', 'senior', 'manager', 'superadmin'] as const
const LEGACY_ROLE_MAP: Record<string, string> = {
  admin: 'superadmin',
  network_admin: 'senior',
  readonly: 'junior',
}
const ROLE_LABELS: Record<string, string> = {
  junior: 'Junior — read mostly, run basic scans',
  senior: 'Senior — run and manage scans',
  manager: 'Manager — manage users and notifications',
  superadmin: 'Superadmin — full access',
}
function normaliseRoleMapRole(role: unknown): string {
  if (typeof role !== 'string') return 'junior'
  if ((ROLES as readonly string[]).includes(role)) return role
  if (role in LEGACY_ROLE_MAP) return LEGACY_ROLE_MAP[role]
  return 'junior'
}

/** Free-provider SMTP presets. Yahoo is the default (the user's mailbox);
 *  Gmail is the alternative. Custom leaves host/port/TLS as the user set them. */
const SMTP_PRESETS: Record<string, { host: string; port: number; useTls: boolean } | null> = {
  yahoo: { host: 'smtp.mail.yahoo.com', port: 587, useTls: true },
  gmail: { host: 'smtp.gmail.com', port: 587, useTls: true },
  custom: null,
}

interface EmailNotifRow {
  event_type: string
  enabled: boolean
  recipients: string
}

interface RoleMapRow {
  group: string
  role: string
}

function parseRoleMap(value: unknown): RoleMapRow[] {
  let obj: unknown = value
  if (typeof value === 'string') {
    try {
      obj = value.trim() ? JSON.parse(value) : {}
    } catch {
      return []
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return []
  return Object.entries(obj as Record<string, unknown>).map(([group, role]) => ({
    group,
    role: normaliseRoleMapRole(role),
  }))
}

export default function Settings() {
  const [maxConcurrent, setMaxConcurrent] = useState(3)
  const [retentionDays, setRetentionDays] = useState(90)
  const [defaultTiming, setDefaultTiming] = useState('T3')
  const [notificationsEnabled, setNotificationsEnabled] = useState(true)
  // Rogue device alerts (Alembic 0011, WS-A): when off, newly
  // discovered untrusted devices raise no rogue_device notification.
  const [rogueAlertsEnabled, setRogueAlertsEnabled] = useState(true)
  /** Max hosts per scan (still enforced) — edited in Scan defaults. */
  const [maxScanHosts, setMaxScanHosts] = useState(1024)
  // Name targets (scan-by-name): DNS search domain for PQDNs and an
  // optional DNS server. Both empty = the system defaults (the
  // container already resolves corp.example, so normally untouched).
  // Superadmin-only to change, like the other scope keys.
  const [dnsSearchDomain, setDnsSearchDomain] = useState('')
  const [dnsServer, setDnsServer] = useState('')
  // A10: how scan ingest treats the auto-classifier — 'suggest'
  // (default: record a suggestion only, never change a class) or
  // 'apply' (set the class, never overriding a manual class).
  const [autoClassificationMode, setAutoClassificationMode] = useState<'suggest' | 'apply'>('suggest')
  const [radiusEnabled, setRadiusEnabled] = useState(false)
  const [radiusHost, setRadiusHost] = useState('')
  const [radiusPort, setRadiusPort] = useState(1812)
  const [radiusSecret, setRadiusSecret] = useState('')
  const [radiusTimeout, setRadiusTimeout] = useState(5)
  const [radiusRetries, setRadiusRetries] = useState(2)
  const [roleMapRows, setRoleMapRows] = useState<RoleMapRow[]>([])
  const [testUser, setTestUser] = useState('')
  const [testPass, setTestPass] = useState('')
  const [testResult, setTestResult] = useState('')
  const [testBusy, setTestBusy] = useState(false)
  const [smtpProvider, setSmtpProvider] = useState('yahoo')
  const [smtpHost, setSmtpHost] = useState('smtp.mail.yahoo.com')
  const [smtpPort, setSmtpPort] = useState(587)
  const [smtpUseTls, setSmtpUseTls] = useState(true)
  const [smtpUser, setSmtpUser] = useState('')
  const [smtpPassword, setSmtpPassword] = useState('')
  const [smtpFrom, setSmtpFrom] = useState('')
  // Telegram bot token (Alembic 0025): SYSTEM-level — the token
  // identifies the bot itself, so it is shared by every user's
  // Telegram alerts. Each user's own chat id lives in their My
  // settings instead. Masked like the other secrets ("********"
  // keeps the stored token on save).
  const [telegramBotToken, setTelegramBotToken] = useState('')
  // NetBox system default (Alembic 0025): the global URL + token a
  // user falls back to when they never connected their own NetBox
  // in My settings. Masked token, same convention as the others.
  const [netboxUrl, setNetboxUrl] = useState('')
  const [netboxToken, setNetboxToken] = useState('')
  const [emailTestRecipient, setEmailTestRecipient] = useState('')
  // Seed discovery credentials (Alembic 0022, A9): the SNMP community
  // string and the Windows credentials the seed-discovery stage uses.
  // Both secrets come back masked ("********") when stored; sending
  // the mask (or "") back keeps the stored value (backend rule, same
  // as the RADIUS secret / SMTP password above).
  const [snmpCommunity, setSnmpCommunity] = useState('')
  const [snmpUseDefaultCommunity, setSnmpUseDefaultCommunity] = useState(false)
  const [wmiUsername, setWmiUsername] = useState('')
  const [wmiPassword, setWmiPassword] = useState('')
  const [wmiDomain, setWmiDomain] = useState('')
  const [emailTestResult, setEmailTestResult] = useState('')
  const [emailTestBusy, setEmailTestBusy] = useState(false)
  const [emailRows, setEmailRows] = useState<EmailNotifRow[]>([])
  // TOTP: roles that must have two-factor enabled (comma-separated
  // role names; empty = nobody is forced). Backend stores it as the
  // totp_required_roles setting (JSON list, default []).
  const [totpRequiredRoles, setTotpRequiredRoles] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  // Collapsible sections (1.8.1): per-section collapse remembered in
  // localStorage; per-section save state + feedback, keyed by section.
  const [collapsedSections, setCollapsedSections] = useState<Record<string, boolean>>(() => {
    try {
      const raw = localStorage.getItem(SETTINGS_COLLAPSED_KEY)
      return raw ? (JSON.parse(raw) as Record<string, boolean>) : {}
    } catch {
      return {}
    }
  })
  const [sectionBusy, setSectionBusy] = useState<Record<string, boolean>>({})
  const [sectionFeedback, setSectionFeedback] = useState<Record<string, SectionFeedback>>({})
  const { push } = useToast()
  // Data retention purges reuse the same purge endpoints as the list
  // pages (scans/reports/devices/findings/logs) and need purge.run.
  // `purgeTarget` names the entity the confirm dialog is about.
  type PurgeTarget = 'scans' | 'reports' | 'devices' | 'findings' | 'logs'
  const [retentionAge, setRetentionAge] = useState('')
  const [purgeTarget, setPurgeTarget] = useState<PurgeTarget | null>(null)
  const [purgeArchivedOnly, setPurgeArchivedOnly] = useState(false)
  const [purgeSeverity, setPurgeSeverity] = useState('')

  const PURGE_LABELS: Record<PurgeTarget, string> = {
    scans: 'scans',
    reports: 'reports',
    devices: 'devices',
    findings: 'findings',
    logs: 'audit logs',
  }

  /** Purge description in words (the dialog states exactly what goes). */
  function purgeDescription(): string {
    if (!purgeTarget) return ''
    const age = retentionAge.trim() ? Number(retentionAge) : null
    const what =
      purgeTarget === 'logs'
        ? age !== null && Number.isFinite(age)
          ? `audit log rows older than ${age} days`
          : 'ALL audit log rows'
        : purgeTarget === 'devices'
          ? age !== null && Number.isFinite(age)
            ? `devices not seen for over ${age} days`
            : 'ALL devices'
          : age !== null && Number.isFinite(age)
            ? `${PURGE_LABELS[purgeTarget]} older than ${age} days`
            : `ALL ${PURGE_LABELS[purgeTarget]}`
    const severityPart = purgeTarget === 'findings' && purgeSeverity ? ` with severity “${purgeSeverity}”` : ''
    const archivedPart = purgeTarget !== 'logs' && purgeArchivedOnly ? ' (archived only)' : ''
    return `Deletes ${what}${severityPart}${archivedPart}. This is permanent and cannot be undone.`
  }

  /** Purging everything (no filters) needs a typed PURGE confirmation. */
  function purgeNeedsTyping(): boolean {
    if (!purgeTarget) return false
    if (purgeTarget === 'logs') return !retentionAge.trim()
    return !retentionAge.trim() && !purgeArchivedOnly && !(purgeTarget === 'findings' && purgeSeverity)
  }

  async function runPurge() {
    if (!purgeTarget) return
    const age = retentionAge.trim() ? Number(retentionAge) : undefined
    if (age !== undefined && (!Number.isFinite(age) || age < 0)) {
      push('error', 'Age must be a number of days (0 or more)')
      return
    }
    try {
      let deleted: number
      switch (purgeTarget) {
        case 'scans':
          deleted = (await api.purgeScans({ older_than_days: age, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'reports':
          deleted = (await api.purgeReports({ older_than_days: age, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'devices':
          deleted = (await api.purgeDevices({ older_than_days: age, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'findings':
          deleted = (await api.purgeFindings({ older_than_days: age, severity: purgeSeverity || undefined, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'logs':
          if (age === undefined) {
            push('error', 'Enter an age in days (0 or more) to purge logs')
            return
          }
          deleted = (await api.purgeLogs(age)).deleted
          break
      }
      push('success', `Purged ${deleted} ${PURGE_LABELS[purgeTarget]}`)
      setPurgeTarget(null)
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }
  const { hasPermission } = useAuth()
  // Viewing settings needs settings.view (route guard); changing them
  // needs settings.edit — without it the form is read-only.
  const canEdit = hasPermission('settings.edit')
  const canPurge = hasPermission('purge.run')

  /** Apply settings returned by the backend. With `only`, apply
   *  just those keys (per-section save) so unsaved edits in other
   *  sections are left exactly as typed. */
  function applySettings(s: SettingsResponse, only?: Set<string>) {
    const has = (k: string) => !only || only.has(k)
    if (has('max_concurrent_scans')) setMaxConcurrent(toNum(s.max_concurrent_scans, 3))
    if (has('scan_retention_days')) setRetentionDays(toNum(s.scan_retention_days, 90))
    if (has('default_timing')) setDefaultTiming(typeof s.default_timing === 'string' && s.default_timing ? s.default_timing : 'T3')
    if (has('notifications_enabled')) setNotificationsEnabled(s.notifications_enabled === undefined ? true : String(s.notifications_enabled) === 'true')
    if (has('rogue_alerts_enabled')) setRogueAlertsEnabled(s.rogue_alerts_enabled === undefined ? true : String(s.rogue_alerts_enabled) === 'true')
    if (has('max_scan_hosts')) setMaxScanHosts(toNum(s.max_scan_hosts, 1024))
    if (has('dns_search_domain')) setDnsSearchDomain(typeof s.dns_search_domain === 'string' ? s.dns_search_domain : '')
    if (has('dns_server')) setDnsServer(typeof s.dns_server === 'string' ? s.dns_server : '')
    if (has('auto_classification_mode')) setAutoClassificationMode(s.auto_classification_mode === 'apply' ? 'apply' : 'suggest')
    if (has('radius_enabled')) setRadiusEnabled(s.radius_enabled === undefined ? false : String(s.radius_enabled) === 'true')
    if (has('radius_host')) setRadiusHost(typeof s.radius_host === 'string' ? s.radius_host : '')
    if (has('radius_port')) setRadiusPort(toNum(s.radius_port, 1812))
    if (has('radius_secret')) setRadiusSecret(typeof s.radius_secret === 'string' ? s.radius_secret : '')
    if (has('radius_timeout')) setRadiusTimeout(toNum(s.radius_timeout, 5))
    if (has('radius_retries')) setRadiusRetries(toNum(s.radius_retries, 2))
    if (has('radius_role_map')) setRoleMapRows(parseRoleMap(s.radius_role_map))
    if (has('smtp_provider')) setSmtpProvider(typeof s.smtp_provider === 'string' && s.smtp_provider in SMTP_PRESETS ? s.smtp_provider : 'yahoo')
    if (has('smtp_host')) setSmtpHost(typeof s.smtp_host === 'string' ? s.smtp_host : 'smtp.mail.yahoo.com')
    if (has('smtp_port')) setSmtpPort(toNum(s.smtp_port, 587))
    if (has('smtp_use_tls')) setSmtpUseTls(s.smtp_use_tls === undefined ? true : String(s.smtp_use_tls) === 'true')
    if (has('smtp_user')) setSmtpUser(typeof s.smtp_user === 'string' ? s.smtp_user : '')
    if (has('smtp_password')) setSmtpPassword(typeof s.smtp_password === 'string' ? s.smtp_password : '')
    if (has('smtp_from')) {
      setSmtpFrom(typeof s.smtp_from === 'string' ? s.smtp_from : '')
      if (typeof s.smtp_from === 'string' && s.smtp_from) setEmailTestRecipient(s.smtp_from)
    }
    if (has('telegram_bot_token')) setTelegramBotToken(typeof s.telegram_bot_token === 'string' ? s.telegram_bot_token : '')
    if (has('netbox_url')) setNetboxUrl(typeof s.netbox_url === 'string' ? s.netbox_url : '')
    if (has('netbox_token')) setNetboxToken(typeof s.netbox_token === 'string' ? s.netbox_token : '')
    // Seed discovery (Alembic 0022, A9): the SNMP community and WMI
    // credentials. Secrets arrive masked ("********") when stored.
    if (has('snmp_community')) setSnmpCommunity(typeof s.snmp_community === 'string' ? s.snmp_community : '')
    if (has('snmp_use_default_community')) setSnmpUseDefaultCommunity(s.snmp_use_default_community === undefined ? false : String(s.snmp_use_default_community) === 'true')
    if (has('wmi_username')) setWmiUsername(typeof s.wmi_username === 'string' ? s.wmi_username : '')
    if (has('wmi_password')) setWmiPassword(typeof s.wmi_password === 'string' ? s.wmi_password : '')
    if (has('wmi_domain')) setWmiDomain(typeof s.wmi_domain === 'string' ? s.wmi_domain : '')
    // totp_required_roles: stored as a JSON list; accept a plain
    // comma-separated string too (defensive).
    if (has('totp_required_roles')) {
      const totpRoles = s.totp_required_roles
      if (Array.isArray(totpRoles)) setTotpRequiredRoles(totpRoles.map(String).join(', '))
      else if (typeof totpRoles === 'string') {
        try {
          const parsed = totpRoles.trim() ? JSON.parse(totpRoles) : []
          setTotpRequiredRoles(Array.isArray(parsed) ? parsed.map(String).join(', ') : totpRoles)
        } catch {
          setTotpRequiredRoles(totpRoles)
        }
      } else setTotpRequiredRoles('')
    }
  }

  function loadEmailRows() {
    api
      .get('/notifications/settings')
      .then((d) =>
        setEmailRows(
          asArray<Record<string, unknown>>(d)
            .filter((r) => r.channel === 'email')
            .map((r) => {
              const cfg = (r.config ?? {}) as Record<string, unknown>
              const dest = [cfg.recipients, cfg.to, cfg.email].find((v) => typeof v === 'string' && v)
              return {
                event_type: typeof r.event_type === 'string' ? r.event_type : '',
                enabled: r.enabled === true,
                recipients: typeof dest === 'string' ? dest : '',
              }
            }),
        ),
      )
      .catch(() => setEmailRows([]))
  }

  function load() {
    setLoading(true)
    setError('')
    api
      .get<SettingsResponse>('/settings')
      .then(applySettings)
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    loadEmailRows()
  }
  useEffect(load, [])

  /** Switching provider pre-fills host/port/TLS from the preset. It never
   *  touches the password field, so a saved app password survives the switch. */
  function changeSmtpProvider(p: string) {
    setSmtpProvider(p)
    const preset = SMTP_PRESETS[p]
    if (preset) {
      setSmtpHost(preset.host)
      setSmtpPort(preset.port)
      setSmtpUseTls(preset.useTls)
    }
  }

  /** The payload for PUT /settings (all keys the backend reads). */
  function settingsPayload(): Record<string, string> {
    const roleMap: Record<string, string> = {}
    for (const row of roleMapRows) {
      if (row.group.trim()) roleMap[row.group.trim()] = row.role
    }
    return {
      max_concurrent_scans: String(maxConcurrent),
      scan_retention_days: String(retentionDays),
      default_timing: defaultTiming,
      notifications_enabled: String(notificationsEnabled),
      rogue_alerts_enabled: String(rogueAlertsEnabled),
      max_scan_hosts: String(maxScanHosts),
      dns_search_domain: dnsSearchDomain.trim(),
      dns_server: dnsServer.trim(),
      auto_classification_mode: autoClassificationMode,
      radius_enabled: String(radiusEnabled),
      radius_host: radiusHost.trim(),
      radius_port: String(radiusPort),
      // Sending "********" back keeps the stored secret (backend rule).
      radius_secret: radiusSecret,
      radius_timeout: String(radiusTimeout),
      radius_retries: String(radiusRetries),
      radius_role_map: JSON.stringify(roleMap),
      smtp_provider: smtpProvider,
      smtp_host: smtpHost.trim(),
      smtp_port: String(smtpPort),
      smtp_use_tls: String(smtpUseTls),
      smtp_user: smtpUser.trim(),
      // Sending "********" (or "") back keeps the stored app password.
      smtp_password: smtpPassword,
      smtp_from: smtpFrom.trim(),
      // Telegram bot token (system-level, Alembic 0025): sending
      // "********" (or "") back keeps the stored token.
      telegram_bot_token: telegramBotToken,
      // NetBox system default (Alembic 0025): the fallback connection
      // for users who never set their own in My settings. Sending
      // "********" (or "") back keeps the stored token.
      netbox_url: netboxUrl.trim(),
      netbox_token: netboxToken,
      // Seed discovery (Alembic 0022, A9): the SNMP community and WMI
      // credentials. Sending "********" (or "") back keeps the stored
      // secret (backend rule, same as the other secrets).
      snmp_community: snmpCommunity,
      snmp_use_default_community: String(snmpUseDefaultCommunity),
      wmi_username: wmiUsername.trim(),
      wmi_password: wmiPassword,
      wmi_domain: wmiDomain.trim(),
      // Roles that must have TOTP enabled (empty list = nobody forced).
      totp_required_roles: JSON.stringify(
        totpRequiredRoles.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
      ),
    }
  }

  async function persistSettings(): Promise<SettingsResponse> {
    const saved = await api.put<SettingsResponse>('/settings', settingsPayload())
    applySettings(saved)
    return saved
  }

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    try {
      // Backend stores every value as a string; send exactly the keys it reads.
      await persistSettings()
      push('success', 'Settings saved')
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  function toggleSection(id: string) {
    setCollapsedSections((prev) => {
      const next = { ...prev, [id]: !prev[id] }
      try {
        localStorage.setItem(SETTINGS_COLLAPSED_KEY, JSON.stringify(next))
      } catch {
        // Storage unavailable (private mode) — collapse still works
        // for this visit, it just is not remembered.
      }
      return next
    })
  }

  /** Props shared by every saveable section card. */
  function sectionProps(id: Exclude<SettingsSectionId, 'purge'>) {
    return {
      id,
      collapsed: !!collapsedSections[id],
      onToggle: toggleSection,
      onSave: () => void saveSection(id),
      saving: !!sectionBusy[id],
      saveDisabled: !canEdit,
      feedback: sectionFeedback[id],
    }
  }

  /** Save one section only: PUT just that section's keys (the
   *  backend merges), then apply only those keys back to state —
   *  unsaved edits in other sections are left exactly as typed.
   *  Success / error feedback shows on this section. */
  async function saveSection(id: Exclude<SettingsSectionId, 'purge'>) {
    const keys = SECTION_KEYS[id]
    setSectionBusy((prev) => ({ ...prev, [id]: true }))
    setSectionFeedback((prev) => ({ ...prev, [id]: undefined }))
    try {
      const full = settingsPayload()
      const payload: Record<string, string> = {}
      for (const k of keys) payload[k] = full[k]
      const saved = await api.put<SettingsResponse>('/settings', payload)
      applySettings(saved, new Set(keys))
      setSectionFeedback((prev) => ({ ...prev, [id]: { kind: 'success', text: 'Saved' } }))
    } catch (err) {
      setSectionFeedback((prev) => ({ ...prev, [id]: { kind: 'error', text: getErrorMessage(err) } }))
    } finally {
      setSectionBusy((prev) => ({ ...prev, [id]: false }))
    }
  }

  async function testEmail() {
    setEmailTestBusy(true)
    setEmailTestResult('')
    try {
      // Save first: the test send reads the stored settings, and the
      // server .env still has the placeholder SMTP host.
      await persistSettings()
      const res = await api.post<{ status: string; to?: string }>('/notifications/test', {
        channel: 'email',
        config: { to: emailTestRecipient.trim() },
      })
      setEmailTestResult(`sent — ${res.status}${res.to ? ` to ${res.to}` : ''}`)
      push('success', 'Test email sent')
    } catch (err) {
      const msg = getErrorMessage(err)
      setEmailTestResult(`error: ${msg}`)
      push('error', msg)
    } finally {
      setEmailTestBusy(false)
    }
  }

  async function testRadius() {
    setTestBusy(true)
    setTestResult('')
    try {
      const res = await api.post<{ status: string; detail: string }>('/settings/radius/test', {
        username: testUser.trim(),
        password: testPass,
      })
      setTestResult(`${res.status}: ${res.detail}`)
    } catch (err) {
      setTestResult(`error: ${getErrorMessage(err)}`)
    } finally {
      setTestBusy(false)
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="System settings" sub="Application and scanning defaults — system-wide, superadmin only. Your own settings live in My settings." />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={load} />

  return (
    <div>
      <PageHeader title="System settings" sub="Application, scan and retention settings — system-wide, superadmin only. Your own settings live in My settings." />
      {!canEdit && (
        <div className="mb-4 max-w-3xl">
          <PermissionNote permission="settings.edit" action="changing settings" />
        </div>
      )}
      <form onSubmit={save}>
        <fieldset disabled={!canEdit} className="grid max-w-3xl gap-4 border-0 p-0">
        <SectionCard title="Scan defaults" {...sectionProps('scan-defaults')}>
          <Field label="Max concurrent scans" htmlFor="set-concurrency" hint="How many scans may run at the same time.">
            <input id="set-concurrency" type="number" min={1} max={20} className={inputCls} value={maxConcurrent} onChange={(e) => setMaxConcurrent(Number(e.target.value))} />
          </Field>
          <Field label="Default timing template" htmlFor="set-timing" hint="Used when a scan does not pick its own timing.">
            <select id="set-timing" className={inputCls} value={defaultTiming} onChange={(e) => setDefaultTiming(e.target.value)}>
              {['T0', 'T1', 'T2', 'T3', 'T4', 'T5'].map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </Field>
          <Field label="Data retention (days)" htmlFor="set-retention" hint="How long scan results and history are kept.">
            <input id="set-retention" type="number" min={1} className={inputCls} value={retentionDays} onChange={(e) => setRetentionDays(Number(e.target.value))} />
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={notificationsEnabled} onChange={(e) => setNotificationsEnabled(e.target.checked)} />
            Notifications enabled
          </label>
          <label className="flex items-center gap-2 text-sm" title="When on, a newly discovered device that is not trusted raises a rogue-device alert (see Notifications). Devices already in the inventory were marked trusted by the migration, so this only fires for devices discovered afterwards.">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={rogueAlertsEnabled} onChange={(e) => setRogueAlertsEnabled(e.target.checked)} />
            Rogue device alerts enabled
          </label>
          {/* A10: auto-classification mode (suggest-only by default). */}
          <Field label="Auto-classification" htmlFor="set-auto-class" hint="What scan ingest does with the classifier's guess. Suggest: only records the suggestion (the device's class never changes). Apply: sets the class automatically — a class you set by hand is never overridden.">
            <select id="set-auto-class" className={inputCls} value={autoClassificationMode} onChange={(e) => setAutoClassificationMode(e.target.value as 'suggest' | 'apply')}>
              <option value="suggest">Suggest only (default) — record the suggestion, never change the class</option>
              <option value="apply">Apply — set the class from scan evidence</option>
            </select>
          </Field>
          <Field
            label="Max hosts per scan"
            htmlFor="set-max-hosts"
            hint="A scan covering more hosts than this is refused. Default 1024."
          >
            <input
              id="set-max-hosts"
              type="number"
              min={1}
              max={100000}
              className={inputCls}
              value={maxScanHosts}
              onChange={(e) => {
                const n = Number(e.target.value)
                if (Number.isFinite(n)) setMaxScanHosts(Math.min(100000, Math.max(1, Math.round(n))))
              }}
            />
          </Field>
          <Field
            label="DNS search domain (for bare hostnames)"
            htmlFor="set-dns-search-domain"
            hint="Appended to bare hostnames (PQDNs) — e.g. webserver becomes webserver.corp.example. Leave empty to use the system's search domains (the server already uses corp.example). Comma-separated for more than one."
          >
            <input
              id="set-dns-search-domain"
              className={`${inputCls} font-mono`}
              value={dnsSearchDomain}
              onChange={(e) => setDnsSearchDomain(e.target.value)}
              placeholder="corp.example"
              autoComplete="off"
            />
          </Field>
          <Field
            label="DNS server (optional)"
            htmlFor="set-dns-server"
            hint="IP of the DNS server used for name targets. Leave empty to use the system resolver — only set this if the server cannot resolve your LAN domain. Must be an IP, never a hostname."
          >
            <input
              id="set-dns-server"
              className={`${inputCls} font-mono`}
              value={dnsServer}
              onChange={(e) => setDnsServer(e.target.value)}
              placeholder="e.g. 192.168.1.1"
              autoComplete="off"
            />
          </Field>
        </SectionCard>
        <SectionCard title="Seed discovery — SNMP & WMI" {...sectionProps('seed-discovery')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Credentials for the seed-discovery options on the New Scan form. SNMP asks devices for their description over SNMP (read-only); WMI asks
            Windows hosts about themselves. Turning a protocol on in a scan is not enough on its own — SNMP probes nothing without a community
            string here (or the default-community switch below), and WMI probes nothing without a username and password here.
          </p>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="SNMP community string" htmlFor="set-snmp-community" hint="Read-only community, e.g. public. Stored as a secret — shown masked once saved. Leave empty to disable SNMP discovery.">
              <input id="set-snmp-community" type="password" autoComplete="new-password" className={inputCls} value={snmpCommunity} onChange={(e) => setSnmpCommunity(e.target.value)} placeholder="Leave empty if not using SNMP" />
            </Field>
            <Field label="WMI username" htmlFor="set-wmi-username" hint="Windows account for WMI queries, e.g. administrator. Leave empty to disable WMI discovery.">
              <input id="set-wmi-username" className={inputCls} value={wmiUsername} onChange={(e) => setWmiUsername(e.target.value)} placeholder="e.g. administrator" />
            </Field>
            <Field label="WMI password" htmlFor="set-wmi-password" hint="Password for the WMI account. Stored as a secret — shown masked once saved.">
              <input id="set-wmi-password" type="password" autoComplete="new-password" className={inputCls} value={wmiPassword} onChange={(e) => setWmiPassword(e.target.value)} placeholder="Leave empty if not using WMI" />
            </Field>
            <Field label="WMI domain (optional)" htmlFor="set-wmi-domain" hint="Windows/AD domain for the WMI account. Leave empty for a local account on the target.">
              <input id="set-wmi-domain" className={inputCls} value={wmiDomain} onChange={(e) => setWmiDomain(e.target.value)} placeholder="e.g. HOME" />
            </Field>
          </div>
          <label className="mt-4 flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={snmpUseDefaultCommunity} onChange={(e) => setSnmpUseDefaultCommunity(e.target.checked)} />
            <span>
              Use the default SNMP community “public” when no community is set above
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Off by default. Only turn this on if your devices actually use the factory-default community — “public” is a well-known value and
                should not be enabled on networks you do not trust.
              </span>
            </span>
          </label>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            CDP and LLDP neighbour discovery read the neighbour tables over SNMP, so they need SNMP on with a community configured. Raw CDP/LLDP
            frames cannot reach this scanner from the Docker network — see the New Scan form for the full explanation.
          </p>
        </SectionCard>
        <SectionCard title="RADIUS authentication" {...sectionProps('radius')}>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={radiusEnabled} onChange={(e) => setRadiusEnabled(e.target.checked)} />
            Enable RADIUS authentication
          </label>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            When enabled, sign-in tries the RADIUS server first (PAP). Users accepted by RADIUS are
            auto-provisioned; if the server is unreachable, local login still works.
          </p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <Field label="RADIUS server" htmlFor="set-radius-host" hint="Hostname or IP of the RADIUS server.">
              <input id="set-radius-host" className={inputCls} value={radiusHost} onChange={(e) => setRadiusHost(e.target.value)} placeholder="192.168.1.53" disabled={!radiusEnabled} />
            </Field>
            <Field label="Port" htmlFor="set-radius-port" hint="Authentication port, usually 1812.">
              <input id="set-radius-port" type="number" min={1} max={65535} className={inputCls} value={radiusPort} onChange={(e) => setRadiusPort(Number(e.target.value))} disabled={!radiusEnabled} />
            </Field>
            <Field label="Shared secret" htmlFor="set-radius-secret" hint="Leave the masked value to keep the stored secret.">
              <input id="set-radius-secret" type="password" className={inputCls} value={radiusSecret} onChange={(e) => setRadiusSecret(e.target.value)} autoComplete="off" disabled={!radiusEnabled} />
            </Field>
            <div className="grid grid-cols-2 gap-4">
              <Field label="Timeout (s)" htmlFor="set-radius-timeout" hint="Seconds to wait per attempt.">
                <input id="set-radius-timeout" type="number" min={1} max={120} className={inputCls} value={radiusTimeout} onChange={(e) => setRadiusTimeout(Number(e.target.value))} disabled={!radiusEnabled} />
              </Field>
              <Field label="Retries" htmlFor="set-radius-retries" hint="Total send attempts.">
                <input id="set-radius-retries" type="number" min={1} max={10} className={inputCls} value={radiusRetries} onChange={(e) => setRadiusRetries(Number(e.target.value))} disabled={!radiusEnabled} />
              </Field>
            </div>
          </div>
          <div className="mt-4">
            <h3 className="mb-2 text-sm font-medium">Role mapping (RADIUS group → MosNIC role)</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              The server&apos;s Filter-Id (or Class) value is looked up here; a value that is itself a
              role name is used directly, and anything unmapped becomes junior.
            </p>
            {roleMapRows.map((row, i) => (
              <div key={i} className="mb-2 flex items-center gap-2">
                <input className={inputCls} value={row.group} placeholder="Group name, e.g. NetAdmins" disabled={!radiusEnabled}
                  onChange={(e) => setRoleMapRows(roleMapRows.map((r, j) => (j === i ? { ...r, group: e.target.value } : r)))} />
                <select className={inputCls} value={row.role} disabled={!radiusEnabled}
                  onChange={(e) => setRoleMapRows(roleMapRows.map((r, j) => (j === i ? { ...r, role: e.target.value } : r)))}>
                  {ROLES.map((r) => (
                    <option key={r} value={r}>{ROLE_LABELS[r]}</option>
                  ))}
                </select>
                <Button type="button" variant="ghost" disabled={!radiusEnabled}
                  onClick={() => setRoleMapRows(roleMapRows.filter((_, j) => j !== i))}>
                  Remove
                </Button>
              </div>
            ))}
            <Button type="button" variant="secondary" disabled={!radiusEnabled}
              onClick={() => setRoleMapRows([...roleMapRows, { group: '', role: 'junior' }])}>
              Add mapping
            </Button>
          </div>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">Test connection</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              Sends a real Access-Request using the <em>saved</em> RADIUS settings — save first if you changed them.
            </p>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-36 flex-1">
                <Field label="Test username" htmlFor="set-radius-test-user">
                  <input id="set-radius-test-user" className={inputCls} value={testUser} onChange={(e) => setTestUser(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <div className="min-w-36 flex-1">
                <Field label="Test password" htmlFor="set-radius-test-pass">
                  <input id="set-radius-test-pass" type="password" className={inputCls} value={testPass} onChange={(e) => setTestPass(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <Button type="button" variant="secondary" disabled={testBusy || !testUser || !testPass} onClick={testRadius}>
                {testBusy ? 'Testing…' : 'Test connection'}
              </Button>
            </div>
            {testResult && (
              <p className="mt-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-800" role="status">
                {testResult}
              </p>
            )}
          </div>
        </SectionCard>
        <SectionCard title="Email / SMTP" {...sectionProps('email')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Scan and vulnerability alerts are sent from this mailbox. Yahoo is the default — host, port
            and sending address are pre-filled, so the only thing to enter is a Yahoo app password.
            Gmail works the same way with a Google app password.
          </p>
          <Field label="Provider" htmlFor="set-smtp-provider" hint="Picking a provider pre-fills host, port and TLS. It never clears a saved app password.">
            <select id="set-smtp-provider" className={inputCls} value={smtpProvider} onChange={(e) => changeSmtpProvider(e.target.value)}>
              <option value="yahoo">Yahoo Mail (default)</option>
              <option value="gmail">Gmail</option>
              <option value="custom">Custom SMTP server</option>
            </select>
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="SMTP host" htmlFor="set-smtp-host" hint="Leave empty to disable email sending.">
              <input id="set-smtp-host" className={inputCls} value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.mail.yahoo.com" />
            </Field>
            <Field label="Port" htmlFor="set-smtp-port" hint="587 with STARTTLS for Yahoo and Gmail.">
              <input id="set-smtp-port" type="number" min={1} max={65535} className={inputCls} value={smtpPort} onChange={(e) => setSmtpPort(Number(e.target.value))} />
            </Field>
            <Field label="Username" htmlFor="set-smtp-user" hint="Usually the full sending address.">
              <input id="set-smtp-user" className={inputCls} value={smtpUser} onChange={(e) => setSmtpUser(e.target.value)} placeholder="you@example.com" autoComplete="off" />
            </Field>
            <Field label="App password" htmlFor="set-smtp-password" hint="Leave the masked value to keep the saved password.">
              <input id="set-smtp-password" type="password" className={inputCls} value={smtpPassword} onChange={(e) => setSmtpPassword(e.target.value)} placeholder="Yahoo / Google app password" autoComplete="off" />
            </Field>
          </div>
          <Field label="From address" htmlFor="set-smtp-from" hint="The address alerts are sent from.">
            <input id="set-smtp-from" type="email" className={inputCls} value={smtpFrom} onChange={(e) => setSmtpFrom(e.target.value)} placeholder="you@example.com" />
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={smtpUseTls} onChange={(e) => setSmtpUseTls(e.target.checked)} />
            Use STARTTLS (recommended for Yahoo and Gmail)
          </label>
          <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
            App password, not your main account password: Yahoo — Account Security → App passwords →
            generate one for Mail. Gmail — Google Account → Security → 2-Step Verification → App
            passwords → Mail. MosNIC cannot generate it for you, and never asks for your main password.
          </p>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">Send test email</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              Saves these settings first, then sends a real test email and shows the result — success
              or the actual error from the mail server.
            </p>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-48 flex-1">
                <Field label="Test recipient" htmlFor="set-smtp-test-to">
                  <input id="set-smtp-test-to" type="email" className={inputCls} value={emailTestRecipient} onChange={(e) => setEmailTestRecipient(e.target.value)} />
                </Field>
              </div>
              <Button type="button" variant="secondary" disabled={emailTestBusy || !emailTestRecipient.trim()} onClick={testEmail}>
                {emailTestBusy ? 'Sending…' : 'Send test email'}
              </Button>
            </div>
            {emailTestResult && (
              <p className="mt-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-800" role="status">
                {emailTestResult}
              </p>
            )}
          </div>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">Email notification rows</h3>
            {emailRows.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">
                No email notification rows yet — add one on the{' '}
                <a href="/notifications" className="font-medium text-teal-600 hover:underline">Notifications</a>{' '}
                page (pick channel Email, an event, and recipient addresses).
              </p>
            ) : (
              <ul className="space-y-1 text-sm">
                {emailRows.map((row, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-2">
                    <Badge color={row.enabled ? 'green' : 'slate'}>{row.enabled ? 'Enabled' : 'Disabled'}</Badge>
                    <span className="font-mono text-xs">{row.event_type}</span>
                    <span className="text-slate-500 dark:text-slate-400">{row.recipients || 'no recipient set'}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </SectionCard>
        <SectionCard title="Notifications — system" {...sectionProps('notifications')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            The switch below is the system-wide kill-switch: when it is off, no notification is sent to anyone. Each user&apos;s own
            notification rules and chat ids live in their{' '}
            <a href="/my-settings" className="font-medium text-teal-600 hover:underline">My settings</a> — a superadmin cannot see or change
            another user&apos;s personal notification settings.
          </p>
          <Field label="Telegram bot token" htmlFor="set-telegram-token" hint="The shared bot token for every user's Telegram alerts (system-level). Shown as ******** when one is saved; leave it as-is to keep it, or paste a new one to replace it. Each user's own chat id lives in their My settings.">
            <input id="set-telegram-token" type="password" className={inputCls} value={telegramBotToken} onChange={(e) => setTelegramBotToken(e.target.value)} placeholder="123456:ABC-DEF…" autoComplete="off" />
          </Field>
        </SectionCard>
        <SectionCard title="NetBox — system default" {...sectionProps('netbox')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            The shared NetBox connection, used by any user who has not connected their own NetBox in{' '}
            <a href="/my-settings" className="font-medium text-teal-600 hover:underline">My settings</a>. A user with their own connection
            always uses that instead — changing this never affects them.
          </p>
          <Field label="NetBox URL" htmlFor="set-netbox-url" hint="Base URL of the shared NetBox, e.g. http://netbox.example.com:8000. Empty = no system default.">
            <input id="set-netbox-url" className={inputCls} value={netboxUrl} onChange={(e) => setNetboxUrl(e.target.value)} placeholder="http://netbox.example.com:8000" />
          </Field>
          <Field label="NetBox API token" htmlFor="set-netbox-token" hint="Shown as ******** when one is saved; leave it as-is to keep it, or paste a new one to replace it. The token needs read access to devices.">
            <input id="set-netbox-token" type="password" className={inputCls} value={netboxToken} onChange={(e) => setNetboxToken(e.target.value)} placeholder="NetBox API token" autoComplete="off" />
          </Field>
        </SectionCard>
        <SectionCard title="Two-factor authentication (roles)" {...sectionProps('totp')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Roles listed here must have two-factor authentication (TOTP) enabled before they can
            finish signing in — a user in a listed role without TOTP gets a setup prompt at
            sign-in instead of a session. Leave it empty and TOTP stays opt-in for everyone.
            Your own two-factor setup lives in the section below this form, not here.
          </p>
          <Field label="Roles that require two-factor authentication" htmlFor="set-totp-roles" hint="Comma-separated role names, e.g. superadmin, senior. Leave empty to require it for nobody.">
            <input id="set-totp-roles" className={inputCls} value={totpRequiredRoles} onChange={(e) => setTotpRequiredRoles(e.target.value)} placeholder="superadmin, senior" />
          </Field>
        </SectionCard>
        {canPurge && (
          <SectionCard title="Data retention — purge" id="purge" collapsed={!!collapsedSections.purge} onToggle={toggleSection}>
            <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
              Permanently delete old data, using the same purge rules as the list pages. Purging
              cannot be undone. With no age (and no other filter) a purge deletes
              everything in that category, so it asks you to type PURGE first.
            </p>
            <Field label="Older than (days)" htmlFor="set-purge-age" hint="Leave blank to purge everything in the chosen category (typed confirmation required).">
              <input
                id="set-purge-age"
                type="number"
                min={0}
                className={inputCls}
                value={retentionAge}
                onChange={(e) => setRetentionAge(e.target.value)}
                placeholder="e.g. 90"
              />
            </Field>
            <label className="mb-4 flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={purgeArchivedOnly} onChange={(e) => setPurgeArchivedOnly(e.target.checked)} />
              Archived only (scans, reports, devices, findings)
            </label>
            <div className="mb-4">
              <label className="mb-1 block text-sm font-medium text-slate-700 dark:text-slate-300" htmlFor="set-purge-severity">
                Findings severity (findings purge only)
              </label>
              <select id="set-purge-severity" className={inputCls} value={purgeSeverity} onChange={(e) => setPurgeSeverity(e.target.value)}>
                <option value="">Any severity</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <div className="flex flex-wrap gap-2">
              {(['scans', 'reports', 'devices', 'findings', 'logs'] as PurgeTarget[]).map((t) => (
                <Button key={t} type="button" variant="danger" onClick={() => setPurgeTarget(t)}>
                  Purge {PURGE_LABELS[t]}
                </Button>
              ))}
            </div>
          </SectionCard>
        )}
        <div className="flex items-center gap-3">
          <Button type="submit" disabled={busy}>
            {busy ? 'Saving…' : 'Save settings'}
          </Button>
          <Badge color="slate">Changes apply to new scans</Badge>
        </div>
        </fieldset>
      </form>
      <div className="mt-4 max-w-3xl">
        <TotpSection />
      </div>
      <ConfirmDialog
        open={purgeTarget !== null}
        onClose={() => setPurgeTarget(null)}
        onConfirm={runPurge}
        title={`Purge ${purgeTarget ? PURGE_LABELS[purgeTarget] : ''}?`}
        message={purgeDescription()}
        confirmLabel="Purge"
        requireType={purgeNeedsTyping() ? 'PURGE' : undefined}
        requireTypeHint="Purging with no filters deletes everything in this category. Type PURGE to confirm."
      />
    </div>
  )
}

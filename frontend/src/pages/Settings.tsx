import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import {
  api,
  asArray,
  createArpSource,
  createEngineCredential,
  deleteArpSource,
  deleteEngineCredential,
  getErrorMessage,
  listArpSources,
  listEngineCredentials,
  syncArpSourceNow,
  testArpSource,
  testEngineCredential,
  updateArpSource,
  updateEngineCredential,
  type EngineCredential,
} from '../api/client'
import type { ArpSource, ArpSourceInput, ArpSourceKind, ArpSourceMethod, ArpTestResult } from '../api/types'
import { ARP_DEFAULT_PORTS, ARP_KIND_LABELS, ARP_KINDS, ARP_METHOD_LABELS, ARP_METHODS_BY_KIND } from '../api/types'
import { SUBFINDER_SOURCES } from './engines/engineConfigs'
import { Badge, Button, Card, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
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
 *   STARTTLS, sending as user@example.com) — the user only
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
  | 'engine-harvester' | 'engine-masscan' | 'engine-amass'
  | 'engine-whatweb' | 'engine-nikto' | 'engine-gobuster'
  | 'engine-ffuf' | 'engine-snmp' | 'engine-zmap'
  | 'engine-prowler' | 'engine-massdns' | 'engine-subfinder' | 'engine-credentials'
  | 'radius' | 'email' | 'notifications' | 'netbox' | 'totp' | 'purge'
  | 'arp-sources' | 'syslog'

/** 1.10.0 engine settings (backend/app/engines.py ENGINE_SETTINGS):
 *  one toggle per engine (default OFF) plus each engine's defaults.
 *  The backend validates them (see settings.py _validate); the
 *  masked secret snmp_communities follows the same "********" rule
 *  as the other secrets. No cap settings exist anywhere — rates are
 *  pre-fills only, with no upper bound. */
const ENGINE_SETTING_DEFAULTS: Record<string, string> = {
  harvester_enabled: 'false',
  harvester_default_sources: 'certspotter,crt-name,shodanct,thc,hackertarget,rapiddns,robtex,urlscan,haveibeenpwned,hudsonrock',
  harvester_limit_per_source: '500',
  harvester_timeout_seconds: '1800',
  harvester_dns_lookup: 'false',
  masscan_enabled: 'false',
  masscan_default_rate: '100',
  masscan_timeout_seconds: '0',
  amass_enabled: 'false',
  amass_timeout_minutes: '30',
  amass_passive: 'true',
  amass_brute: 'false',
  amass_active: 'false',
  whatweb_enabled: 'false',
  whatweb_aggression: '1',
  nikto_enabled: 'false',
  nikto_tuning: '',
  nikto_timeout_seconds: '10',
  gobuster_enabled: 'false',
  gobuster_threads: '10',
  gobuster_wordlist: 'default',
  ffuf_enabled: 'false',
  ffuf_threads: '10',
  ffuf_auto_calibrate: 'true',
  ffuf_match_codes: '200,301,302,403',
  ffuf_wordlist: 'default',
  snmp_enabled: 'false',
  snmp_version: '2c',
  snmp_timeout_seconds: '5',
  snmp_retries: '1',
  snmp_communities: '',
  zmap_enabled: 'false',
  zmap_default_rate: '10000',
  zmap_timeout_seconds: '0',
  zmap_max_runtime_seconds: '0',
  zmap_cooldown_seconds: '5',
  // 1.14.0 engine pack defaults (backend/app/engines.py ENGINE_SETTINGS).
  prowler_enabled: 'false',
  prowler_default_severity: '',
  prowler_providers: 'aws,azure,gcp',
  prowler_timeout_seconds: '3600',
  massdns_enabled: 'false',
  massdns_resolvers: 'system',
  massdns_custom_resolvers: '',
  massdns_record_types: 'A,AAAA',
  massdns_retries: '50',
  massdns_timeout_seconds: '0',
  subfinder_enabled: 'false',
  subfinder_all: 'false',
  subfinder_recursive: 'false',
  subfinder_sources: '',
  subfinder_timeout_seconds: '0',
}
const ENGINE_SETTING_KEYS = Object.keys(ENGINE_SETTING_DEFAULTS)

/** Backend keys each section saves. PUT /settings merges, so a
 *  section sends only its own keys and nothing else changes.
 *  The host cap (max_scan_hosts) and the DNS settings live in
 *  "Scan defaults" now — the "Scan allowlist" and "Scanning scope"
 *  sections were removed 2026-11-29 with the public scope checks. */
const SECTION_KEYS: Record<SettingsSectionId, string[]> = {
  'scan-defaults': ['max_concurrent_scans', 'scan_retention_days', 'default_timing', 'notifications_enabled', 'rogue_alerts_enabled', 'auto_classification_mode', 'max_scan_hosts', 'dns_search_domain', 'dns_server'],
  'seed-discovery': ['snmp_community', 'snmp_use_default_community', 'wmi_username', 'wmi_password', 'wmi_domain'],
  // 1.10.1: one section per engine, each with its own Save (the user
  // could not find a save for the new capabilities). The key lists
  // must match backend/app/engines.py ENGINE_SETTINGS exactly.
  'engine-harvester': ['harvester_enabled', 'harvester_default_sources', 'harvester_limit_per_source', 'harvester_timeout_seconds', 'harvester_dns_lookup'],
  'engine-masscan': ['masscan_enabled', 'masscan_default_rate', 'masscan_timeout_seconds'],
  'engine-amass': ['amass_enabled', 'amass_timeout_minutes', 'amass_passive', 'amass_brute', 'amass_active'],
  'engine-whatweb': ['whatweb_enabled', 'whatweb_aggression'],
  'engine-nikto': ['nikto_enabled', 'nikto_tuning', 'nikto_timeout_seconds'],
  'engine-gobuster': ['gobuster_enabled', 'gobuster_threads', 'gobuster_wordlist'],
  'engine-ffuf': ['ffuf_enabled', 'ffuf_threads', 'ffuf_auto_calibrate', 'ffuf_match_codes', 'ffuf_wordlist'],
  'engine-snmp': ['snmp_enabled', 'snmp_version', 'snmp_timeout_seconds', 'snmp_retries', 'snmp_communities'],
  'engine-zmap': ['zmap_enabled', 'zmap_default_rate', 'zmap_timeout_seconds', 'zmap_max_runtime_seconds', 'zmap_cooldown_seconds'],
  radius: ['radius_enabled', 'radius_host', 'radius_port', 'radius_secret', 'radius_timeout', 'radius_retries', 'radius_role_map'],
  email: ['smtp_provider', 'smtp_host', 'smtp_port', 'smtp_use_tls', 'smtp_user', 'smtp_password', 'smtp_from'],
  notifications: ['telegram_bot_token'],
  netbox: ['netbox_url', 'netbox_token', 'netbox_lookup_enabled'],
  // 1.12.0 syslog / SIEM: the global kill-switch (off by default),
  // the hostname the SIEM sees, the optional PEN, and the queue cap.
  syslog: ['syslog_enabled', 'syslog_hostname', 'syslog_pen', 'syslog_max_queued'],
  totp: ['totp_required_roles'],
  // 1.14.0 engine pack: Prowler (cloud), massdns, subfinder.
  'engine-prowler': ['prowler_enabled', 'prowler_default_severity', 'prowler_providers', 'prowler_timeout_seconds'],
  'engine-massdns': ['massdns_enabled', 'massdns_resolvers', 'massdns_custom_resolvers', 'massdns_record_types', 'massdns_retries', 'massdns_timeout_seconds'],
  'engine-subfinder': ['subfinder_enabled', 'subfinder_all', 'subfinder_recursive', 'subfinder_sources', 'subfinder_timeout_seconds'],
  // 1.14.0 engine credentials: no /settings keys — credentials are
  // saved through their own API (POST/PUT /engine-credentials), so
  // the section's Save persists the open draft (see saveCredDraft).
  'engine-credentials': [],
  // 1.10.7 ARP sources: no /settings keys — sources are saved through
  // their own API (POST/PUT /arp-sources), so the section's Save
  // persists the open draft instead of PUT /settings (see saveArpDraft).
  'arp-sources': [],
  // 1.17.11 ARP sync controls: the only /settings key in the purge
  // section — how many sync runs to keep per ARP source (0 = keep
  // every run). The purge buttons themselves are not settings.
  purge: ['arp_runs_keep_last'],
}

type SectionFeedback = { kind: 'success' | 'error'; text: string } | undefined

/** One collapsible section with its own Save button. The header
 *  (title + Save) is always visible; the body collapses. Feedback
 *  from that section's own save shows under the header, on the
 *  section it belongs to.
 *  1.17.13: `className` carries the grid span (full-width sections
 *  take `lg:col-span-2`); padding is p-5, page-scoped to Settings. */
function SectionCard({
  id, title, collapsed, onToggle, onSave, saving, saveDisabled, feedback, children, className = '',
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
  className?: string
}) {
  // 1.17.0: every section is an anchor target (`#section-<id>`) so
  // the global search can deep-link to it. scroll-mt keeps the card
  // title clear of the sticky header when scrolled into view.
  return (
    <Card className={`scroll-mt-20 p-4 ${className}`} id={`section-${id}`}>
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

/** One engine inside the Engines group (1.17.13, brief §3.2): a row
 *  with the enable toggle, the engine name, a one-line summary of
 *  its job and key defaults, an expand chevron, and its own Save —
 *  exactly as the old section card had it in its header, visible
 *  whether the row is open or not. Expanding the row reveals the
 *  engine's fields. The row's anchor (`#section-<id>`) is the same
 *  one the old section card carried, so global-search deep links
 *  keep landing on the same engine. */
function EngineRow({
  id, name, summary, enabled, onEnabledChange, collapsed, onToggle, onSave, saving, saveDisabled, feedback, children,
}: {
  id: string
  name: string
  summary: string
  enabled: boolean
  onEnabledChange: (v: boolean) => void
  collapsed: boolean
  onToggle: (id: string) => void
  onSave?: () => void
  saving?: boolean
  saveDisabled?: boolean
  feedback?: SectionFeedback
  children: ReactNode
}) {
  return (
    <div id={`section-${id}`} className="scroll-mt-20 rounded-lg border border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-900">
      <div className="flex items-center gap-3 px-3 py-1.5">
        <input
          type="checkbox"
          className="h-4 w-4 shrink-0 accent-teal-600"
          checked={enabled}
          onChange={(e) => onEnabledChange(e.target.checked)}
          aria-label={`Enable ${name}`}
        />
        <button
          type="button"
          onClick={() => onToggle(id)}
          aria-expanded={!collapsed}
          aria-label={collapsed ? `Expand ${name} settings` : `Collapse ${name} settings`}
          title={collapsed ? `Expand ${name} settings` : `Collapse ${name} settings`}
          className="flex min-w-0 flex-1 items-center gap-2 text-left"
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
          <span className="shrink-0 text-sm font-semibold">{name}</span>
          <span className="min-w-0 truncate text-sm text-slate-500 dark:text-slate-400">{summary}</span>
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
          className={`px-3 pb-2 text-sm ${feedback.kind === 'error' ? 'text-red-600 dark:text-red-400' : 'text-emerald-700 dark:text-emerald-400'}`}
        >
          {feedback.text}
        </p>
      )}
      {!collapsed && <div className="border-t border-slate-200 px-4 py-4 dark:border-slate-700">{children}</div>}
    </div>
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

/** 1.14.0 engine credentials: the vault form's draft. The secret is
 *  blank for a new credential and blank for an edit unless the user
 *  types a replacement — the backend keeps the stored secret when
 *  the field is blank (its masked "********" is never sent back).
 *  Provider is derived from the kind for Prowler; for subfinder it
 *  is the source the key belongs to. */
type CredKind = 'prowler_aws' | 'prowler_azure' | 'prowler_gcp' | 'subfinder'

interface CredDraft {
  id?: string
  name: string
  kind: CredKind
  provider: string
  access_key_id: string
  tenant_id: string
  client_id: string
  subscription_id: string
  secret: string
  session_token: string
}

const CRED_KIND_LABELS: Record<CredKind, string> = {
  prowler_aws: 'Prowler — AWS',
  prowler_azure: 'Prowler — Azure',
  prowler_gcp: 'Prowler — GCP',
  subfinder: 'subfinder — API key',
}

function newCredDraft(): CredDraft {
  return {
    name: '',
    kind: 'prowler_aws',
    provider: 'aws',
    access_key_id: '',
    tenant_id: '',
    client_id: '',
    subscription_id: '',
    secret: '',
    session_token: '',
  }
}

function credDraftFromRow(c: EngineCredential): CredDraft {
  const d = newCredDraft()
  d.id = c.id
  d.name = c.name
  d.kind = c.kind as CredKind
  d.provider = c.provider
  d.access_key_id = c.identifiers.access_key_id || ''
  d.tenant_id = c.identifiers.tenant_id || ''
  d.client_id = c.identifiers.client_id || ''
  d.subscription_id = c.identifiers.subscription_id || ''
  return d
}

/** 1.10.7 ARP sources: the source form's draft. Numbers are strings
 *  here because they are typed into text inputs; saveArpDraft parses
 *  them. Credential fields hold the backend's masked "********" when
 *  the value is stored — sending that back keeps it unchanged (the
 *  same rule as the RADIUS secret / SMTP password). */
interface ArpSourceDraft {
  id?: string
  name: string
  kind: ArpSourceKind
  method: ArpSourceMethod
  host: string
  port: string
  username: string
  api_key: string
  secret: string
  auth_protocol: string
  priv_protocol: string
  security_level: string
  context: string
  engine_id: string
  ssh_key: string
  priv_password: string
  tls_fingerprint: string
  enabled: boolean
  priority: string
  interval_minutes: string
}

function newArpDraft(): ArpSourceDraft {
  return {
    name: '',
    kind: 'opnsense',
    method: 'api',
    host: '',
    port: String(ARP_DEFAULT_PORTS.api),
    username: '',
    api_key: '',
    secret: '',
    auth_protocol: 'SHA',
    priv_protocol: 'AES-128',
    security_level: 'authPriv',
    context: '',
    engine_id: '',
    ssh_key: '',
    priv_password: '',
    tls_fingerprint: '',
    enabled: true,
    priority: '0',
    interval_minutes: '',
  }
}

function editArpDraft(s: ArpSource): ArpSourceDraft {
  return {
    id: s.id,
    name: s.name,
    kind: s.kind,
    method: s.method,
    host: s.host,
    port: String(s.port ?? ''),
    username: s.username ?? '',
    api_key: s.api_key ?? '',
    secret: s.secret ?? '',
    auth_protocol: s.auth_protocol ?? 'SHA',
    priv_protocol: s.priv_protocol ?? 'AES-128',
    security_level: s.security_level ?? 'authPriv',
    context: s.context ?? '',
    engine_id: s.engine_id ?? '',
    ssh_key: s.ssh_key ?? '',
    priv_password: s.priv_password ?? '',
    tls_fingerprint: s.tls_fingerprint ?? '',
    enabled: s.enabled,
    priority: String(s.priority ?? 0),
    interval_minutes: s.interval_minutes != null ? String(s.interval_minutes) : '',
  }
}

export default function Settings() {
  const [maxConcurrent, setMaxConcurrent] = useState(3)
  const [retentionDays, setRetentionDays] = useState(90)
  // 1.17.11 ARP sync controls: sync runs kept per source, newest
  // first (0 = keep every run). Saved by this section's Save (the
  // purge section) and by the top-level Save settings.
  const [arpRunsKeepLast, setArpRunsKeepLast] = useState(5)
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
  // IPAM lookup kill-switch (1.11.0): the global off-switch for the
  // NetBox IPAM lookup tab. On by default.
  const [netboxLookupEnabled, setNetboxLookupEnabled] = useState(true)
  // 1.12.0 syslog / SIEM: the global kill-switch (off by default),
  // the hostname the SIEM sees, the optional PEN, and the queue cap.
  const [syslogEnabled, setSyslogEnabled] = useState(false)
  const [syslogHostname, setSyslogHostname] = useState('mosnic')
  const [syslogPen, setSyslogPen] = useState('')
  const [syslogMaxQueued, setSyslogMaxQueued] = useState(10000)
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
  // 1.10.0 engines: one state object for all 30 engine keys
  // (ENGINE_SETTING_DEFAULTS above) instead of 30 useState hooks.
  // Values are the backend's strings ("true"/"false", numbers as
  // strings); missing keys fall back to the defaults above.
  const [engineSettings, setEngineSettings] = useState<Record<string, string>>({})
  const eng = (key: string): string => engineSettings[key] ?? ENGINE_SETTING_DEFAULTS[key] ?? ''
  const engBool = (key: string): boolean => eng(key) === 'true'
  const setEng = (key: string, value: string) =>
    setEngineSettings((prev) => ({ ...prev, [key]: value }))
  const setEngBool = (key: string, value: boolean) => setEng(key, value ? 'true' : 'false')
  const [emailTestResult, setEmailTestResult] = useState('')
  const [emailTestBusy, setEmailTestBusy] = useState(false)
  const [emailRows, setEmailRows] = useState<EmailNotifRow[]>([])
  // 1.10.7 ARP sources (superadmin only): the source list plus the
  // open editor draft, per-source Test results, and the delete target.
  const [arpSources, setArpSources] = useState<ArpSource[]>([])
  const [arpLoading, setArpLoading] = useState(false)
  const [arpError, setArpError] = useState('')
  const [arpDraft, setArpDraft] = useState<ArpSourceDraft | null>(null)
  const [arpSaving, setArpSaving] = useState(false)
  const [arpTestResults, setArpTestResults] = useState<Record<string, ArpTestResult>>({})
  const [arpTestBusy, setArpTestBusy] = useState<Record<string, boolean>>({})
  const [arpSyncBusy, setArpSyncBusy] = useState<Record<string, boolean>>({})
  const [arpDeleteTarget, setArpDeleteTarget] = useState<ArpSource | null>(null)
  // 1.14.0 engine credentials (superadmin only): the vault list plus
  // the open editor draft and the delete target. Secrets are never
  // returned by the API — the draft's secret is blank unless the
  // user types a replacement.
  const [credentials, setCredentials] = useState<EngineCredential[]>([])
  const [credLoading, setCredLoading] = useState(false)
  const [credError, setCredError] = useState('')
  const [credDraft, setCredDraft] = useState<CredDraft | null>(null)
  const [credSaving, setCredSaving] = useState(false)
  const [credTestBusy, setCredTestBusy] = useState<Record<string, boolean>>({})
  const [credDeleteTarget, setCredDeleteTarget] = useState<EngineCredential | null>(null)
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
  // 1.17.13 §3.6: the in-page engine filter — transient, never
  // persisted (a persisted filter would hide engines on the next
  // visit). It matches the engine name and its one-line summary.
  const [engineFilter, setEngineFilter] = useState('')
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
  const { hasPermission, isAdmin } = useAuth()
  // Viewing settings needs settings.view (route guard); changing them
  // needs settings.edit — without it the form is read-only.
  const canEdit = hasPermission('settings.edit')
  const canPurge = hasPermission('purge.run')

  // 1.10.7: the ARP sources section is superadmin-only, so the list
  // is only fetched for superadmins. Same for the 1.14.0 engine
  // credentials vault (settings.edit is superadmin-only).
  useEffect(() => {
    if (isAdmin) {
      void loadArpSources()
      void loadCredentials()
    }
    // loadArpSources / loadCredentials are hoisted function
    // declarations below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin])

  /** Apply settings returned by the backend. With `only`, apply
   *  just those keys (per-section save) so unsaved edits in other
   *  sections are left exactly as typed. */
  function applySettings(s: SettingsResponse, only?: Set<string>) {
    const has = (k: string) => !only || only.has(k)
    if (has('max_concurrent_scans')) setMaxConcurrent(toNum(s.max_concurrent_scans, 3))
    if (has('scan_retention_days')) setRetentionDays(toNum(s.scan_retention_days, 90))
    // 1.17.11 ARP sync controls: sync runs kept per source (0–100,
    // 0 = keep every run). Clamped to the backend's range so a
    // hand-edited value can never widen the retention.
    if (has('arp_runs_keep_last')) setArpRunsKeepLast(Math.min(100, Math.max(0, toNum(s.arp_runs_keep_last, 5))))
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
    if (has('netbox_lookup_enabled')) setNetboxLookupEnabled(s.netbox_lookup_enabled === undefined ? true : String(s.netbox_lookup_enabled) === 'true')
    // 1.12.0 syslog / SIEM: off by default — nothing is sent until
    // the user turns it on.
    if (has('syslog_enabled')) setSyslogEnabled(s.syslog_enabled === undefined ? false : String(s.syslog_enabled) === 'true')
    if (has('syslog_hostname')) setSyslogHostname(typeof s.syslog_hostname === 'string' && s.syslog_hostname ? s.syslog_hostname : 'mosnic')
    if (has('syslog_pen')) setSyslogPen(typeof s.syslog_pen === 'string' ? s.syslog_pen : '')
    if (has('syslog_max_queued')) setSyslogMaxQueued(toNum(s.syslog_max_queued, 10000))
    // Seed discovery (Alembic 0022, A9): the SNMP community and WMI
    // credentials. Secrets arrive masked ("********") when stored.
    if (has('snmp_community')) setSnmpCommunity(typeof s.snmp_community === 'string' ? s.snmp_community : '')
    if (has('snmp_use_default_community')) setSnmpUseDefaultCommunity(s.snmp_use_default_community === undefined ? false : String(s.snmp_use_default_community) === 'true')
    if (has('wmi_username')) setWmiUsername(typeof s.wmi_username === 'string' ? s.wmi_username : '')
    if (has('wmi_password')) setWmiPassword(typeof s.wmi_password === 'string' ? s.wmi_password : '')
    if (has('wmi_domain')) setWmiDomain(typeof s.wmi_domain === 'string' ? s.wmi_domain : '')
    // 1.10.0 engines: merge every engine key the backend returned
    // into the single engineSettings object (missing keys keep the
    // defaults from ENGINE_SETTING_DEFAULTS).
    {
      const patch: Record<string, string> = {}
      for (const k of ENGINE_SETTING_KEYS) {
        if (has(k) && s[k] !== undefined && s[k] !== null) patch[k] = String(s[k])
      }
      if (Object.keys(patch).length > 0) {
        setEngineSettings((prev) => ({ ...prev, ...patch }))
      }
    }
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

  // 1.17.0 global search deep-link: /settings#section-<id> expands
  // that section (even when the user previously collapsed it) and
  // scrolls it into view. Runs on hash change and once the page has
  // loaded, so a link landed on while loading still resolves.
  const location = useLocation()
  useEffect(() => {
    const hash = location.hash || ''
    if (!hash.startsWith('#section-')) return
    const id = hash.slice('#section-'.length)
    if (!id) return
    setCollapsedSections((prev) => {
      if (prev[id] === false) return prev
      const next = { ...prev, [id]: false }
      try {
        localStorage.setItem(SETTINGS_COLLAPSED_KEY, JSON.stringify(next))
      } catch {
        // Storage unavailable — the expand still applies this visit.
      }
      return next
    })
    const t = window.setTimeout(() => {
      document.getElementById(`section-${id}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }, 100)
    return () => window.clearTimeout(t)
  }, [location.hash, loading])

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
      // 1.17.11 ARP sync controls: sync runs kept per source.
      arp_runs_keep_last: String(arpRunsKeepLast),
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
      // IPAM lookup kill-switch (1.11.0): the global off-switch for
      // the Lookup tab on the NetBox page.
      netbox_lookup_enabled: String(netboxLookupEnabled),
      // Syslog / SIEM streaming (1.12.0): the global kill-switch
      // (off by default), the hostname the SIEM sees, the optional
      // PEN, and the per-destination queue cap.
      syslog_enabled: String(syslogEnabled),
      syslog_hostname: syslogHostname.trim() || 'mosnic',
      syslog_pen: syslogPen.trim(),
      syslog_max_queued: String(syslogMaxQueued),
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
      // 1.10.0 engines: every engine key, falling back to the
      // defaults when the page has never loaded a stored value.
      // snmp_communities is a masked secret: sending "********" (or
      // "") back keeps the stored communities (backend rule).
      ...Object.fromEntries(
        ENGINE_SETTING_KEYS.map((k) => [k, engineSettings[k] ?? ENGINE_SETTING_DEFAULTS[k]]),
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
  function sectionProps(id: SettingsSectionId) {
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

  /** The 12 engine rows in the Engines group (1.17.13, brief §3.2).
   *  The summary says the engine's job in plain words plus its key
   *  defaults — it is what the §3.6 filter matches on, so a summary
   *  that only listed values could never be found by job. */
  const ENGINE_ROWS: { id: SettingsSectionId; name: string; enabledKey: string }[] = [
    { id: 'engine-harvester', name: 'theHarvester', enabledKey: 'harvester_enabled' },
    { id: 'engine-masscan', name: 'Masscan', enabledKey: 'masscan_enabled' },
    { id: 'engine-amass', name: 'Amass', enabledKey: 'amass_enabled' },
    { id: 'engine-whatweb', name: 'WhatWeb', enabledKey: 'whatweb_enabled' },
    { id: 'engine-nikto', name: 'Nikto', enabledKey: 'nikto_enabled' },
    { id: 'engine-gobuster', name: 'Gobuster', enabledKey: 'gobuster_enabled' },
    { id: 'engine-ffuf', name: 'ffuf', enabledKey: 'ffuf_enabled' },
    { id: 'engine-snmp', name: 'SNMP', enabledKey: 'snmp_enabled' },
    { id: 'engine-zmap', name: 'ZMap', enabledKey: 'zmap_enabled' },
    { id: 'engine-prowler', name: 'Prowler', enabledKey: 'prowler_enabled' },
    { id: 'engine-massdns', name: 'massdns', enabledKey: 'massdns_enabled' },
    { id: 'engine-subfinder', name: 'subfinder', enabledKey: 'subfinder_enabled' },
  ]

  function engineSummary(id: SettingsSectionId): string {
    switch (id) {
      case 'engine-harvester':
        return `OSINT — finds emails and names from public sources, ${eng('harvester_limit_per_source')} results per source`
      case 'engine-masscan':
        return `Fast port scanner, rate ${eng('masscan_default_rate')} packets/sec`
      case 'engine-amass':
        return 'Subdomain enumeration — finds subdomains from public sources'
      case 'engine-whatweb':
        return `Web fingerprinting — identifies what a website runs, aggression ${eng('whatweb_aggression')}`
      case 'engine-nikto':
        return 'Web vulnerability scanner — checks websites for known issues'
      case 'engine-gobuster':
        return `Content discovery — finds hidden pages and files, ${eng('gobuster_threads')} threads`
      case 'engine-ffuf':
        return `Web fuzzing — probes websites for hidden content, ${eng('ffuf_threads')} threads`
      case 'engine-snmp':
        return `SNMP device queries — asks network devices about themselves, version ${eng('snmp_version')}`
      case 'engine-zmap':
        return `Fast single-port scanner, rate ${eng('zmap_default_rate')} packets/sec`
      case 'engine-prowler':
        return 'Cloud security checks — scans AWS, Azure and GCP accounts'
      case 'engine-massdns':
        return `Bulk DNS resolution — resolves many names at once, ${eng('massdns_record_types')} records`
      case 'engine-subfinder':
        return 'Passive subdomain discovery — finds subdomains without touching the target'
      default:
        return ''
    }
  }

  /** Engine rows default COLLAPSED (1.17.13, brief §11: a user who
   *  keeps all engines expanded today sees 12 collapsed rows
   *  instead). A stored `false` still expands the row, so a user
   *  who already opened an engine keeps it open. Other sections
   *  keep today's default: expanded unless stored collapsed. */
  function isEngineCollapsed(id: string): boolean {
    return collapsedSections[id] !== false
  }

  /** Props shared by every engine row (same Save semantics as the
   *  old section card: the row's Save sends only that engine's keys). */
  function engineRowProps(row: { id: SettingsSectionId; name: string; enabledKey: string }) {
    return {
      id: row.id,
      name: row.name,
      summary: engineSummary(row.id),
      enabled: engBool(row.enabledKey),
      onEnabledChange: (v: boolean) => setEngBool(row.enabledKey, v),
      collapsed: isEngineCollapsed(row.id),
      onToggle: toggleSection,
      onSave: () => void saveSection(row.id),
      saving: !!sectionBusy[row.id],
      saveDisabled: !canEdit,
      feedback: sectionFeedback[row.id],
    }
  }

  /** The §3.6 filter, live: name or summary, case-insensitive. */
  const visibleEngineRows = ENGINE_ROWS.filter((row) => {
    const q = engineFilter.trim().toLowerCase()
    if (!q) return true
    return row.name.toLowerCase().includes(q) || engineSummary(row.id).toLowerCase().includes(q)
  })

  /** The ids of the rows the filter shows, as a Set for the row
   *  wrappers below (1.17.14: the rows must actually render only
   *  the visible ones — 1.17.13 showed the right count but rendered
   *  all 12 rows). */
  const visibleEngineIds = new Set(visibleEngineRows.map((r) => r.id))

  /** Collapse every section and every engine row (1.17.13, §3.3). */
  function collapseAllSections() {
    const all: Record<string, boolean> = {}
    const ids: string[] = ['scan-defaults', 'seed-discovery', 'engine-credentials', 'radius', 'email', 'notifications', 'netbox', 'syslog', 'arp-sources', 'totp', 'purge']
    for (const id of [...ids, ...ENGINE_ROWS.map((r) => r.id)]) all[id] = true
    try {
      localStorage.setItem(SETTINGS_COLLAPSED_KEY, JSON.stringify(all))
    } catch {
      // Storage unavailable — the collapse still applies this visit.
    }
    setCollapsedSections(all)
  }

  /** Expand every section. While a filter is active, only the
   *  matching engine rows expand — expanding rows the user cannot
   *  see would be invisible work with visible side effects (§3.6).
   *  Hidden rows keep the collapse state they had. */
  function expandAllSections() {
    const all: Record<string, boolean> = {}
    const ids: string[] = ['scan-defaults', 'seed-discovery', 'engine-credentials', 'radius', 'email', 'notifications', 'netbox', 'syslog', 'arp-sources', 'totp', 'purge']
    for (const id of ids) all[id] = false
    if (engineFilter.trim()) {
      for (const row of visibleEngineRows) all[row.id] = false
      setCollapsedSections((prev) => ({ ...prev, ...all }))
    } else {
      for (const row of ENGINE_ROWS) all[row.id] = false
      try {
        localStorage.setItem(SETTINGS_COLLAPSED_KEY, JSON.stringify(all))
      } catch {
        // Storage unavailable — the expand still applies this visit.
      }
      setCollapsedSections(all)
    }
  }

  /** Save one section only: PUT just that section's keys (the
   *  backend merges), then apply only those keys back to state —
   *  unsaved edits in other sections are left exactly as typed.
   *  Success / error feedback shows on this section. */
  async function saveSection(id: SettingsSectionId) {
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

  /* ---------- 1.10.7 ARP sources (superadmin only) ----------
   * One source = one device + one method. Methods are filtered by
   * kind (ARP_METHODS_BY_KIND) — ASA never offers SNMP. The
   * section's Save button persists the open editor draft (see the
   * SectionCard below); sources are not /settings keys. */

  async function loadArpSources() {
    setArpLoading(true)
    setArpError('')
    try {
      setArpSources(asArray<ArpSource>(await listArpSources()))
    } catch (err) {
      setArpError(getErrorMessage(err))
    } finally {
      setArpLoading(false)
    }
  }

  /* ---------- 1.14.0 engine credentials (superadmin only) ----------
   * Read-only cloud keys for Prowler and API keys for subfinder's
   * keyed sources. Secrets are encrypted in the vault and never
   * returned — the list shows names, providers and the last test. */

  async function loadCredentials() {
    setCredLoading(true)
    setCredError('')
    try {
      setCredentials(asArray<EngineCredential>(await listEngineCredentials()))
    } catch (err) {
      setCredError(getErrorMessage(err))
    } finally {
      setCredLoading(false)
    }
  }

  function setCredFeedback(text: string) {
    setSectionFeedback((prev) => ({ ...prev, 'engine-credentials': { kind: 'error', text } }))
  }

  function onCredKindChange(kind: CredKind) {
    setCredDraft((prev) => {
      if (!prev) return prev
      const provider = kind === 'prowler_aws' ? 'aws' : kind === 'prowler_azure' ? 'azure' : kind === 'prowler_gcp' ? 'gcp' : prev.provider || SUBFINDER_SOURCES[0]
      return { ...prev, kind, provider, secret: '' }
    })
  }

  /** Persist the open editor draft (create or update). A blank
   *  secret on an edit keeps the stored one; a blank secret on a
   *  create is rejected — a credential without a secret is useless. */
  async function saveCredDraft() {
    if (!credDraft) return
    const name = credDraft.name.trim()
    if (!name) {
      setCredFeedback('Name is required.')
      return
    }
    if (!credDraft.id && !credDraft.secret.trim()) {
      setCredFeedback('The secret is required for a new credential.')
      return
    }
    const identifiers: Record<string, string> = {}
    if (credDraft.kind === 'prowler_aws') {
      if (!credDraft.access_key_id.trim()) { setCredFeedback('Access key id is required for AWS.'); return }
      identifiers.access_key_id = credDraft.access_key_id.trim()
    }
    if (credDraft.kind === 'prowler_azure') {
      for (const [k, v] of [['tenant_id', credDraft.tenant_id], ['client_id', credDraft.client_id], ['subscription_id', credDraft.subscription_id]] as const) {
        if (!v.trim()) { setCredFeedback(`${k.replace('_', ' ')} is required for Azure.`); return }
        identifiers[k] = v.trim()
      }
    }
    if (credDraft.kind === 'subfinder' && !credDraft.provider) {
      setCredFeedback('Pick the source this API key belongs to.')
      return
    }
    setCredSaving(true)
    try {
      const payload: Parameters<typeof createEngineCredential>[0] = {
        name,
        kind: credDraft.kind,
        provider: credDraft.provider,
        identifiers,
        secret: credDraft.secret.trim(),
        session_token: credDraft.kind === 'prowler_aws' && credDraft.session_token.trim() ? credDraft.session_token.trim() : undefined,
      }
      if (credDraft.id) {
        const { secret, ...rest } = payload
        await updateEngineCredential(credDraft.id, { ...rest, secret: secret || undefined })
        push('success', `Credential "${name}" updated`)
      } else {
        await createEngineCredential(payload)
        push('success', `Credential "${name}" saved`)
      }
      setCredDraft(null)
      await loadCredentials()
    } catch (err) {
      setCredFeedback(getErrorMessage(err))
    } finally {
      setCredSaving(false)
    }
  }

  /** Start the scanner-queue probe for a credential, then re-read
   *  the row — the worker writes last_used_at / last_used_ok there. */
  async function testCredential(c: EngineCredential) {
    setCredTestBusy((prev) => ({ ...prev, [c.id]: true }))
    try {
      await testEngineCredential(c.id)
      push('success', `Testing "${c.name}" — the result shows on the row in a few seconds.`)
      window.setTimeout(() => void loadCredentials(), 6000)
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setCredTestBusy((prev) => ({ ...prev, [c.id]: false }))
    }
  }

  async function deleteCredential(c: EngineCredential) {
    try {
      await deleteEngineCredential(c.id)
      push('success', `Credential "${c.name}" deleted`)
      setCredDeleteTarget(null)
      await loadCredentials()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  function setArpFeedback(text: string) {
    setSectionFeedback((prev) => ({ ...prev, 'arp-sources': { kind: 'error', text } }))
  }

  function onArpKindChange(kind: ArpSourceKind) {
    setArpDraft((prev) => {
      if (!prev) return prev
      const methods = ARP_METHODS_BY_KIND[kind]
      const method = methods.includes(prev.method) ? prev.method : methods[0]
      return { ...prev, kind, method, port: String(ARP_DEFAULT_PORTS[method]) }
    })
  }

  function onArpMethodChange(method: ArpSourceMethod) {
    setArpDraft((prev) => (prev ? { ...prev, method, port: String(ARP_DEFAULT_PORTS[method]) } : prev))
  }

  /** Persist the open editor draft (create or update). Credential
   *  fields are sent verbatim: "********" keeps the stored secret,
   *  a new value replaces it, empty means not set. */
  async function saveArpDraft() {
    if (!arpDraft) return
    const name = arpDraft.name.trim()
    const host = arpDraft.host.trim()
    if (!name || !host) {
      setArpFeedback('Name and host are required.')
      return
    }
    const port = Number(arpDraft.port)
    if (!Number.isFinite(port) || port < 1 || port > 65535) {
      setArpFeedback('Port must be a number between 1 and 65535.')
      return
    }
    const interval =
      arpDraft.interval_minutes.trim() === '' ? null : Number(arpDraft.interval_minutes)
    if (interval !== null && (!Number.isFinite(interval) || interval < 5)) {
      setArpFeedback('Sync interval must be 5 minutes or more — leave it blank for the default (every 15 minutes).')
      return
    }
    const body: ArpSourceInput = {
      name,
      kind: arpDraft.kind,
      method: arpDraft.method,
      host,
      port,
      username: arpDraft.username.trim() || null,
      api_key: arpDraft.api_key,
      secret: arpDraft.secret,
      auth_protocol: arpDraft.method === 'snmp' ? arpDraft.auth_protocol || null : null,
      priv_protocol: arpDraft.method === 'snmp' ? arpDraft.priv_protocol || null : null,
      security_level: arpDraft.method === 'snmp' ? arpDraft.security_level || null : null,
      context: arpDraft.method === 'snmp' ? arpDraft.context.trim() || null : null,
      engine_id: arpDraft.method === 'snmp' ? arpDraft.engine_id.trim() || null : null,
      ssh_key: arpDraft.method === 'ssh' ? arpDraft.ssh_key : '',
      // SNMPv3 privacy password, authPriv only — omitted for every
      // other method/level, so the stored second credential is never
      // cleared by accident (the backend treats a sent empty value
      // as "clear").
      ...(arpDraft.method === 'snmp' && arpDraft.security_level === 'authPriv'
        ? { priv_password: arpDraft.priv_password }
        : {}),
      tls_fingerprint: arpDraft.tls_fingerprint || null,
      enabled: arpDraft.enabled,
      priority: Number(arpDraft.priority) || 0,
      interval_minutes: interval,
    }
    setArpSaving(true)
    setSectionFeedback((prev) => ({ ...prev, 'arp-sources': undefined }))
    try {
      const saved = arpDraft.id
        ? await updateArpSource(arpDraft.id, body)
        : await createArpSource(body)
      setArpSources((prev) =>
        arpDraft.id ? prev.map((s) => (s.id === saved.id ? saved : s)) : [...prev, saved],
      )
      setArpDraft(null)
      setSectionFeedback((prev) => ({ ...prev, 'arp-sources': { kind: 'success', text: 'Saved' } }))
    } catch (err) {
      setArpFeedback(getErrorMessage(err))
    } finally {
      setArpSaving(false)
    }
  }

  /** Test one source: tries the configured method and reports what
   *  it would return. Writes nothing. A successful test also pins
   *  the OPNsense TLS fingerprint, so the list is reloaded to show it. */
  async function testArpSourceById(source: ArpSource) {
    setArpTestBusy((prev) => ({ ...prev, [source.id]: true }))
    try {
      const res = await testArpSource(source.id)
      setArpTestResults((prev) => ({ ...prev, [source.id]: res }))
      push(res.ok ? 'success' : 'error', res.message)
      if (res.ok) void loadArpSources()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setArpTestBusy((prev) => ({ ...prev, [source.id]: false }))
    }
  }

  async function syncArpSourceById(source: ArpSource) {
    setArpSyncBusy((prev) => ({ ...prev, [source.id]: true }))
    try {
      const run = await syncArpSourceNow(source.id)
      setArpSources((prev) =>
        prev.map((s) =>
          s.id === source.id
            ? { ...s, last_sync_at: run.started_at ?? s.last_sync_at, last_sync_status: run.status, last_sync_rows: run.rows_seen }
            : s,
        ),
      )
      push('success', `Sync started for ${source.name}`)
    } catch (err) {
      const msg = getErrorMessage(err)
      push('error', /already running/i.test(msg) ? `A sync is already running for ${source.name}` : msg)
    } finally {
      setArpSyncBusy((prev) => ({ ...prev, [source.id]: false }))
    }
  }

  async function deleteArpSourceById() {
    if (!arpDeleteTarget) return
    try {
      await deleteArpSource(arpDeleteTarget.id)
      setArpSources((prev) => prev.filter((s) => s.id !== arpDeleteTarget.id))
      push('success', `Deleted ${arpDeleteTarget.name} — MACs it gave devices stay in the inventory`)
      setArpDeleteTarget(null)
    } catch (err) {
      push('error', getErrorMessage(err))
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
      <form onSubmit={save}>
        {/* 1.10.6: the page-level "Save settings" button used to sit at
            the very bottom, directly under the Data retention — purge
            section, so it read as that section's Save button — but it
            submits the WHOLE form, and purge has no save of its own
            (it has destructive Purge buttons instead). It now lives
            in the header, where it clearly applies to the whole page.
            It is disabled when the viewer cannot edit (it sits
            outside the fieldset, so the fieldset's disabled does not
            cover it). */}
        {/* 1.17.13: the header row carrying "Save settings" is sticky
            (below the app header, top-16) so the whole-form Save is
            always reachable without scrolling back to the top. The
            Collapse all / Expand all buttons sit beside it. No
            dirty-tracking is added — Save behaves exactly as today. */}
        <div className="sticky top-16 z-20 -mx-4 bg-slate-100 px-4 pb-1 pt-2 dark:bg-slate-950 sm:-mx-6 sm:px-6">
          <PageHeader
            title="System settings"
            sub="Application, scan and retention settings — system-wide, superadmin only. Your own settings live in My settings."
            actions={
              <div className="flex flex-wrap items-center gap-3">
                <Button type="button" variant="secondary" onClick={collapseAllSections}>
                  Collapse all
                </Button>
                <Button type="button" variant="secondary" onClick={expandAllSections}>
                  Expand all
                </Button>
                <Button type="submit" disabled={busy || !canEdit}>
                  {busy ? 'Saving…' : 'Save settings'}
                </Button>
                <Badge color="slate">Changes apply to new scans</Badge>
              </div>
            }
          />
        </div>
        {!canEdit && (
          <div className="mb-4 max-w-3xl">
            <PermissionNote permission="settings.edit" action="changing settings" />
          </div>
        )}
        {/* 1.17.13: two-column section grid at full shell width (the
            old max-w-3xl wasted a third of the page). min-w-0 fixes
            a pre-existing mobile overflow: a <fieldset> defaults to
            min-width: min-content, and a long select option forced
            the page to 561px wide at 390px. */}
        <fieldset disabled={!canEdit} className="grid min-w-0 gap-4 border-0 p-0 lg:grid-cols-2 [&>*]:min-w-0">
        <SectionCard title="Scan defaults" {...sectionProps('scan-defaults')} className="lg:col-span-2">
          {/* 1.17.13: the fields sit in a two-column grid inside the
              full-width card — the same pattern Seed discovery
              already uses. Hints stay. */}
          <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
          <Field dense label="Max concurrent scans" htmlFor="set-concurrency" hint="How many scans may run at the same time.">
            <input id="set-concurrency" type="number" min={1} max={20} className={inputCls} value={maxConcurrent} onChange={(e) => setMaxConcurrent(Number(e.target.value))} />
          </Field>
          <Field dense label="Default timing template" htmlFor="set-timing" hint="Used when a scan does not pick its own timing.">
            <select id="set-timing" className={inputCls} value={defaultTiming} onChange={(e) => setDefaultTiming(e.target.value)}>
              {['T0', 'T1', 'T2', 'T3', 'T4', 'T5'].map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </Field>
          <Field dense label="Data retention (days)" htmlFor="set-retention" hint="How long scan results and history are kept.">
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
          <Field dense label="Auto-classification" htmlFor="set-auto-class" hint="What scan ingest does with the classifier's guess. Suggest: only records the suggestion (the device's class never changes). Apply: sets the class automatically — a class you set by hand is never overridden.">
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
          </div>
        </SectionCard>
        <SectionCard title="Seed discovery — SNMP & WMI" {...sectionProps('seed-discovery')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Credentials for the seed-discovery options on the New Scan form. SNMP asks devices for their description over SNMP (read-only); WMI asks
            Windows hosts about themselves. Turning a protocol on in a scan is not enough on its own — SNMP probes nothing without a community
            string here (or the default-community switch below), and WMI probes nothing without a username and password here.
          </p>
          <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="SNMP community string" htmlFor="set-snmp-community" hint="Read-only community, e.g. public. Stored as a secret — shown masked once saved. Leave empty to disable SNMP discovery.">
              <input id="set-snmp-community" type="password" autoComplete="new-password" className={inputCls} value={snmpCommunity} onChange={(e) => setSnmpCommunity(e.target.value)} placeholder="Leave empty if not using SNMP" />
            </Field>
            <Field dense label="WMI username" htmlFor="set-wmi-username" hint="Windows account for WMI queries, e.g. administrator. Leave empty to disable WMI discovery.">
              <input id="set-wmi-username" className={inputCls} value={wmiUsername} onChange={(e) => setWmiUsername(e.target.value)} placeholder="e.g. administrator" />
            </Field>
            <Field dense label="WMI password" htmlFor="set-wmi-password" hint="Password for the WMI account. Stored as a secret — shown masked once saved.">
              <input id="set-wmi-password" type="password" autoComplete="new-password" className={inputCls} value={wmiPassword} onChange={(e) => setWmiPassword(e.target.value)} placeholder="Leave empty if not using WMI" />
            </Field>
            <Field dense label="WMI domain (optional)" htmlFor="set-wmi-domain" hint="Windows/AD domain for the WMI account. Leave empty for a local account on the target.">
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
        {/* 1.17.13: the 12 engine sections are 12 rows in one
            full-width Engines card (brief §3.2). Each row keeps its
            own expand state (the old section-collapse keys) and its
            own Save; the enable toggle lives in the row header. */}
        <Card id="section-engines" className="scroll-mt-20 p-5 lg:col-span-2">
          <div className="mb-3">
            <h2 className="text-base font-semibold">Engines</h2>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Each engine is off until you enable it — its page shows an “enable it in Settings” notice while it is off. Defaults below are the
              values a run starts with; the run form can change them per run. There are no caps anywhere. SNMP communities are a masked
              secret — shown as {MASKED_SECRET} once saved, and sending that back keeps them unchanged.
            </p>
          </div>
          {/* 1.17.13 §3.6: in-page engine filter — name or summary,
              live, never persisted, never changes collapse state. */}
          <div className="mb-3">
            <input
              type="search"
              className={inputCls}
              placeholder="Find an engine…"
              value={engineFilter}
              onChange={(e) => setEngineFilter(e.target.value)}
              aria-label="Find an engine"
            />
            {engineFilter.trim() !== '' && (
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400" role="status">
                {visibleEngineRows.length} of {ENGINE_ROWS.length} engines shown
              </p>
            )}
          </div>
          {visibleEngineRows.length === 0 ? (
            <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
              <span>No engines match “{engineFilter.trim()}”.</span>
              <Button type="button" variant="secondary" onClick={() => setEngineFilter('')}>
                Clear filter
              </Button>
            </div>
          ) : (
            <div className="space-y-2">
              {visibleEngineIds.has('engine-harvester') && (
                <EngineRow {...engineRowProps({ id: 'engine-harvester', name: 'theHarvester', enabledKey: 'harvester_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default sources" htmlFor="set-harvester-sources" hint="Comma-separated source names used when a run does not pick its own.">
                <input id="set-harvester-sources" className={`${inputCls} font-mono`} value={eng('harvester_default_sources')} onChange={(e) => setEng('harvester_default_sources', e.target.value)} />
              </Field>
              <Field dense label="Results per source" htmlFor="set-harvester-limit" hint="1–5000.">
                <input id="set-harvester-limit" type="number" min={1} max={5000} className={inputCls} value={eng('harvester_limit_per_source')} onChange={(e) => setEng('harvester_limit_per_source', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-harvester-timeout" hint="Hard bound on one theHarvester run (60–7200).">
                <input id="set-harvester-timeout" type="number" min={60} max={7200} className={inputCls} value={eng('harvester_timeout_seconds')} onChange={(e) => setEng('harvester_timeout_seconds', e.target.value)} />
              </Field>
              <label className="flex items-center gap-2 self-end text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('harvester_dns_lookup')} onChange={(e) => setEngBool('harvester_dns_lookup', e.target.checked)} />
                Resolve found names to IPs by default
              </label>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-masscan') && (
                <EngineRow {...engineRowProps({ id: 'engine-masscan', name: 'Masscan', enabledKey: 'masscan_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default rate (packets/sec)" htmlFor="set-masscan-rate" hint="Pre-filled on the run form. No upper bound — a high rate can flood a small local network.">
                <input id="set-masscan-rate" type="number" min={1} className={inputCls} value={eng('masscan_default_rate')} onChange={(e) => setEng('masscan_default_rate', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-masscan-timeout" hint="0 = no time limit (the default) — MosNIC never stops a masscan run. Set a number of seconds to stop a run after that long. No upper bound.">
                <input id="set-masscan-timeout" type="number" min={0} className={inputCls} value={eng('masscan_timeout_seconds')} onChange={(e) => setEng('masscan_timeout_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-amass') && (
                <EngineRow {...engineRowProps({ id: 'engine-amass', name: 'Amass', enabledKey: 'amass_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Timeout (minutes)" htmlFor="set-amass-timeout" hint="1–1440. Amass is slow and thorough — a full run can take many minutes.">
                <input id="set-amass-timeout" type="number" min={1} max={1440} className={inputCls} value={eng('amass_timeout_minutes')} onChange={(e) => setEng('amass_timeout_minutes', e.target.value)} />
              </Field>
            </div>
            <div className="mt-3 flex flex-wrap gap-4">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('amass_passive')} onChange={(e) => setEngBool('amass_passive', e.target.checked)} />
                Passive sources by default
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('amass_brute')} onChange={(e) => setEngBool('amass_brute', e.target.checked)} />
                Brute-force subdomains by default
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('amass_active')} onChange={(e) => setEngBool('amass_active', e.target.checked)} />
                Active techniques by default
              </label>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-whatweb') && (
                <EngineRow {...engineRowProps({ id: 'engine-whatweb', name: 'WhatWeb', enabledKey: 'whatweb_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Aggression" htmlFor="set-whatweb-aggression" hint="1 stealthy, 2 normal, 3 aggressive, 4 heavy. 3–4 make many requests per target.">
                <select id="set-whatweb-aggression" className={inputCls} value={eng('whatweb_aggression')} onChange={(e) => setEng('whatweb_aggression', e.target.value)}>
                  <option value="1">1 — Stealthy</option>
                  <option value="2">2 — Normal</option>
                  <option value="3">3 — Aggressive</option>
                  <option value="4">4 — Heavy</option>
                </select>
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-nikto') && (
                <EngineRow {...engineRowProps({ id: 'engine-nikto', name: 'Nikto', enabledKey: 'nikto_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default tuning categories" htmlFor="set-nikto-tuning" hint="Optional — e.g. 89 for XSS + SQL injection. Blank means all checks.">
                <input id="set-nikto-tuning" className={`${inputCls} font-mono`} value={eng('nikto_tuning')} onChange={(e) => setEng('nikto_tuning', e.target.value)} placeholder="Leave blank for all checks" />
              </Field>
              <Field dense label="Timeout per request (seconds)" htmlFor="set-nikto-timeout" hint="1–120.">
                <input id="set-nikto-timeout" type="number" min={1} max={120} className={inputCls} value={eng('nikto_timeout_seconds')} onChange={(e) => setEng('nikto_timeout_seconds', e.target.value)} />
              </Field>
            </div>
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">Nikto has no CVSS scores — MosNIC never invents one; the UI says so.</p>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-gobuster') && (
                <EngineRow {...engineRowProps({ id: 'engine-gobuster', name: 'Gobuster', enabledKey: 'gobuster_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default threads" htmlFor="set-gobuster-threads" hint="How many requests run at once. No cap.">
                <input id="set-gobuster-threads" type="number" min={1} className={inputCls} value={eng('gobuster_threads')} onChange={(e) => setEng('gobuster_threads', e.target.value)} />
              </Field>
              <Field dense label="Default wordlist" htmlFor="set-gobuster-wordlist" hint="Name of an uploaded wordlist, or “default” for the built-in list.">
                <input id="set-gobuster-wordlist" className={inputCls} value={eng('gobuster_wordlist')} onChange={(e) => setEng('gobuster_wordlist', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-ffuf') && (
                <EngineRow {...engineRowProps({ id: 'engine-ffuf', name: 'ffuf', enabledKey: 'ffuf_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default threads" htmlFor="set-ffuf-threads" hint="How many requests run at once. ffuf’s own default is 40; no cap.">
                <input id="set-ffuf-threads" type="number" min={1} className={inputCls} value={eng('ffuf_threads')} onChange={(e) => setEng('ffuf_threads', e.target.value)} />
              </Field>
              <Field dense label="Default match codes" htmlFor="set-ffuf-codes" hint="Status codes (or ranges like 200-299) kept as hits.">
                <input id="set-ffuf-codes" className={`${inputCls} font-mono`} value={eng('ffuf_match_codes')} onChange={(e) => setEng('ffuf_match_codes', e.target.value)} />
              </Field>
              <Field dense label="Default wordlist" htmlFor="set-ffuf-wordlist" hint="Name of an uploaded wordlist, or “default” for the built-in list.">
                <input id="set-ffuf-wordlist" className={inputCls} value={eng('ffuf_wordlist')} onChange={(e) => setEng('ffuf_wordlist', e.target.value)} />
              </Field>
              <label className="flex items-center gap-2 self-end text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('ffuf_auto_calibrate')} onChange={(e) => setEngBool('ffuf_auto_calibrate', e.target.checked)} />
                Auto-calibration (-ac) by default
              </label>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-snmp') && (
                <EngineRow {...engineRowProps({ id: 'engine-snmp', name: 'SNMP', enabledKey: 'snmp_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="SNMP version" htmlFor="set-snmp-version" hint="SNMPv3 needs auth settings the runner does not send yet — it will fail loudly.">
                <select id="set-snmp-version" className={inputCls} value={eng('snmp_version')} onChange={(e) => setEng('snmp_version', e.target.value)}>
                  <option value="2c">SNMPv2c</option>
                  <option value="1">SNMPv1</option>
                  <option value="3">SNMPv3</option>
                </select>
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-snmp-timeout" hint="1–60 per request.">
                <input id="set-snmp-timeout" type="number" min={1} max={60} className={inputCls} value={eng('snmp_timeout_seconds')} onChange={(e) => setEng('snmp_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Retries" htmlFor="set-snmp-retries" hint="0–10.">
                <input id="set-snmp-retries" type="number" min={0} max={10} className={inputCls} value={eng('snmp_retries')} onChange={(e) => setEng('snmp_retries', e.target.value)} />
              </Field>
              <Field dense label="Saved communities" htmlFor="set-snmp-communities" hint="Comma-separated community strings the SNMP page can use. Masked secret — never shown back in full.">
                <input id="set-snmp-communities" type="password" autoComplete="new-password" className={inputCls} value={eng('snmp_communities')} onChange={(e) => setEng('snmp_communities', e.target.value)} placeholder="Leave empty if not saving any" />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-zmap') && (
                <EngineRow {...engineRowProps({ id: 'engine-zmap', name: 'ZMap', enabledKey: 'zmap_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default rate (packets/sec)" htmlFor="set-zmap-rate" hint="Pre-filled on the run form. No upper bound — a high rate can flood a small local network.">
                <input id="set-zmap-rate" type="number" min={1} className={inputCls} value={eng('zmap_default_rate')} onChange={(e) => setEng('zmap_default_rate', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-zmap-timeout" hint="0 = no time limit (the default) — MosNIC never stops a ZMap run. Set a number of seconds to stop a run after that long. No upper bound.">
                <input id="set-zmap-timeout" type="number" min={0} className={inputCls} value={eng('zmap_timeout_seconds')} onChange={(e) => setEng('zmap_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Max runtime (seconds)" htmlFor="set-zmap-runtime" hint="ZMap's own -t cap. 0 = no cap (the default). ZMap can hang without either this or the timeout above — a hung run is stopped by cancelling it.">
                <input id="set-zmap-runtime" type="number" min={0} className={inputCls} value={eng('zmap_max_runtime_seconds')} onChange={(e) => setEng('zmap_max_runtime_seconds', e.target.value)} />
              </Field>
              <Field dense label="Cooldown (seconds)" htmlFor="set-zmap-cooldown" hint="Wait after the sweep for late responses (0–300).">
                <input id="set-zmap-cooldown" type="number" min={0} max={300} className={inputCls} value={eng('zmap_cooldown_seconds')} onChange={(e) => setEng('zmap_cooldown_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-prowler') && (
                <EngineRow {...engineRowProps({ id: 'engine-prowler', name: 'Prowler', enabledKey: 'prowler_enabled' })}>

            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              When off, the Prowler page disappears from the sidebar and its API returns 403. Prowler reads your
              cloud accounts with a read-only credential — it never writes anything to them.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default severity filter" htmlFor="set-prowler-severity" hint="Blank = all severities. Pre-filled on the run form.">
                <select id="set-prowler-severity" className={inputCls} value={eng('prowler_default_severity')} onChange={(e) => setEng('prowler_default_severity', e.target.value)}>
                  <option value="">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="informational">Informational</option>
                </select>
              </Field>
              <Field dense label="Providers" htmlFor="set-prowler-providers" hint="Comma-separated: aws, azure, gcp.">
                <input id="set-prowler-providers" className={inputCls} value={eng('prowler_providers')} onChange={(e) => setEng('prowler_providers', e.target.value)} placeholder="aws,azure,gcp" />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-prowler-timeout" hint="0 = no time limit. A full-account scan is long — the default is 3600 seconds.">
                <input id="set-prowler-timeout" type="number" min={0} className={inputCls} value={eng('prowler_timeout_seconds')} onChange={(e) => setEng('prowler_timeout_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-massdns') && (
                <EngineRow {...engineRowProps({ id: 'engine-massdns', name: 'massdns', enabledKey: 'massdns_enabled' })}>

            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              When off, the massdns page disappears from the sidebar and its API returns 403. massdns resolves
              names only — it never scans a host.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Resolvers" htmlFor="set-massdns-resolvers" hint="System = the LAN DNS (the polite default). Public resolvers at high volume can look like abuse from the home IP.">
                <select id="set-massdns-resolvers" className={inputCls} value={eng('massdns_resolvers')} onChange={(e) => setEng('massdns_resolvers', e.target.value)}>
                  <option value="system">System (LAN DNS)</option>
                  <option value="public">Public (1.1.1.1, 8.8.8.8, 9.9.9.9)</option>
                  <option value="custom">Custom (your list below)</option>
                </select>
              </Field>
              <Field dense label="Default record types" htmlFor="set-massdns-types" hint="Comma-separated: A, AAAA, CNAME, MX, TXT, NS.">
                <input id="set-massdns-types" className={inputCls} value={eng('massdns_record_types')} onChange={(e) => setEng('massdns_record_types', e.target.value)} placeholder="A,AAAA" />
              </Field>
              <Field dense label="Resolve attempts per name" htmlFor="set-massdns-retries" hint="How many times massdns tries a name before giving up (tool default 50).">
                <input id="set-massdns-retries" type="number" min={0} className={inputCls} value={eng('massdns_retries')} onChange={(e) => setEng('massdns_retries', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-massdns-timeout" hint="0 = no time limit (the default) — MosNIC never stops a massdns run.">
                <input id="set-massdns-timeout" type="number" min={0} className={inputCls} value={eng('massdns_timeout_seconds')} onChange={(e) => setEng('massdns_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Custom resolvers" htmlFor="set-massdns-custom" hint="One IP per line — used when Resolvers is Custom.">
                <textarea id="set-massdns-custom" rows={3} className={inputCls} value={eng('massdns_custom_resolvers')} onChange={(e) => setEng('massdns_custom_resolvers', e.target.value)} placeholder={'1.1.1.1\n8.8.8.8'} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-subfinder') && (
                <EngineRow {...engineRowProps({ id: 'engine-subfinder', name: 'subfinder', enabledKey: 'subfinder_enabled' })}>

            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              When off, the subfinder page disappears from the sidebar and its API returns 403. subfinder asks
              passive sources for subdomains — it never sends a packet to the target.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('subfinder_all')} onChange={(e) => setEngBool('subfinder_all', e.target.checked)} />
                Use all sources by default (slow)
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('subfinder_recursive')} onChange={(e) => setEngBool('subfinder_recursive', e.target.checked)} />
                Recursive enumeration by default
              </label>
              <Field dense label="Default sources" htmlFor="set-subfinder-sources" hint="Comma-separated source names. Leave blank for the fast set. 12 sources work without a key; the rest need one in Engine credentials below.">
                <input id="set-subfinder-sources" className={inputCls} value={eng('subfinder_sources')} onChange={(e) => setEng('subfinder_sources', e.target.value)} placeholder="crtsh, anubis, waybackarchive" />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-subfinder-timeout" hint="0 = no time limit (the default) — MosNIC never stops a subfinder run.">
                <input id="set-subfinder-timeout" type="number" min={0} className={inputCls} value={eng('subfinder_timeout_seconds')} onChange={(e) => setEng('subfinder_timeout_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
            </div>
          )}
        </Card>
        <SectionCard title="Engine credentials" {...sectionProps('engine-credentials')} onSave={() => void saveCredDraft()} saveDisabled={!credDraft} className="lg:col-span-2">
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Read-only cloud keys for Prowler and API keys for subfinder’s keyed sources. Secrets are encrypted
            in the vault and are never shown back — not even to a superadmin. A credential that has never been
            tested shows “not tested”; Test runs a real probe from the scanner queue.
          </p>
          {credError && <ErrorBox message={credError} />}
          {credLoading ? (
            <Skeleton className="mt-3 h-10 w-full" />
          ) : credentials.length === 0 ? (
            <p className="mt-3 text-sm text-slate-500">No engine credentials yet — add the first one below. Without a credential, Prowler cannot run at all.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {credentials.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-700">
                  <div className="min-w-0 flex-1">
                    <span className="font-medium">{c.name}</span>
                    <span className="ml-2 text-sm text-slate-500">{CRED_KIND_LABELS[c.kind as CredKind] ?? c.kind} · {c.provider}</span>
                    <span className="ml-2 text-xs text-slate-400">
                      {c.last_used_at ? (c.last_used_ok ? `last test passed ${formatDateTime(c.last_used_at)}` : `last test failed ${formatDateTime(c.last_used_at)}`) : 'not tested'}
                    </span>
                    {c.fingerprint && <span className="ml-2 font-mono text-xs text-slate-400">…{c.fingerprint}</span>}
                  </div>
                  <Button type="button" variant="secondary" disabled={credTestBusy[c.id]} onClick={() => void testCredential(c)}>
                    {credTestBusy[c.id] ? 'Testing…' : 'Test'}
                  </Button>
                  <Button type="button" variant="secondary" onClick={() => setCredDraft(credDraftFromRow(c))}>Edit</Button>
                  <Button type="button" variant="ghost" onClick={() => setCredDeleteTarget(c)}>Delete</Button>
                </li>
              ))}
            </ul>
          )}
          {credDraft && (
            <div className="mt-4 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
              <h3 className="mb-3 text-sm font-medium">{credDraft.id ? `Edit ${credDraft.name}` : 'New credential'}</h3>
              <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
                <Field dense label="Name" htmlFor="cred-name" hint="Anything memorable — e.g. “AWS read-only”.">
                  <input id="cred-name" className={inputCls} value={credDraft.name} onChange={(e) => setCredDraft({ ...credDraft, name: e.target.value })} placeholder="AWS read-only" />
                </Field>
                <Field dense label="Kind" htmlFor="cred-kind">
                  <select id="cred-kind" className={inputCls} value={credDraft.kind} onChange={(e) => onCredKindChange(e.target.value as CredKind)}>
                    {(Object.keys(CRED_KIND_LABELS) as CredKind[]).map((k) => (
                      <option key={k} value={k}>{CRED_KIND_LABELS[k]}</option>
                    ))}
                  </select>
                </Field>
                {credDraft.kind === 'subfinder' && (
                  <Field dense label="Source" htmlFor="cred-provider" hint="Which source this API key belongs to.">
                    <select id="cred-provider" className={inputCls} value={credDraft.provider} onChange={(e) => setCredDraft({ ...credDraft, provider: e.target.value })}>
                      {SUBFINDER_SOURCES.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </select>
                  </Field>
                )}
                {credDraft.kind === 'prowler_aws' && (
                  <>
                    <Field dense label="Access key id" htmlFor="cred-access-key" hint="The AWS access key id (stored in plain text — it is an identifier, not a secret).">
                      <input id="cred-access-key" className={inputCls} value={credDraft.access_key_id} onChange={(e) => setCredDraft({ ...credDraft, access_key_id: e.target.value })} autoComplete="off" placeholder="AKIA…" />
                    </Field>
                    <Field dense label="Session token (optional)" htmlFor="cred-session-token" hint="Only for temporary credentials — leave blank for a permanent key.">
                      <input id="cred-session-token" type="password" className={inputCls} value={credDraft.session_token} onChange={(e) => setCredDraft({ ...credDraft, session_token: e.target.value })} autoComplete="off" />
                    </Field>
                  </>
                )}
                {credDraft.kind === 'prowler_azure' && (
                  <>
                    <Field dense label="Tenant id" htmlFor="cred-tenant">
                      <input id="cred-tenant" className={inputCls} value={credDraft.tenant_id} onChange={(e) => setCredDraft({ ...credDraft, tenant_id: e.target.value })} autoComplete="off" />
                    </Field>
                    <Field dense label="Client id" htmlFor="cred-client">
                      <input id="cred-client" className={inputCls} value={credDraft.client_id} onChange={(e) => setCredDraft({ ...credDraft, client_id: e.target.value })} autoComplete="off" />
                    </Field>
                    <Field dense label="Subscription id" htmlFor="cred-subscription">
                      <input id="cred-subscription" className={inputCls} value={credDraft.subscription_id} onChange={(e) => setCredDraft({ ...credDraft, subscription_id: e.target.value })} autoComplete="off" />
                    </Field>
                  </>
                )}
                <Field
                  label={credDraft.kind === 'prowler_aws' ? 'Secret access key' : credDraft.kind === 'prowler_azure' ? 'Client secret' : credDraft.kind === 'prowler_gcp' ? 'Service account JSON' : 'API key'}
                  htmlFor="cred-secret"
                  hint={credDraft.id ? 'Leave blank to keep the stored secret.' : 'Stored encrypted in the vault — never shown back.'}
                >
                  {credDraft.kind === 'prowler_gcp' ? (
                    <textarea id="cred-secret" rows={4} className={inputCls} value={credDraft.secret} onChange={(e) => setCredDraft({ ...credDraft, secret: e.target.value })} autoComplete="off" placeholder='{"type": "service_account", …}' />
                  ) : (
                    <input id="cred-secret" type="password" className={inputCls} value={credDraft.secret} onChange={(e) => setCredDraft({ ...credDraft, secret: e.target.value })} autoComplete="off" placeholder={credDraft.id ? 'Leave blank to keep the stored secret' : ''} />
                  )}
                </Field>
              </div>
              <div className="mt-4 flex gap-2">
                <Button type="button" disabled={credSaving} onClick={() => void saveCredDraft()}>
                  {credSaving ? 'Saving…' : credDraft.id ? 'Save changes' : 'Save credential'}
                </Button>
                <Button type="button" variant="secondary" onClick={() => setCredDraft(null)}>Cancel</Button>
              </div>
            </div>
          )}
          {!credDraft && (
            <div className="mt-3">
              <Button type="button" variant="secondary" onClick={() => setCredDraft(newCredDraft())}>Add credential</Button>
            </div>
          )}
          <ConfirmDialog
            open={credDeleteTarget !== null}
            title="Delete credential?"
            message={credDeleteTarget ? `Delete "${credDeleteTarget.name}"? Prowler or subfinder runs using it will fail — the credential cannot be recovered.` : ''}
            confirmLabel="Delete"
            onClose={() => setCredDeleteTarget(null)}
            onConfirm={() => { if (credDeleteTarget) void deleteCredential(credDeleteTarget) }}
          />
        </SectionCard>
        <SectionCard title="RADIUS authentication" {...sectionProps('radius')} className="lg:col-span-2">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={radiusEnabled} onChange={(e) => setRadiusEnabled(e.target.checked)} />
            Enable RADIUS authentication
          </label>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            When enabled, sign-in tries the RADIUS server first (PAP). Users accepted by RADIUS are
            auto-provisioned; if the server is unreachable, local login still works.
          </p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="RADIUS server" htmlFor="set-radius-host" hint="Hostname or IP of the RADIUS server.">
              <input id="set-radius-host" className={inputCls} value={radiusHost} onChange={(e) => setRadiusHost(e.target.value)} placeholder="192.168.1.53" disabled={!radiusEnabled} />
            </Field>
            <Field dense label="Port" htmlFor="set-radius-port" hint="Authentication port, usually 1812.">
              <input id="set-radius-port" type="number" min={1} max={65535} className={inputCls} value={radiusPort} onChange={(e) => setRadiusPort(Number(e.target.value))} disabled={!radiusEnabled} />
            </Field>
            <Field dense label="Shared secret" htmlFor="set-radius-secret" hint="Leave the masked value to keep the stored secret.">
              <input id="set-radius-secret" type="password" className={inputCls} value={radiusSecret} onChange={(e) => setRadiusSecret(e.target.value)} autoComplete="off" disabled={!radiusEnabled} />
            </Field>
            <div className="grid grid-cols-2 gap-4 [&>*]:min-w-0">
              <Field dense label="Timeout (s)" htmlFor="set-radius-timeout" hint="Seconds to wait per attempt.">
                <input id="set-radius-timeout" type="number" min={1} max={120} className={inputCls} value={radiusTimeout} onChange={(e) => setRadiusTimeout(Number(e.target.value))} disabled={!radiusEnabled} />
              </Field>
              <Field dense label="Retries" htmlFor="set-radius-retries" hint="Total send attempts.">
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
                <Field dense label="Test username" htmlFor="set-radius-test-user">
                  <input id="set-radius-test-user" className={inputCls} value={testUser} onChange={(e) => setTestUser(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <div className="min-w-36 flex-1">
                <Field dense label="Test password" htmlFor="set-radius-test-pass">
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
        <SectionCard title="Email / SMTP" {...sectionProps('email')} className="lg:col-span-2">
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Scan and vulnerability alerts are sent from this mailbox. Yahoo is the default — host, port
            and sending address are pre-filled, so the only thing to enter is a Yahoo app password.
            Gmail works the same way with a Google app password.
          </p>
          <Field dense label="Provider" htmlFor="set-smtp-provider" hint="Picking a provider pre-fills host, port and TLS. It never clears a saved app password.">
            <select id="set-smtp-provider" className={inputCls} value={smtpProvider} onChange={(e) => changeSmtpProvider(e.target.value)}>
              <option value="yahoo">Yahoo Mail (default)</option>
              <option value="gmail">Gmail</option>
              <option value="custom">Custom SMTP server</option>
            </select>
          </Field>
          <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="SMTP host" htmlFor="set-smtp-host" hint="Leave empty to disable email sending.">
              <input id="set-smtp-host" className={inputCls} value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.mail.yahoo.com" />
            </Field>
            <Field dense label="Port" htmlFor="set-smtp-port" hint="587 with STARTTLS for Yahoo and Gmail.">
              <input id="set-smtp-port" type="number" min={1} max={65535} className={inputCls} value={smtpPort} onChange={(e) => setSmtpPort(Number(e.target.value))} />
            </Field>
            <Field dense label="Username" htmlFor="set-smtp-user" hint="Usually the full sending address.">
              <input id="set-smtp-user" className={inputCls} value={smtpUser} onChange={(e) => setSmtpUser(e.target.value)} placeholder="you@example.com" autoComplete="off" />
            </Field>
            <Field dense label="App password" htmlFor="set-smtp-password" hint="Leave the masked value to keep the saved password.">
              <input id="set-smtp-password" type="password" className={inputCls} value={smtpPassword} onChange={(e) => setSmtpPassword(e.target.value)} placeholder="Yahoo / Google app password" autoComplete="off" />
            </Field>
          </div>
          <Field dense label="From address" htmlFor="set-smtp-from" hint="The address alerts are sent from.">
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
                <Field dense label="Test recipient" htmlFor="set-smtp-test-to">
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
          <Field dense label="Telegram bot token" htmlFor="set-telegram-token" hint="The shared bot token for every user's Telegram alerts (system-level). Shown as ******** when one is saved; leave it as-is to keep it, or paste a new one to replace it. Each user's own chat id lives in their My settings.">
            <input id="set-telegram-token" type="password" className={inputCls} value={telegramBotToken} onChange={(e) => setTelegramBotToken(e.target.value)} placeholder="123456:ABC-DEF…" autoComplete="off" />
          </Field>
        </SectionCard>
        <SectionCard title="NetBox — system default" {...sectionProps('netbox')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            The shared NetBox connection, used by any user who has not connected their own NetBox in{' '}
            <a href="/my-settings" className="font-medium text-teal-600 hover:underline">My settings</a>. A user with their own connection
            always uses that instead — changing this never affects them.
          </p>
          <Field dense label="NetBox URL" htmlFor="set-netbox-url" hint="Base URL of the shared NetBox, e.g. http://192.168.1.17:8000. Empty = no system default.">
            <input id="set-netbox-url" className={inputCls} value={netboxUrl} onChange={(e) => setNetboxUrl(e.target.value)} placeholder="http://192.168.1.17:8000" />
          </Field>
          <Field dense label="NetBox API token" htmlFor="set-netbox-token" hint="Shown as ******** when one is saved; leave it as-is to keep it, or paste a new one to replace it. The token needs read access to devices and IPAM.">
            <input id="set-netbox-token" type="password" className={inputCls} value={netboxToken} onChange={(e) => setNetboxToken(e.target.value)} placeholder="NetBox API token" autoComplete="off" />
          </Field>
          <label className="mt-4 flex items-start gap-2 text-sm md:col-span-2">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={netboxLookupEnabled} onChange={(e) => setNetboxLookupEnabled(e.target.checked)} />
            <span>
              Enable the IPAM lookup tab under Discovery → NetBox
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                When off, the Lookup tab hides for everyone and the lookup endpoint returns an error. The Devices tab
                is unaffected.
              </span>
            </span>
          </label>
        </SectionCard>
        <SectionCard title="Syslog / SIEM" {...sectionProps('syslog')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Stream MosNIC events to a SIEM as syslog — scans, findings, rogue devices (events channel) and who did what
            in MosNIC (audit channel). Destinations are managed on the{' '}
            <a href="/syslog" className="font-medium text-teal-600 hover:underline">Syslog / SIEM page</a>.
            Syslog sends MosNIC events, not container logs. A SIEM being down never stops scans.
          </p>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={syslogEnabled} onChange={(e) => setSyslogEnabled(e.target.checked)} />
            <span>
              Enable syslog streaming
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Off by default — while off, no destination receives anything, including test events.
              </span>
            </span>
          </label>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="Syslog hostname" htmlFor="set-syslog-hostname" hint="The name your SIEM will see in every message — e.g. mosnic or server-01. Never the Docker container id.">
              <input id="set-syslog-hostname" className={inputCls} value={syslogHostname} onChange={(e) => setSyslogHostname(e.target.value)} placeholder="mosnic" disabled={!syslogEnabled} />
            </Field>
            <Field dense label="IANA PEN (optional)" htmlFor="set-syslog-pen" hint="Digits only. Needed for RFC 5424 structured data — without one the 5424 envelope carries a JSON message instead. MosNIC has no PEN; register one at IANA if you want pure structured data.">
              <input id="set-syslog-pen" className={inputCls} value={syslogPen} onChange={(e) => setSyslogPen(e.target.value)} placeholder="e.g. 32473" disabled={!syslogEnabled} />
            </Field>
            <Field dense label="Queue cap (messages per destination)" htmlFor="set-syslog-max-queued" hint="When a SIEM is down, at most this many messages queue per destination — over the cap new messages are dropped and the drop is written to the audit log.">
              <input id="set-syslog-max-queued" type="number" min={1} className={inputCls} value={syslogMaxQueued} onChange={(e) => setSyslogMaxQueued(Number(e.target.value))} disabled={!syslogEnabled} />
            </Field>
          </div>
        </SectionCard>
        {/* 1.17.14: TOTP sits here (after Syslog) so the two-column grid packs it beside Syslog instead of leaving a half-empty row. It was after ARP sources. */}
        <SectionCard title="Two-factor authentication (roles)" {...sectionProps('totp')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Roles listed here must have two-factor authentication (TOTP) enabled before they can
            finish signing in — a user in a listed role without TOTP gets a setup prompt at
            sign-in instead of a session. Leave it empty and TOTP stays opt-in for everyone.
            Your own two-factor setup lives in the section below this form, not here.
          </p>
          <Field dense label="Roles that require two-factor authentication" htmlFor="set-totp-roles" hint="Comma-separated role names, e.g. superadmin, senior. Leave empty to require it for nobody.">
            <input id="set-totp-roles" className={inputCls} value={totpRequiredRoles} onChange={(e) => setTotpRequiredRoles(e.target.value)} placeholder="superadmin, senior" />
          </Field>
        </SectionCard>
        {isAdmin && (
          <SectionCard
            title="ARP sources"
            id="arp-sources"
            collapsed={!!collapsedSections['arp-sources']}
            onToggle={toggleSection}
            onSave={() => void saveArpDraft()}
            saving={arpSaving}
            saveDisabled={!arpDraft}
            feedback={sectionFeedback['arp-sources']}
            className="lg:col-span-2"
          >
            <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
              Routers and firewalls whose ARP tables MosNIC reads so devices gain a MAC (and vendor) without a scan
              ever seeing Layer 2. One source is one device plus one method. Syncs run every 15 minutes by default; a
              source can override that below. The section&apos;s Save button saves the source you are editing; Test and
              Sync now work on sources that are already saved.
            </p>
            {arpLoading ? (
              <Skeleton className="h-40" />
            ) : arpError ? (
              <ErrorBox message={arpError} onRetry={() => void loadArpSources()} />
            ) : (
              <>
                {arpSources.map((s) => {
                  const test = arpTestResults[s.id]
                  const statusColor =
                    s.last_sync_status === 'ok' ? 'green' : s.last_sync_status === 'failed' ? 'red' : 'slate'
                  const statusLabel =
                    s.last_sync_status === 'ok' ? 'OK' : s.last_sync_status === 'failed' ? 'Failed' : 'Never synced'
                  return (
                    <div key={s.id} className="mb-3 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                            <span>{s.name}</span>
                            <Badge color={s.enabled ? 'green' : 'slate'}>{s.enabled ? 'Enabled' : 'Disabled'}</Badge>
                            <Badge color={statusColor as 'green' | 'red' | 'slate'}>{statusLabel}</Badge>
                            <span className="font-normal text-slate-500 dark:text-slate-400">
                              {ARP_KIND_LABELS[s.kind] ?? s.kind} · {ARP_METHOD_LABELS[s.method] ?? s.method} · {s.host}
                              {s.port ? `:${s.port}` : ''}
                            </span>
                          </p>
                          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                            {s.last_sync_at ? `Last sync ${formatDateTime(s.last_sync_at)}` : 'Never synced'}
                            {s.last_sync_rows != null ? ` · ${s.last_sync_rows} rows seen` : ''}
                            {s.interval_minutes ? ` · every ${s.interval_minutes} min` : ' · every 15 min (default)'}
                          </p>
                          {s.last_error && (
                            <p className="mt-1 text-sm text-red-600 dark:text-red-400" role="alert">
                              Last error: {s.last_error}
                            </p>
                          )}
                          {s.tls_fingerprint && (
                            <p className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
                              TLS fingerprint: {s.tls_fingerprint}
                            </p>
                          )}
                          {test && (
                            <p
                              className={`mt-1 text-sm ${test.ok ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}`}
                              role="status"
                            >
                              Test: {test.message}
                              {test.ok ? ` — ${test.rows_would_return} rows would be returned` : ''}
                              {test.endpoint_form ? ` (endpoint: ${test.endpoint_form})` : ''}
                              {test.note ? ` — ${test.note}` : ''}
                            </p>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-2">
                          <Button type="button" variant="secondary" disabled={!!arpTestBusy[s.id]} onClick={() => void testArpSourceById(s)}>
                            {arpTestBusy[s.id] ? 'Testing…' : 'Test'}
                          </Button>
                          <Button type="button" variant="secondary" disabled={!s.enabled || !!arpSyncBusy[s.id]} onClick={() => void syncArpSourceById(s)}>
                            {arpSyncBusy[s.id] ? 'Syncing…' : 'Sync now'}
                          </Button>
                          <Button type="button" variant="secondary" onClick={() => setArpDraft(editArpDraft(s))}>
                            Edit
                          </Button>
                          <Button type="button" variant="danger" onClick={() => setArpDeleteTarget(s)}>
                            Delete
                          </Button>
                        </div>
                      </div>
                    </div>
                  )
                })}
                {arpSources.length === 0 && !arpDraft && (
                  <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                    No ARP sources yet — add the first one below. For OPNsense you need a dedicated API key (a user
                    with only the “Diagnostics: ARP Table” privilege); for a Cisco box, an SNMP read-only community or
                    v3 user, or an SSH user that may run show commands.
                  </p>
                )}
                {arpDraft ? (
                  <div className="rounded-lg border border-teal-600/30 bg-teal-50/50 p-4 dark:bg-teal-900/10">
                    <h3 className="mb-3 text-sm font-semibold">{arpDraft.id ? `Edit ${arpDraft.name}` : 'New ARP source'}</h3>
                    <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
                      <Field dense label="Name" htmlFor="arp-name" hint="e.g. OPNsense firewall, Core switch.">
                        <input id="arp-name" className={inputCls} value={arpDraft.name} onChange={(e) => setArpDraft({ ...arpDraft, name: e.target.value })} placeholder="e.g. OPNsense firewall" autoComplete="off" />
                      </Field>
                      <Field dense label="Device kind" htmlFor="arp-kind" hint="The method list changes with the kind.">
                        <select id="arp-kind" className={inputCls} value={arpDraft.kind} onChange={(e) => onArpKindChange(e.target.value as ArpSourceKind)}>
                          {ARP_KINDS.map((k) => (
                            <option key={k} value={k}>{ARP_KIND_LABELS[k]}</option>
                          ))}
                        </select>
                      </Field>
                      <Field
                        label="Method"
                        htmlFor="arp-method"
                        hint={
                          arpDraft.kind === 'cisco-asa'
                            ? 'Cisco ASA never offers SNMP — its ARP table is not available over SNMP, so SSH is the only method.'
                            : arpDraft.kind === 'cisco-nxos' && arpDraft.method === 'snmp'
                              ? 'SNMP on NX-OS is unverified until tested on a real box — SSH is the proven method here.'
                              : 'How MosNIC reads this device’s ARP table.'
                        }
                      >
                        <select id="arp-method" className={inputCls} value={arpDraft.method} onChange={(e) => onArpMethodChange(e.target.value as ArpSourceMethod)}>
                          {ARP_METHODS_BY_KIND[arpDraft.kind].map((m) => (
                            <option key={m} value={m}>{ARP_METHOD_LABELS[m]}</option>
                          ))}
                        </select>
                      </Field>
                      <Field dense label="Host" htmlFor="arp-host" hint="Management IP or hostname of the device.">
                        <input id="arp-host" className={`${inputCls} font-mono`} value={arpDraft.host} onChange={(e) => setArpDraft({ ...arpDraft, host: e.target.value })} placeholder="e.g. 192.168.1.1" autoComplete="off" />
                      </Field>
                      <Field dense label="Port" htmlFor="arp-port" hint="Pre-filled from the method — API 443, SSH 22, SNMP 161.">
                        <input id="arp-port" type="number" min={1} max={65535} className={inputCls} value={arpDraft.port} onChange={(e) => setArpDraft({ ...arpDraft, port: e.target.value })} />
                      </Field>
                      <Field dense label="Sync interval (minutes, optional)" htmlFor="arp-interval" hint="Overrides the default 15 minutes for this source only. Minimum 5. Blank = default.">
                        <input id="arp-interval" type="number" min={5} className={inputCls} value={arpDraft.interval_minutes} onChange={(e) => setArpDraft({ ...arpDraft, interval_minutes: e.target.value })} placeholder="15" />
                      </Field>
                      <Field dense label="Priority" htmlFor="arp-priority" hint="Order when several sources cover the same device. Lower runs first.">
                        <input id="arp-priority" type="number" min={0} className={inputCls} value={arpDraft.priority} onChange={(e) => setArpDraft({ ...arpDraft, priority: e.target.value })} />
                      </Field>
                      <label className="flex items-center gap-2 self-end text-sm">
                        <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={arpDraft.enabled} onChange={(e) => setArpDraft({ ...arpDraft, enabled: e.target.checked })} />
                        Enabled — syncs run for this source
                      </label>
                    </div>
                    <h4 className="mb-2 mt-5 text-sm font-semibold">Credentials</h4>
                    <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                      Stored credentials are shown as {MASKED_SECRET} and are never displayed again — leave the masked
                      value to keep what is stored, or type a new one to replace it. If the app SECRET_KEY is ever
                      rotated, these stored credentials can no longer be decrypted; the recovery is to re-enter them
                      here. The same applies to two-factor secrets.
                    </p>
                    <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
                      {arpDraft.method === 'api' && (
                        <>
                          <Field dense label="API key" htmlFor="arp-api-key" hint="OPNsense API key (the username for HTTP Basic auth).">
                            <input id="arp-api-key" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.api_key} onChange={(e) => setArpDraft({ ...arpDraft, api_key: e.target.value })} placeholder="OPNsense API key" />
                          </Field>
                          <Field dense label="API secret" htmlFor="arp-secret" hint="OPNsense API secret — shown once when created, never again.">
                            <input id="arp-secret" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.secret} onChange={(e) => setArpDraft({ ...arpDraft, secret: e.target.value })} placeholder="OPNsense API secret" />
                          </Field>
                        </>
                      )}
                      {arpDraft.method === 'ssh' && (
                        <>
                          <Field dense label="SSH username" htmlFor="arp-username" hint="Read-only user that may run show commands.">
                            <input id="arp-username" className={inputCls} value={arpDraft.username} onChange={(e) => setArpDraft({ ...arpDraft, username: e.target.value })} placeholder="e.g. mosnic" autoComplete="off" />
                          </Field>
                          <Field dense label="SSH password" htmlFor="arp-secret" hint="Leave blank when authenticating with a key instead.">
                            <input id="arp-secret" type="password" autoComplete="new-password" className={inputCls} value={arpDraft.secret} onChange={(e) => setArpDraft({ ...arpDraft, secret: e.target.value })} placeholder="SSH password" />
                          </Field>
                          <Field dense label="SSH private key (optional)" htmlFor="arp-ssh-key" hint="Paste the private key when using key authentication instead of a password.">
                            <textarea id="arp-ssh-key" rows={3} className={`${inputCls} font-mono`} value={arpDraft.ssh_key} onChange={(e) => setArpDraft({ ...arpDraft, ssh_key: e.target.value })} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autoComplete="off" />
                          </Field>
                        </>
                      )}
                      {arpDraft.method === 'snmp' && (
                        <>
                          <Field dense label="SNMP username / community" htmlFor="arp-username" hint="v2c: the community string goes in the secret field below. v3: the USM username goes here.">
                            <input id="arp-username" className={inputCls} value={arpDraft.username} onChange={(e) => setArpDraft({ ...arpDraft, username: e.target.value })} placeholder="e.g. public, or a v3 username" autoComplete="off" />
                          </Field>
                          <Field dense label="Community string / auth password" htmlFor="arp-secret" hint="v2c community, or the v3 auth password.">
                            <input id="arp-secret" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.secret} onChange={(e) => setArpDraft({ ...arpDraft, secret: e.target.value })} placeholder="Community or auth password" />
                          </Field>
                          <Field dense label="SNMP security level" htmlFor="arp-sec-level" hint="v3 only — ignored for v2c.">
                            <select id="arp-sec-level" className={inputCls} value={arpDraft.security_level} onChange={(e) => setArpDraft({ ...arpDraft, security_level: e.target.value })}>
                              <option value="noAuthNoPriv">noAuthNoPriv</option>
                              <option value="authNoPriv">authNoPriv</option>
                              <option value="authPriv">authPriv</option>
                            </select>
                          </Field>
                          <Field dense label="Auth protocol" htmlFor="arp-auth-proto" hint="v3 only.">
                            <select id="arp-auth-proto" className={inputCls} value={arpDraft.auth_protocol} onChange={(e) => setArpDraft({ ...arpDraft, auth_protocol: e.target.value })}>
                              {['MD5', 'SHA', 'SHA-224', 'SHA-256', 'SHA-384', 'SHA-512'].map((p) => (
                                <option key={p} value={p}>{p}</option>
                              ))}
                            </select>
                          </Field>
                          <Field dense label="Privacy protocol" htmlFor="arp-priv-proto" hint="v3 only (authPriv).">
                            <select id="arp-priv-proto" className={inputCls} value={arpDraft.priv_protocol} onChange={(e) => setArpDraft({ ...arpDraft, priv_protocol: e.target.value })}>
                              {['DES', '3DES', 'AES-128', 'AES-192', 'AES-256'].map((p) => (
                                <option key={p} value={p}>{p}</option>
                              ))}
                            </select>
                          </Field>
                          {arpDraft.security_level === 'authPriv' && (
                            <Field dense label="Privacy password" htmlFor="arp-priv-password" hint="v3 only (authPriv) — the SNMPv3 privacy password.">
                              <input id="arp-priv-password" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.priv_password} onChange={(e) => setArpDraft({ ...arpDraft, priv_password: e.target.value })} placeholder="Privacy password" />
                            </Field>
                          )}
                          <Field dense label="SNMP context (optional)" htmlFor="arp-context" hint="v3 context name, when the device uses one.">
                            <input id="arp-context" className={inputCls} value={arpDraft.context} onChange={(e) => setArpDraft({ ...arpDraft, context: e.target.value })} placeholder="Leave blank unless the device needs one" autoComplete="off" />
                          </Field>
                          <Field dense label="SNMP engine ID (optional)" htmlFor="arp-engine-id" hint="v3 engine ID, when the device uses one.">
                            <input id="arp-engine-id" className={`${inputCls} font-mono`} value={arpDraft.engine_id} onChange={(e) => setArpDraft({ ...arpDraft, engine_id: e.target.value })} placeholder="Leave blank unless the device needs one" autoComplete="off" />
                          </Field>
                        </>
                      )}
                      {arpDraft.method === 'api' && (
                        <Field dense label="TLS fingerprint (read-only)" htmlFor="arp-tls" hint="Pinned on the first successful Test — MosNIC refuses to call the API until one is set, and never silently skips verification.">
                          <input id="arp-tls" className={`${inputCls} font-mono`} value={arpDraft.tls_fingerprint} readOnly disabled placeholder="Not set yet — set on first successful Test" />
                        </Field>
                      )}
                    </div>
                    <div className="mt-4 flex flex-wrap gap-2">
                      <Button type="button" disabled={arpSaving} onClick={() => void saveArpDraft()}>
                        {arpSaving ? 'Saving…' : 'Save source'}
                      </Button>
                      <Button type="button" variant="secondary" onClick={() => setArpDraft(null)}>
                        Cancel
                      </Button>
                    </div>
                  </div>
                ) : (
                  <Button type="button" variant="secondary" onClick={() => setArpDraft(newArpDraft())}>
                    Add ARP source
                  </Button>
                )}
                <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
                  Runs and MAC conflicts live on the{' '}
                  <a href="/arp-sync" className="font-medium text-teal-600 hover:underline">ARP sync</a> page. Deleting
                  a source never removes the MACs it already gave devices — they are inventory now, not the
                  source&apos;s property.
                </p>
              </>
            )}
          </SectionCard>
        )}
        {canPurge && (
          <SectionCard title="Data retention — purge" {...sectionProps('purge')} className="lg:col-span-2">
            <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
              Permanently delete old data, using the same purge rules as the list pages. Purging
              cannot be undone. With no age (and no other filter) a purge deletes
              everything in that category, so it asks you to type PURGE first.
            </p>
            <Field dense label="ARP sync runs to keep, per source" htmlFor="set-arp-runs-keep-last" hint="After each completed ARP sync, only the newest runs are kept for that source — older runs are removed automatically. 0 keeps every run. ARP entries (the devices seen) are never removed by this setting.">
              <input
                id="set-arp-runs-keep-last"
                type="number"
                min={0}
                max={100}
                className={inputCls}
                value={arpRunsKeepLast}
                onChange={(e) => setArpRunsKeepLast(Number(e.target.value))}
              />
            </Field>
            <Field dense label="Older than (days)" htmlFor="set-purge-age" hint="Leave blank to purge everything in the chosen category (typed confirmation required).">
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
      <ConfirmDialog
        open={arpDeleteTarget !== null}
        onClose={() => setArpDeleteTarget(null)}
        onConfirm={() => void deleteArpSourceById()}
        title={`Delete ${arpDeleteTarget?.name ?? 'ARP source'}?`}
        message="Deletes the source and its sync runs. Devices keep the MAC addresses and vendors this source already gave them — they are inventory now, not the source's property."
        confirmLabel="Delete"
      />
    </div>
  )
}

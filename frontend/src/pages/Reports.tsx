import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router-dom'
import { api, asArray, buildQuery, getBranding, getBrandingLogoUrl, getBrandingTemplate, getErrorMessage, getTemplateLogoUrl, listArpSources, listBrandingTemplates, saveBlob } from '../api/client'
import { BULK_MAX, bulkDeleteByIds, fetchAllMatching, skippedCount } from '../api/bulk'
import type { AppUser, ArpSource, AssetClass, Finding, Device, ReportBranding, ReportBrandingTemplate, ReportChart, ReportItem, Scan, TagInfo } from '../api/types'
import { SEVERITY_ORDER } from '../api/types'
import { FindingDetail, SeverityBadge, SourceBadge, findingCves, findingCvssScore, findingSource, nvdUrl, sourceLabel } from '../components/Findings'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Skeleton, Spinner, formatDateTime, inputCls, statusColor, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { ReportChartView } from '../components/Charts'
import { LifecycleBar } from '../components/LifecycleBar'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { effectiveRange, isoToLocalDate, parseRange, rangePresetLabel } from '../api/dashboard'

import { REPORT_TYPES, TYPE_LABELS, type ReportType } from '../api/reportTypes'

/** PDF and CSV only. The backend used to offer xlsx/json/xml; those
 *  formats are gone — never render a button for them, even for legacy
 *  rows stored in a removed format (the download endpoint regenerates
 *  the requested format on demand via ?format=). */
const FORMATS = ['pdf', 'csv'] as const

const ARP_TYPES: ReportType[] = ['arp-inventory', 'arp-changes', 'arp-conflicts', 'arp-sources']

const TIERS = [
  { value: 'executive', label: 'For leadership (Executive)', short: 'Leadership', desc: 'Short and in plain words — what matters, and what happens if it is ignored.' },
  { value: 'senior', label: 'For team leads (Senior)', short: 'Team leads', desc: 'Key findings with enough detail to plan the work.' },
  { value: 'junior', label: 'For engineers (Junior)', short: 'Engineers', desc: 'Full technical detail — every port, service and finding.' },
] as const

const TIER_SHORT: Record<string, string> = Object.fromEntries(TIERS.map((t) => [t.value, t.short]))

const SEVERITIES = [
  { value: 'critical', label: 'Critical and above' },
  { value: 'high', label: 'High and above' },
  { value: 'medium', label: 'Medium and above' },
  { value: 'all', label: 'All severities' },
] as const

const ALL_SECTIONS = [
  { key: 'summary', label: 'Summary' },
  { key: 'devices', label: 'Devices' },
  { key: 'ports', label: 'Ports' },
  { key: 'services', label: 'Services' },
  { key: 'vulnerabilities', label: 'Vulnerabilities' },
  { key: 'port_changes', label: 'Port changes' },
  { key: 'recommendations', label: 'Recommendations' },
  { key: 'engine_results', label: 'Engine results' },
  { key: 'arp_entries', label: 'ARP entries' },
  { key: 'arp_changes', label: 'MAC changes' },
  { key: 'arp_conflicts', label: 'Conflicts' },
  { key: 'arp_sources', label: 'Sync sources' },
  { key: 'arp_vendors', label: 'Vendors' },
  // Syslog ingest (1.18.3): the four sections the backend syslog
  // report type renders (services/reports.py §10.1).
  { key: 'syslog_summary', label: 'Summary' },
  { key: 'syslog_talkers', label: 'Top talkers' },
  { key: 'syslog_alerts', label: 'Alerts' },
  { key: 'syslog_reviews', label: 'Reviews pending' },
  // Traffic (1.30.5): the six sections the backend traffic report
  // type renders (services/reports.py §7).
  { key: 'traffic_summary', label: 'Summary' },
  { key: 'traffic_talkers', label: 'Top talkers' },
  { key: 'traffic_apps', label: 'Top applications' },
  { key: 'traffic_domains', label: 'Top domains' },
  { key: 'traffic_unidentified', label: 'Unidentified devices' },
  { key: 'traffic_ioc', label: 'IOC flow matches' },
  // Report charts (1.17.16, report-charts-brief.md §5.4): one label
  // per chart key. A chart is one section — ticking it off removes it
  // from the PDF, the on-screen view and the CSV table.
  { key: 'chart_severity', label: 'Findings by severity' },
  { key: 'chart_posture', label: 'Posture over time' },
  { key: 'chart_services', label: 'Top services' },
  { key: 'chart_outcome', label: 'Scan outcome' },
  { key: 'chart_os', label: 'Devices by OS' },
  { key: 'chart_class', label: 'Devices by class' },
  { key: 'chart_cvss', label: 'Findings by CVSS band' },
  { key: 'chart_source', label: 'Findings by source' },
  { key: 'chart_hosts', label: 'Top hosts' },
  { key: 'chart_ports', label: 'Top ports' },
  { key: 'chart_changes', label: 'Opened vs closed' },
  { key: 'chart_trend', label: 'Changes per day' },
  { key: 'chart_vendors', label: 'Top vendors' },
  { key: 'chart_interfaces', label: 'Entries per interface' },
  { key: 'chart_arp_changes', label: 'Changes per day (ARP)' },
  { key: 'chart_arp_sources', label: 'Entries per source' },
  { key: 'chart_arp_change_sources', label: 'Changes per source' },
  { key: 'chart_conflicts', label: 'Conflicts by source' },
  { key: 'chart_age', label: 'Conflicts by age' },
  { key: 'chart_runs', label: 'Runs by outcome' },
  // 1.29.0 Config drift (1.30.0 audit G2): the per-finding rows
  // section the backend config_drift type renders
  // (reports.py _TYPE_SECTIONS). Offered only for config_drift.
  { key: 'config_drift_devices', label: 'Drift findings' },
  // 1.30.1 D7 (executive roll-up): the compact counts blocks the
  // executive report type renders (reports.py _EXEC_SECTIONS).
  // 'log_ingest' is the pre-existing syslog leg — it was never
  // offered here, so UI-created executive reports silently lost it;
  // offering it makes the syslog roll-up actually appear.
  { key: 'log_ingest', label: 'Log ingest' },
  { key: 'config_drift_summary', label: 'Drift summary' },
  { key: 'patch_summary', label: 'Patch summary' },
  { key: 'flow_summary', label: 'Flow summary' },
] as const

/** ARP grouping / sorting options (1.16.0, arp-reports-brief.md §4.4).
 *  The backend defaults match the first option of each list. */
const ARP_GROUP_OPTIONS: Record<string, { value: string; label: string }[]> = {
  'arp-inventory': [
    { value: 'source', label: 'Source' },
    { value: 'interface', label: 'Interface / VLAN' },
    { value: 'vendor', label: 'Vendor' },
  ],
  'arp-changes': [
    { value: 'day', label: 'Day' },
    { value: 'source', label: 'Source' },
  ],
  'arp-conflicts': [{ value: 'source', label: 'Source' }],
  'arp-sources': [],
}
const ARP_SORT_OPTIONS: Record<string, { value: string; label: string }[]> = {
  'arp-inventory': [
    { value: 'ip', label: 'IP address' },
    { value: 'first_seen', label: 'First seen' },
    { value: 'vendor', label: 'Vendor' },
  ],
  'arp-changes': [
    { value: 'seen_at', label: 'When (newest first)' },
    { value: 'ip', label: 'IP address' },
  ],
  'arp-conflicts': [{ value: 'first_seen', label: 'First seen (oldest first)' }],
  'arp-sources': [
    { value: 'last_sync', label: 'Last sync (most recent first)' },
    { value: 'name', label: 'Name (A–Z)' },
  ],
}
const ARP_GROUP_DEFAULT: Record<string, string> = {
  'arp-inventory': 'source',
  'arp-changes': 'day',
  'arp-conflicts': 'source',
  'arp-sources': '',
}
const ARP_SORT_DEFAULT: Record<string, string> = {
  'arp-inventory': 'ip',
  'arp-changes': 'seen_at',
  'arp-conflicts': 'first_seen',
  'arp-sources': 'last_sync',
}

/** The nine 1.10.0 engines (backend/app/engines.py ENGINE_SPECS).
 *  masscan/zmap runs live on the scans table (GET /scans?scan_type=),
 *  the other seven have their own run lists (GET /{slug}/runs). */
const ENGINES = [
  { value: 'harvester', label: 'theHarvester' },
  { value: 'masscan', label: 'Masscan' },
  { value: 'amass', label: 'Amass' },
  { value: 'whatweb', label: 'WhatWeb' },
  { value: 'nikto', label: 'Nikto' },
  { value: 'gobuster', label: 'Gobuster' },
  { value: 'ffuf', label: 'ffuf' },
  { value: 'snmp', label: 'SNMP' },
  { value: 'zmap', label: 'ZMap' },
  // 1.32.0 NetExec: table engine, engine-scoped reports (brief §6).
  { value: 'netexec', label: 'NetExec' },
  // 1.33.0 BloodHound: table engine, engine-scoped reports (brief §6).
  { value: 'bloodhound', label: 'BloodHound' },
  // 1.34.0 Traceroute: table engine, engine-scoped reports.
  { value: 'traceroute', label: 'Traceroute' },
] as const

const SCAN_ENGINES = ['masscan', 'zmap']

interface EngineRun {
  id: string | number
  target: string
  status: string
  created_at?: string | null
  results_count?: number | null
}

/** Which sections are relevant to each report type. Only these are
 *  offered as checkboxes, and only these are sent as `sections`. */
const SECTIONS_BY_TYPE: Record<ReportType, string[]> = {
  inventory: ['summary', 'devices', 'engine_results', 'ports', 'services', 'recommendations', 'chart_os', 'chart_class', 'chart_services'],
  scan: ['summary', 'devices', 'ports', 'services', 'vulnerabilities', 'engine_results', 'recommendations', 'chart_severity', 'chart_posture', 'chart_services', 'chart_outcome'],
  vulnerability: ['summary', 'vulnerabilities', 'engine_results', 'recommendations', 'chart_severity', 'chart_cvss', 'chart_source', 'chart_hosts'],
  // 1.30.1 D7 (executive roll-up): the executive type rolls up all
  // engines — the syslog leg ('log_ingest') plus the drift, patch
  // and flow counts blocks. The backend drops 'devices' /
  // 'vulnerabilities' at the executive tier (pre-existing); the
  // roll-up keys below survive _resolve_sections.
  executive: ['summary', 'devices', 'vulnerabilities', 'recommendations', 'chart_severity', 'chart_posture', 'chart_changes', 'log_ingest', 'config_drift_summary', 'patch_summary', 'flow_summary'],
  ports: ['summary', 'devices', 'ports', 'services', 'recommendations', 'chart_services', 'chart_ports', 'chart_os'],
  'port-changes': ['summary', 'port_changes', 'devices', 'chart_changes', 'chart_trend'],
  'arp-inventory': ['summary', 'arp_entries', 'arp_vendors', 'recommendations', 'chart_vendors', 'chart_arp_sources', 'chart_interfaces'],
  'arp-changes': ['summary', 'arp_changes', 'recommendations', 'chart_arp_changes', 'chart_arp_change_sources'],
  'arp-conflicts': ['summary', 'arp_conflicts', 'recommendations', 'chart_conflicts', 'chart_age'],
  'arp-sources': ['summary', 'arp_sources', 'recommendations', 'chart_arp_sources', 'chart_runs'],
  syslog: ['syslog_summary', 'syslog_talkers', 'syslog_alerts', 'syslog_reviews'],
  // 1.30.5 NetFlow traffic analysis (backend _TYPE_SECTIONS,
  // reports.py §7): summary, talkers, apps, domains, unidentified,
  // IOC matches. The backend owns the section keys; these are the
  // sections the UI offers.
  traffic: ['traffic_summary', 'traffic_talkers', 'traffic_apps', 'traffic_domains', 'traffic_unidentified', 'traffic_ioc'],
  // 1.27.0 Deep Discovery report types (brief §7). The backend owns
  // the section keys; these are the sections the UI offers per type.
  topology: ['summary', 'devices', 'ports', 'engine_results', 'recommendations'],
  'device-detail': ['summary', 'devices', 'ports', 'services', 'vulnerabilities', 'changes', 'recommendations'],
  change: ['summary', 'changes', 'devices', 'recommendations'],
  correlation: ['summary', 'devices', 'changes', 'recommendations'],
  'firewall-rules': ['summary', 'devices', 'vulnerabilities', 'recommendations'],
  'firewall-nat': ['summary', 'devices', 'recommendations'],
  'firewall-security': ['summary', 'recommendations'],
  // 1.28.0 patch tracking: counts + per-device rows (devices) + the
  // CVE appendix (vulnerabilities) + recommendations. The backend
  // owns the section keys; these are the sections the UI offers.
  patch: ['summary', 'devices', 'vulnerabilities', 'recommendations'],
  // 1.29.0 Config drift (backend _TYPE_SECTIONS, reports.py:325):
  // summary, per-finding rows, recommendations. The backend owns
  // the section keys; 'config_drift_devices' is in the backend
  // ALL_SECTIONS, so the requested list survives _resolve_sections.
  config_drift: ['summary', 'config_drift_devices', 'recommendations'],
  // 1.30.11 Master Scan (backend _TYPE_SECTIONS): funnel, stages,
  // then the shared scoped tables + recommendations.
  master: ['summary', 'master_funnel', 'master_stages', 'devices', 'ports', 'services', 'vulnerabilities', 'recommendations'],
}

const SCOPES = [
  { value: 'all', label: 'All inventory' },
  { value: 'scan', label: 'One scan' },
  { value: 'device', label: 'One device' },
  { value: 'engine', label: 'One engine run' },
  { value: 'date', label: 'Date range' },
] as const

type Scope = (typeof SCOPES)[number]['value']

function targetsText(s: Scan): string {
  return Array.isArray(s.targets) ? s.targets.join(', ') : String(s.targets ?? '')
}

function scanLabel(s: Scan): string {
  const when = s.created_at ? new Date(s.created_at).toLocaleDateString() : ''
  return `${targetsText(s)}${when ? ` — ${when}` : ''} (${s.status})`
}

function shortDate(v?: string | null): string {
  if (!v) return ''
  const d = new Date(v)
  return Number.isNaN(d.getTime()) ? v : d.toLocaleDateString()
}

function localDate(d: Date): string {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

/** Default date range for the ARP change/conflict reports: the last
 *  7 days (arp-reports-brief.md §4.2). */
function last7Days(): { from: string; to: string } {
  const to = new Date()
  const from = new Date()
  from.setDate(from.getDate() - 7)
  return { from: localDate(from), to: localDate(to) }
}

/* ---------- Interactive report detail (vulnerability findings) ----------
 * A report shows its findings on screen when it is a vulnerability /
 * executive / scan report, or when its sections include
 * 'vulnerabilities'. Other report types get a summary + download view
 * instead — their content is ports/devices, not findings.
 * Findings are fetched live (never stored on the report row):
 *  - scan-scoped report: GET /scans/{scan_id}/findings?limit=500
 *  - device-scoped report: GET /devices/{device_id}/findings
 *  - otherwise: GET /findings?skip=0&limit=500, then client-side
 *    filtered to the report's min_severity (the /findings severity
 *    filter is an exact match, so "high and above" is applied here).
 * Enriched fields (cvss_score, cve_ids, …) are optional on Finding —
 * the backend enrichment work had not landed when this was built, so
 * every one is treated as possibly absent. */
function reportHasFindings(r: ReportItem): boolean {
  if (['vulnerability', 'executive', 'scan'].includes((r.report_type || '').toLowerCase())) return true
  return Array.isArray(r.sections) && r.sections.includes('vulnerabilities')
}

function severityRank(severity?: string | null): number {
  const i = SEVERITY_ORDER.indexOf((severity || '').toLowerCase() as (typeof SEVERITY_ORDER)[number])
  return i === -1 ? SEVERITY_ORDER.length : i
}

/** Source filter value for a finding. findingSource() normalises
 *  unknown sources to Nuclei, but 'nse' is a real source the task
 *  names, so it is kept distinct here. */
function findingSourceKey(f: Finding): string {
  const s = (f.source || '').toLowerCase()
  if (['nuclei', 'zap', 'metasploit', 'default-creds', 'nse'].includes(s)) return s
  return 'nuclei'
}

function sourceLabelFor(key: string): string {
  return key === 'nse' ? 'NSE' : sourceLabel(key)
}

type ReportSortKey = 'severity' | 'host' | 'name'
const REPORT_SORTS: { value: ReportSortKey; label: string }[] = [
  { value: 'severity', label: 'Severity (worst first, CVSS breaks ties)' },
  { value: 'host', label: 'Host (A–Z)' },
  { value: 'name', label: 'Name (A–Z)' },
]

function sortReportFindings(rows: Finding[], sort: ReportSortKey): Finding[] {
  return [...rows].sort((a, b) => {
    if (sort === 'host') return (a.host || '').localeCompare(b.host || '') || (a.name || '').localeCompare(b.name || '')
    if (sort === 'name') return (a.name || '').localeCompare(b.name || '')
    // Severity first; CVSS score (highest first) breaks ties; findings
    // with no score sort below scored ones at the same severity.
    const rank = severityRank(a.severity) - severityRank(b.severity)
    if (rank !== 0) return rank
    const sa = findingCvssScore(a)
    const sb = findingCvssScore(b)
    if (sa !== null || sb !== null) return (sb ?? -1) - (sa ?? -1)
    return (a.name || '').localeCompare(b.name || '')
  })
}

export default function Reports() {
  const location = useLocation()
  // A caller (the ARP sync page's "Generate report" button) may
  // navigate here with { report_type } in location state — read it
  // once, up front, so the form starts on that type with that type's
  // own defaults (arp-reports-brief.md §4.6, D10). A stored
  // preference never overwrites a caller-chosen type.
  const callerReportType: ReportType | null = (() => {
    const st = (location.state as { report_type?: unknown } | null)?.report_type
    if (typeof st === 'string' && (REPORT_TYPES.map((t) => t.value) as string[]).includes(st)) {
      return st as ReportType
    }
    return null
  })()
  const callerRange =
    callerReportType === 'arp-changes' || callerReportType === 'arp-conflicts' ? last7Days() : null
  const [reports, setReports] = useState<ReportItem[]>([])
  const [scans, setScans] = useState<Scan[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [title, setTitle] = useState('')
  const [type, setType] = useState<ReportType>(callerReportType ?? 'inventory')
  const [format, setFormat] = useState<(typeof FORMATS)[number]>('pdf')
  // Branding template (1.26.0): "" means the Default (today's
  // branding); any other value is a template id, sent as
  // template_id and recorded on the report.
  const [templates, setTemplates] = useState<ReportBrandingTemplate[]>([])
  const [templateId, setTemplateId] = useState('')
  const [tier, setTier] = useState<'executive' | 'senior' | 'junior'>('senior')
  const [scope, setScope] = useState<Scope>(callerRange ? 'date' : 'all')
  const [scanId, setScanId] = useState('')
  const [deviceId, setDeviceId] = useState('')
  // Engine scope (1.10.1): one engine run — engine slug + run id.
  // masscan/zmap runs are scans (scan_type filter); the other seven
  // have their own run lists.
  const [engine, setEngine] = useState('')
  const [engineRunId, setEngineRunId] = useState('')
  const [engineRuns, setEngineRuns] = useState<EngineRun[]>([])
  const [engineRunsLoading, setEngineRunsLoading] = useState(false)
  const [dateFrom, setDateFrom] = useState(callerRange ? callerRange.from : '')
  const [dateTo, setDateTo] = useState(callerRange ? callerRange.to : '')
  // 1.13.0 (§8): the user's current dashboard range, for the
  // "Use dashboard range" button — copied into the date fields as an
  // explicit action, then ordinary editable form values.
  const [dashRangeLabel, setDashRangeLabel] = useState('')
  const [dashRange, setDashRange] = useState<ReturnType<typeof parseRange> | null>(null)
  const [sections, setSections] = useState<string[]>(SECTIONS_BY_TYPE[callerReportType ?? 'inventory'])
  const [minSeverity, setMinSeverity] = useState<'critical' | 'high' | 'medium' | 'all'>('high')
  // A10: limit an inventory-wide report to one asset class and/or tag.
  const [reportClass, setReportClass] = useState('')
  const [reportTag, setReportTag] = useState('')
  // ARP scope (1.16.0): sources + interfaces load when an ARP type
  // is selected. An empty source list means "all enabled sources".
  const [arpSources, setArpSources] = useState<ArpSource[]>([])
  const [arpInterfaces, setArpInterfaces] = useState<string[]>([])
  const [arpSourceIds, setArpSourceIds] = useState<string[]>([])
  const [arpInterface, setArpInterface] = useState('')
  const [arpStaleDays, setArpStaleDays] = useState(7)
  const [arpNoMacOnly, setArpNoMacOnly] = useState(false)
  const [arpUnknownVendorOnly, setArpUnknownVendorOnly] = useState(false)
  const [arpGroupBy, setArpGroupBy] = useState(ARP_GROUP_DEFAULT[callerReportType ?? 'inventory'] ?? '')
  const [arpSortBy, setArpSortBy] = useState(ARP_SORT_DEFAULT[callerReportType ?? 'inventory'] ?? '')
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  const [formError, setFormError] = useState('')
  const [busy, setBusy] = useState(false)
  const [downloading, setDownloading] = useState<string | null>(null)
  const [polling, setPolling] = useState(false)
  const pollCountRef = useRef(0)
  const { push } = useToast()
  const { hasPermission, roleName } = usePermissions()
  const canGenerate = hasPermission('reports.generate')
  const canArchive = hasPermission('reports.archive')
  const canDelete = hasPermission('reports.delete')
  const canPurge = hasPermission('purge.run')
  // Bulk delete is superadmin-only (Round 2, workstream A1) — a manager
  // holds reports.delete for per-row deletes but may not bulk-delete.
  const isSuperadmin = roleName === 'superadmin'
  // Selection checkboxes and the bulk bar only make sense when the user
  // can archive or delete.
  const canManage = canArchive || canDelete
  // Active / Archived tab. `archived=true` lists archived rows only;
  // the default (no param) lists active rows only.
  const [tab, setTab] = useState<'active' | 'archived'>('active')
  // 1.17.0 global search: /reports?search=<q> (from a search result or
  // a "Show all" link) lands with the list pre-filtered by title or
  // report type. Same pattern as Inventory / Scan History.
  const [searchParams] = useSearchParams()
  const [listSearch, setListSearch] = useState(searchParams.get('search') || '')
  // 1.21.0 per-user visibility: superadmins can narrow the list to
  // one owner's reports ('' = all owners, 'mine' = my own reports).
  const [ownerFilter, setOwnerFilter] = useState('')
  const [ownerUsers, setOwnerUsers] = useState<AppUser[]>([])
  const [counts, setCounts] = useState<{ active: number | null; archived: number | null }>({ active: null, archived: null })
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [deleting, setDeleting] = useState<ReportItem | null>(null)
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)
  // "Select all N matching" (Round 2, workstream A1): true when the
  // selection is every report on the current tab, fetched across
  // pages. The list has no other filters, so the tab is the scope.
  const [allMatchingSelected, setAllMatchingSelected] = useState(false)
  const [selectAllBusy, setSelectAllBusy] = useState(false)
  // Purge (admin only): age in days; purging with no filters deletes
  // every report and needs a typed PURGE confirmation.
  const [purgeAge, setPurgeAge] = useState('')
  const [purgeArchivedOnly, setPurgeArchivedOnly] = useState(false)
  const [purgeOpen, setPurgeOpen] = useState(false)
  // Interactive report detail: the report being viewed on screen (null
  // = list only). Findings + filters live here, not on the row.
  const [viewing, setViewing] = useState<ReportItem | null>(null)
  const [viewFindings, setViewFindings] = useState<Finding[]>([])
  const [viewLoading, setViewLoading] = useState(false)
  const [viewError, setViewError] = useState('')
  const [viewScopeNote, setViewScopeNote] = useState('')
  const [vfSeverity, setVfSeverity] = useState('')
  // Report charts (1.17.16): datasets for the report being viewed,
  // from GET /reports/{id}/charts. Null = not loaded yet; [] = none
  // (or the endpoint refused — the block then stays hidden).
  const [viewCharts, setViewCharts] = useState<ReportChart[] | null>(null)
  const [vfCve, setVfCve] = useState<'all' | 'has' | 'no'>('all')
  const [vfHost, setVfHost] = useState('')
  const [vfSource, setVfSource] = useState('')
  const [vfSearch, setVfSearch] = useState('')
  const [vfSort, setVfSort] = useState<ReportSortKey>('severity')
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null)
  // Report branding (A7): the on-screen report header shows the same
  // logo + organisation name as the generated PDFs.
  const [branding, setBranding] = useState<ReportBranding | null>(null)
  const [brandingLogoUrl, setBrandingLogoUrl] = useState<string | null>(null)
  // The header for the report being viewed (1.26.0, §2.2): the
  // report's OWN template, not the live branding — a report keeps
  // its look even when its template is later edited. Null means the
  // Default (the live branding above).
  const [viewBranding, setViewBranding] = useState<ReportBranding | null>(null)
  const [viewBrandingLogoUrl, setViewBrandingLogoUrl] = useState<string | null>(null)

  useEffect(() => {
    if (!viewing) {
      setViewBranding(null)
      setViewBrandingLogoUrl(null)
      return
    }
    if (!viewing.template_id) {
      setViewBranding(branding)
      setViewBrandingLogoUrl(brandingLogoUrl)
      return
    }
    let cancelled = false
    getBrandingTemplate(viewing.template_id)
      .then(async (t) => {
        if (cancelled) return
        setViewBranding(t)
        setViewBrandingLogoUrl(t.logo_url ? await getTemplateLogoUrl(t.id) : null)
      })
      .catch(() => {
        if (!cancelled) {
          setViewBranding(branding)
          setViewBrandingLogoUrl(brandingLogoUrl)
        }
      })
    return () => {
      cancelled = true
    }
  }, [viewing, branding, brandingLogoUrl])

  // Tab counts (X-Total-Count via a 1-row fetch; null when the backend
  // does not send the header — the tabs then show without counts).
  // Kept separate from load() so mutations can refresh the counts
  // without flashing the loading skeleton (load(true) is quiet).
  const refreshCounts = useCallback(() => {
    for (const archived of [false, true]) {
      api
        .getPage<ReportItem>(`/reports${buildQuery({ search: listSearch.trim() || undefined, owner: ownerFilter || undefined, archived: archived ? true : undefined, limit: 1 })}`)
        .then(({ total }) => setCounts((prev) => ({ ...prev, [archived ? 'archived' : 'active']: total })))
        .catch(() => undefined)
    }
  }, [listSearch, ownerFilter])

  const load = useCallback(
    (quiet = false) => {
      if (!quiet) setLoading(true)
      return api
        .get(`/reports${buildQuery({ search: listSearch.trim() || undefined, owner: ownerFilter || undefined, archived: tab === 'archived' ? true : undefined })}`)
        .then((d) => setReports(asArray<ReportItem>(d)))
        .catch((e) => setError(getErrorMessage(e)))
        .finally(() => {
          if (!quiet) setLoading(false)
        })
      // Skipped on quiet (polling) refreshes; mutations call
      // refreshCounts() explicitly instead.
      if (!quiet) refreshCounts()
    },
    [tab, refreshCounts, listSearch, ownerFilter],
  )
  useEffect(() => {
    load()
    // 1.21.0: the owner filter's user list (superadmins only).
    if (isSuperadmin) {
      api.get('/users?limit=500').then((d) => setOwnerUsers(asArray<AppUser>(d))).catch(() => undefined)
    }
    getBranding()
      .then(async (b) => {
        setBranding(b)
        if (b.logo_url) setBrandingLogoUrl(await getBrandingLogoUrl())
      })
      .catch(() => undefined)
    // Branding templates (1.26.0): the report form's picker.
    listBrandingTemplates()
      .then((t) => setTemplates(t))
      .catch(() => undefined)
    // Prefill the detail level + sections from the caller's own
    // report preferences (My settings, Alembic 0025) — first load
    // only, so a choice the user already made is never overwritten.
    api
      .get<Record<string, string>>('/my-settings')
      .then((s) => {
        if (s.report_default_tier && ['executive', 'senior', 'junior'].includes(s.report_default_tier)) {
          setTier(s.report_default_tier as 'executive' | 'senior' | 'junior')
        }
        try {
          const preferred = JSON.parse(s.report_default_sections ?? '[]')
          // A caller-chosen type keeps its own defaults (brief §4.6):
          // the settings prefill then applies the tier only.
          if (!callerReportType && Array.isArray(preferred) && preferred.length > 0) {
            setSections(preferred.map(String))
          }
        } catch {
          // Corrupt stored value: keep the type defaults.
        }
        // 1.13.0 (§8): remember the user's dashboard range so the
        // "Use dashboard range" button can copy it into the form.
        const dr = parseRange(s.dashboard_range)
        setDashRange(dr)
        setDashRangeLabel(rangePresetLabel(dr))
      })
      .catch(() => undefined)
    api
      .get('/scans?skip=0&limit=500')
      .then((d) => {
        const list = asArray<Scan>(d)
        list.sort((a, b) => String(b.created_at ?? '').localeCompare(String(a.created_at ?? '')))
        setScans(list)
      })
      .catch(() => setScans([]))
    api
      .get('/devices?skip=0&limit=500')
      .then((d) => {
        const list = asArray<Device>(d)
        list.sort((a, b) => a.ip.localeCompare(b.ip))
        setDevices(list)
      })
      .catch(() => setDevices([]))
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
  }, [load])

  // ARP sources + interfaces for the ARP scope controls (1.16.0).
  // A disabled source is listed greyed-out and excluded unless
  // explicitly picked — the list call itself never 403s for a user
  // who can see the ARP sync page.
  const isArpType = ARP_TYPES.includes(type)
  useEffect(() => {
    if (!isArpType) return
    listArpSources()
      .then((d) => setArpSources(asArray<ArpSource>(d)))
      .catch(() => setArpSources([]))
    api
      .get<{ interfaces: string[] }>('/arp-sources/interfaces')
      .then((d) => setArpInterfaces(Array.isArray(d.interfaces) ? d.interfaces : []))
      .catch(() => setArpInterfaces([]))
  }, [isArpType])

  // Engine run list for the chosen engine (1.10.1). Scan-engines
  // are read from the scans list (already loaded); table engines
  // from their own run list. A disabled engine 403s the list — the
  // picker then shows "no runs", never a crash.
  useEffect(() => {
    if (scope !== 'engine' || !engine) {
      setEngineRuns([])
      return
    }
    if (SCAN_ENGINES.includes(engine)) {
      setEngineRuns(
        scans
          .filter((s) => (s.scan_type || '').toLowerCase() === engine)
          .map((s) => ({ id: s.id, target: targetsText(s), status: s.status, created_at: s.created_at })),
      )
      return
    }
    setEngineRunsLoading(true)
    api
      .get(`/${engine}/runs?skip=0&limit=500`)
      .then((d) => {
        const list = asArray<EngineRun>(d)
        list.sort((a, b) => String(b.created_at ?? '').localeCompare(String(a.created_at ?? '')))
        setEngineRuns(list)
      })
      .catch(() => setEngineRuns([]))
      .finally(() => setEngineRunsLoading(false))
  }, [scope, engine, scans])

  // --- Interactive report detail ---
  const loadViewFindings = useCallback(async (r: ReportItem) => {
    setViewLoading(true)
    setViewError('')
    setViewFindings([])
    setExpandedFindingId(null)
    try {
      let rows: Finding[] = []
      if (r.engine && !r.scan_id) {
        // Engine-scoped report for a table engine: findings are
        // attributed by source == engine (the runners store no
        // per-run id on findings — see backend services/reports.py).
        rows = asArray<Finding>(await api.get(`/findings?source=${r.engine}&skip=0&limit=500`))
        const label = ENGINES.find((e) => e.value === r.engine)?.label ?? r.engine
        setViewScopeNote(
          `Findings from ${label} runs (attributed by engine and host — findings from other ${label} runs against the same host are included).`,
        )
      } else if (r.scan_id) {
        rows = asArray<Finding>(await api.get(`/scans/${r.scan_id}/findings?limit=500`))
        const s = scans.find((x) => String(x.id) === String(r.scan_id))
        setViewScopeNote(
          s
            ? `Findings from scan ${targetsText(s)}${s.created_at ? ` (${new Date(s.created_at).toLocaleDateString()})` : ''}.`
            : `Findings from the scan this report covers (scan ${r.scan_id}).`,
        )
      } else if (r.device_id) {
        rows = asArray<Finding>(await api.get(`/devices/${r.device_id}/findings`))
        const d = devices.find((x) => String(x.id) === String(r.device_id))
        setViewScopeNote(
          d
            ? `Findings for device ${d.ip}${d.hostname ? ` (${d.hostname})` : ''}.`
            : `Findings for the device this report covers.`,
        )
      } else {
        // No scan or device scope: list findings across all inventory.
        // The /findings severity filter is an exact match, so the
        // report's min_severity ("high and above") is applied
        // client-side below, not as a query param.
        rows = asArray<Finding>(await api.get('/findings?skip=0&limit=500'))
        setViewScopeNote(
          'This report is not tied to a single scan or device, so the findings below are the findings in scope across all inventory (up to 500 loaded), filtered to the report’s minimum severity.',
        )
      }
      setViewFindings(rows)
    } catch (e) {
      setViewError(getErrorMessage(e))
    } finally {
      setViewLoading(false)
    }
  }, [scans, devices])

  // Fetch findings whenever a findings report is opened (or the
  // scan/device lists arrive after it — they only feed the scope note).
  useEffect(() => {
    if (viewing && reportHasFindings(viewing)) loadViewFindings(viewing)
  }, [viewing, loadViewFindings])

  // Charts for the report being viewed (1.17.16): every type, not
  // just findings reports. A 403 (ARP dual gate) or any other error
  // leaves the block hidden rather than failing the whole view.
  useEffect(() => {
    if (!viewing) {
      setViewCharts(null)
      return
    }
    let alive = true
    api
      .get<{ charts: ReportChart[] }>(`/reports/${viewing.id}/charts`)
      .then((d) => {
        if (alive) setViewCharts(asArray<ReportChart>(d.charts))
      })
      .catch(() => {
        if (alive) setViewCharts([])
      })
    return () => {
      alive = false
    }
  }, [viewing])

  function openReport(r: ReportItem) {
    setVfSeverity('')
    setVfCve('all')
    setVfHost('')
    setVfSource('')
    setVfSearch('')
    setVfSort('severity')
    setExpandedFindingId(null)
    setViewError('')
    setViewing(r)
  }

  function closeReport() {
    setViewing(null)
    setViewFindings([])
    setViewError('')
    setViewCharts(null)
    setExpandedFindingId(null)
  }

  // Findings in the report's own scope: the report's min_severity
  // ("critical/high/medium and above", or 'all') applied client-side.
  const inScopeFindings = useMemo(() => {
    if (!viewing) return []
    const min = (viewing.min_severity || 'all').toLowerCase()
    if (min === 'all' || !SEVERITY_ORDER.includes(min as (typeof SEVERITY_ORDER)[number])) return viewFindings
    const maxRank = severityRank(min)
    return viewFindings.filter((f) => severityRank(f.severity) <= maxRank)
  }, [viewing, viewFindings])

  const hostOptions = useMemo(
    () => [...new Set(inScopeFindings.map((f) => f.host || '').filter(Boolean))].sort((a, b) => a.localeCompare(b)),
    [inScopeFindings],
  )
  const sourceOptions = useMemo(
    () => [...new Set(inScopeFindings.map(findingSourceKey))].sort(),
    [inScopeFindings],
  )
  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = { total: inScopeFindings.length }
    for (const s of SEVERITY_ORDER) counts[s] = inScopeFindings.filter((f) => (f.severity || '').toLowerCase() === s).length
    counts.withCve = inScopeFindings.filter((f) => findingCves(f).length > 0).length
    return counts
  }, [inScopeFindings])

  // User filters + sort, applied client-side to the loaded findings.
  const filteredFindings = useMemo(() => {
    const q = vfSearch.trim().toLowerCase()
    const rows = inScopeFindings.filter((f) => {
      if (vfSeverity && (f.severity || '').toLowerCase() !== vfSeverity) return false
      if (vfCve === 'has' && findingCves(f).length === 0) return false
      if (vfCve === 'no' && findingCves(f).length > 0) return false
      if (vfHost && (f.host || '') !== vfHost) return false
      if (vfSource && findingSourceKey(f) !== vfSource) return false
      if (q) {
        const hay = `${f.name || ''} ${f.template_id || ''} ${findingCves(f).join(' ')}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      return true
    })
    return sortReportFindings(rows, vfSort)
  }, [inScopeFindings, vfSeverity, vfCve, vfHost, vfSource, vfSearch, vfSort])

  const viewFiltersActive = vfSeverity !== '' || vfCve !== 'all' || vfHost !== '' || vfSource !== '' || vfSearch.trim() !== ''

  function clearViewFilters() {
    setVfSeverity('')
    setVfCve('all')
    setVfHost('')
    setVfSource('')
    setVfSearch('')
  }

  // Reports are built by the Celery worker, so a fresh report is
  // briefly "generating". While any row is generating, refresh the list
  // every 5 s, for at most 2 minutes, then stop polling.
  const anyGenerating = reports.some((r) => r.status.toLowerCase() === 'generating')
  useEffect(() => {
    if (!anyGenerating) {
      setPolling(false)
      return
    }
    setPolling(true)
    pollCountRef.current = 0
    let inFlight = false
    const id = window.setInterval(() => {
      // 1.35.3 guards: hidden tabs don't burn the 24-tick budget,
      // and a slow list fetch never stacks.
      if (document.hidden || inFlight) return
      pollCountRef.current += 1
      if (pollCountRef.current >= 24) {
        window.clearInterval(id)
        setPolling(false)
        return
      }
      inFlight = true
      void Promise.resolve(load(true)).finally(() => { inFlight = false })
    }, 5000)
    return () => {
      window.clearInterval(id)
      setPolling(false)
    }
  }, [anyGenerating, load])

  // A scan report is always about one scan; a port-changes report is
  // about a date range by default, and so are the ARP change/conflict
  // reports and the syslog report (last 7 days). Changing type resets
  // the scope and the section selection to that type's sensible defaults.
  function changeType(next: ReportType) {
    setType(next)
    setSections(SECTIONS_BY_TYPE[next])
    setFormError('')
    if (next === 'scan') setScope('scan')
    else if (next === 'port-changes') setScope('date')
    else if (next === 'arp-changes' || next === 'arp-conflicts' || next === 'syslog') {
      setScope('date')
      const range = last7Days()
      setDateFrom(range.from)
      setDateTo(range.to)
    } else setScope('all')
    if (ARP_TYPES.includes(next)) {
      setArpGroupBy(ARP_GROUP_DEFAULT[next] ?? '')
      setArpSortBy(ARP_SORT_DEFAULT[next] ?? '')
      setArpSourceIds([])
      setArpInterface('')
      setArpNoMacOnly(false)
      setArpUnknownVendorOnly(false)
    }
  }

  // Scan reports are always scoped to one scan — there is no "all" for them.
  // An engine scope is the one exception: a scan-type report may cover
  // one engine run instead (e.g. a masscan run's ports + findings).
  const effectiveScope: Scope = type === 'scan' && scope !== 'engine' ? 'scan' : scope
  // Scope options on offer: a scan-type report offers only scan/engine;
  // an ARP or syslog report never offers engine scope (the backend 400s it).
  const scopeOptions =
    type === 'scan'
      ? SCOPES.filter((s) => s.value === 'scan' || s.value === 'engine')
      : isArpType || type === 'syslog'
        ? SCOPES.filter((s) => s.value !== 'engine')
        : SCOPES
  const showSeverity = type === 'vulnerability' || type === 'executive' || type === 'scan'
  const relevantSections = ALL_SECTIONS.filter((s) => SECTIONS_BY_TYPE[type].includes(s.key))

  function toggleSection(key: string) {
    setSections((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]))
  }

  function autoTitle(): string {
    const date = new Date().toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
    return `${TYPE_LABELS[type]} — ${TIER_SHORT[tier]} — ${date}`
  }

  function validate(): string | null {
    if (effectiveScope === 'scan' && !scanId) return 'Pick the scan this report should cover.'
    if (effectiveScope === 'device' && !deviceId) return 'Pick the device this report should cover.'
    if (effectiveScope === 'engine') {
      if (!engine) return 'Pick the engine this report should cover.'
      if (!engineRunId) return 'Pick the engine run this report should cover.'
    }
    if (effectiveScope === 'date') {
      if (!dateFrom || !dateTo) return 'Pick both a start and an end date for the date range.'
      if (dateTo < dateFrom) return 'The end date is before the start date — pick an end date on or after the start date.'
    }
    if (sections.length === 0) return 'Tick at least one section to include in the report.'
    return null
  }

  async function generate(e: FormEvent) {
    e.preventDefault()
    const problem = validate()
    if (problem) {
      setFormError(problem)
      push('error', problem)
      return
    }
    setFormError('')
    setBusy(true)
    try {
      // Payload per the reworked reports API (ReportIn): report_type,
      // format ('pdf'|'csv'), tier, scan_id / device_id / date range,
      // sections, min_severity. Fields that do not apply are omitted,
      // never sent as null. min_severity 'all' means no filter, so it
      // is omitted too. Unknown fields are ignored by the old backend
      // (Pydantic v2 default), so this also works before the backend
      // rework lands — the new fields simply take effect once it does.
      const payload: Record<string, unknown> = {
        title: title.trim() || autoTitle(),
        report_type: type,
        format,
        tier,
        sections,
      }
      if (effectiveScope === 'scan') payload.scan_id = scanId
      if (effectiveScope === 'device') payload.device_id = deviceId
      if (effectiveScope === 'engine') {
        payload.scope = 'engine'
        payload.engine = engine
        payload.engine_run_id = engineRunId
      }
      if (effectiveScope === 'date') {
        payload.date_from = dateFrom
        payload.date_to = dateTo
      }
      // A10: class/tag scope for inventory-wide reports (ignored for
      // scan/device/date scopes — those already narrow the report).
      if (effectiveScope === 'all') {
        if (reportClass) payload.asset_class = reportClass
        if (reportTag) payload.tag = reportTag
      }
      // ARP scope (1.16.0): only sent for ARP types. An empty source
      // list means "all enabled sources" and is omitted.
      if (isArpType) {
        if (arpSourceIds.length > 0) payload.arp_source_ids = arpSourceIds
        if (arpInterface) payload.arp_interface = arpInterface
        payload.arp_stale_days = arpStaleDays
        if (type === 'arp-inventory') {
          if (arpNoMacOnly) payload.arp_no_mac_only = true
          if (arpUnknownVendorOnly) payload.arp_unknown_vendor_only = true
        }
        if (arpGroupBy) payload.arp_group_by = arpGroupBy
        if (arpSortBy) payload.arp_sort_by = arpSortBy
      }
      if (showSeverity && minSeverity !== 'all') payload.min_severity = minSeverity
      // Branding template (1.26.0): the choice is recorded on the
      // report (Report.template_id + the sidecar), so the report
      // keeps this look. "" is the Default — omitted, never sent.
      if (templateId) payload.template_id = templateId
      await api.post('/reports', payload)
      push('success', 'Report generation started — it will appear below once ready.')
      setTitle('')
      load(true)
      refreshCounts()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  async function download(r: ReportItem, fmt: (typeof FORMATS)[number]) {
    const key = `${String(r.id)}:${fmt}`
    setDownloading(key)
    try {
      const { blob, filename } = await api.download(`/reports/${r.id}/download?format=${fmt}`)
      saveBlob(blob, filename)
      push('success', `Downloaded ${filename}`)
    } catch (err) {
      // api.download throws the raw response body, which for a FastAPI
      // error is JSON like {"detail": "..."} — pull the readable detail
      // out instead of showing the raw JSON.
      const raw = getErrorMessage(err)
      let message = raw
      try {
        const parsed = JSON.parse(raw) as { detail?: unknown }
        if (typeof parsed.detail === 'string' && parsed.detail) message = parsed.detail
      } catch {
        // Not JSON — the raw text is already the message.
      }
      push('error', message)
    } finally {
      setDownloading(null)
    }
  }

  async function archiveOne(r: ReportItem) {
    try {
      if (tab === 'archived') {
        await api.restoreReport(r.id)
        push('success', `Report “${r.title}” restored`)
      } else {
        await api.archiveReport(r.id)
        push('success', 'Report archived')
      }
      setSelectedIds((prev) => {
        const next = new Set(prev)
        next.delete(String(r.id))
        return next
      })
      load(true)
      refreshCounts()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function removeOne() {
    if (!deleting) return
    try {
      await api.deleteReport(deleting.id)
      push('success', 'Report deleted')
      setDeleting(null)
      load(true)
      refreshCounts()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  function toggleSelect(id: string) {
    setAllMatchingSelected(false)
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function toggleSelectPage() {
    setAllMatchingSelected(false)
    setSelectedIds((prev) => {
      const pageIds = reports.map((r) => String(r.id))
      const allSelected = pageIds.length > 0 && pageIds.every((id) => prev.has(id))
      if (allSelected) {
        const next = new Set(prev)
        pageIds.forEach((id) => next.delete(id))
        return next
      }
      return new Set([...prev, ...pageIds])
    })
  }

  /** Select every report on the current tab, across pages (up to
   *  BULK_MAX — more than that, the user purges by age instead). */
  async function selectAllMatching() {
    if (selectAllBusy) return
    setSelectAllBusy(true)
    try {
      const { items, total, truncated } = await fetchAllMatching<ReportItem>('/reports', {
        archived: tab === 'archived' ? true : undefined,
      })
      if (truncated || total > BULK_MAX) {
        push('error', `${total} reports match — bulk actions cover at most ${BULK_MAX} at a time; use purge by age for larger sets`)
        return
      }
      if (items.length === 0) {
        push('error', 'No reports match the current filters')
        return
      }
      setSelectedIds(new Set(items.map((r) => String(r.id))))
      setAllMatchingSelected(true)
      push('success', `Selected all ${items.length} matching report${items.length === 1 ? '' : 's'}`)
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setSelectAllBusy(false)
    }
  }

  async function bulkArchive() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      // No bulk-restore endpoint exists in the contract, so the bulk bar
      // only offers Archive on the Active tab; archived rows are
      // restored one at a time from their row button.
      const res = await api.bulkArchiveReports(ids)
      const done = res.archived ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Archived ${done} report${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setAllMatchingSelected(false)
      load(true)
      refreshCounts()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBulkBusy(false)
    }
  }

  async function bulkDelete() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      // Sends confirmation="DELETE" with the call (server-side gate);
      // the dialog already made the user type DELETE.
      const res = await bulkDeleteByIds('reports', ids)
      const done = res.deleted ?? ids.length
      const skipped = skippedCount(res)
      push('success', `Deleted ${done} report${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setAllMatchingSelected(false)
      setBulkDeleting(false)
      load(true)
      refreshCounts()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBulkBusy(false)
    }
  }

  /** Purge description in words (the dialog states exactly what goes). */
  function purgeDescription(): string {
    const age = purgeAge.trim() ? Number(purgeAge) : null
    const what = age !== null && Number.isFinite(age) ? `reports older than ${age} days` : 'ALL reports'
    const archivedPart = purgeArchivedOnly ? ' (archived only)' : ''
    return `Deletes ${what}${archivedPart}. This is permanent and cannot be undone.`
  }

  /** Purging everything (no filters) needs a typed PURGE confirmation. */
  function purgeNeedsTyping(): boolean {
    return !purgeAge.trim() && !purgeArchivedOnly
  }

  async function runPurge() {
    const age = purgeAge.trim() ? Number(purgeAge) : undefined
    if (age !== undefined && (!Number.isFinite(age) || age < 0)) {
      push('error', 'Age must be a number of days (0 or more)')
      return
    }
    try {
      const res = await api.purgeReports({
        older_than_days: age,
        archived_only: purgeArchivedOnly || undefined,
      })
      push('success', `Purged ${res.deleted} report${res.deleted === 1 ? '' : 's'}`)
      setPurgeOpen(false)
      load(true)
      refreshCounts()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  const reportIds = reports.map((r) => String(r.id))
  const allPageSelected = reportIds.length > 0 && reportIds.every((id) => selectedIds.has(id))
  const tabLabel = (t: 'active' | 'archived', label: string) => {
    const n = counts[t]
    return n === null ? label : `${label} (${n})`
  }

  function scopeSummary(r: ReportItem): string {
    if (r.engine) {
      const label = ENGINES.find((e) => e.value === r.engine)?.label ?? r.engine
      return `${label} run`
    }
    if (r.scan_id) {
      const s = scans.find((x) => String(x.id) === String(r.scan_id))
      return s ? `Scan: ${targetsText(s)}` : 'One scan'
    }
    if (r.device_id) {
      const d = devices.find((x) => String(x.id) === String(r.device_id))
      return d ? `Device: ${d.ip}${d.hostname ? ` (${d.hostname})` : ''}` : 'One device'
    }
    if (r.date_from || r.date_to) return `${shortDate(r.date_from) || '…'} → ${shortDate(r.date_to) || '…'}`.trim()
    return 'All inventory'
  }

  const typeDesc = REPORT_TYPES.find((t) => t.value === type)?.desc ?? ''
  const tierDesc = TIERS.find((t) => t.value === tier)?.desc ?? ''

  return (
    <div>
      <PageHeader
        title="Reports"
        sub="Generate and download network reports"
        actions={<><HelpGuideLink guideId="reports" />{
          <>
            <Link
              to="/reports/branding"
              className="rounded-lg bg-slate-200 px-3 py-2 text-sm font-medium text-slate-900 hover:bg-slate-300 dark:bg-slate-700 dark:text-slate-100 dark:hover:bg-slate-600"
            >
              Report branding
            </Link>
            <a
              href="/reports/scheduled"
              className="rounded-lg bg-teal-600 px-3 py-2 text-sm font-medium text-white hover:bg-teal-700"
            >
              Scheduled reports
            </a>
          </>
        }</>}
      />
      {viewing && (
        <Card className="mb-4 p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              {/* Branded on-screen report header (A7; 1.26.0: the
                  report's OWN template, not the live branding — a
                  report keeps its look even when its template is
                  later edited). */}
              {(viewBranding ?? branding) && (
                <div className="mb-2 flex items-center gap-2">
                  {(viewBrandingLogoUrl ?? brandingLogoUrl) && (
                    <img src={(viewBrandingLogoUrl ?? brandingLogoUrl) as string} alt="Report logo"
                      className="max-h-8 max-w-[120px] rounded bg-white p-0.5" />
                  )}
                  <span className="text-sm font-semibold" style={{ color: (viewBranding ?? branding)!.accent_color }}>
                    {(viewBranding ?? branding)!.org_name}
                  </span>
                  {(viewBranding ?? branding)!.header_text && (
                    <span className="text-xs text-slate-500 dark:text-slate-400">{(viewBranding ?? branding)!.header_text}</span>
                  )}
                </div>
              )}
              <h2 className="text-lg font-semibold">{viewing.title}</h2>
              <p className="mt-1 flex flex-wrap items-center gap-2 text-sm text-slate-500 dark:text-slate-400">
                <span>{TYPE_LABELS[viewing.report_type] ?? viewing.report_type}</span>
                {viewing.tier && <span>· {TIER_SHORT[viewing.tier] ?? viewing.tier} detail</span>}
                <span>· {scopeSummary(viewing)}</span>
                <span>· {formatDateTime(viewing.created_at)}</span>
                <Badge color={statusColor(viewing.status)}>{viewing.status}</Badge>
              </p>
              {viewing.sections && viewing.sections.length > 0 && (
                <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                  Sections: {viewing.sections.join(', ')}
                  {viewing.min_severity && viewing.min_severity !== 'all' ? ` · findings at ${viewing.min_severity} and above` : ''}
                </p>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              {FORMATS.map((f) => {
                const key = `${String(viewing.id)}:${f}`
                return (
                  <Button
                    key={f}
                    variant="secondary"
                    disabled={viewing.status.toLowerCase() === 'generating' || downloading === key}
                    onClick={() => download(viewing, f)}
                  >
                    {downloading === key ? '…' : `Download ${f.toUpperCase()}`}
                  </Button>
                )
              })}
              <Button variant="secondary" onClick={closeReport}>
                Close
              </Button>
            </div>
          </div>

          {/* Charts for this report (1.17.16): the same datasets the
              PDF draws, rendered on screen above the findings table
              (finding reports) or above the summary (other types). */}
          {viewCharts && viewCharts.length > 0 && (
            <div className="mt-4">
              <h3 className="mb-2 text-sm font-semibold">Charts</h3>
              <div className="grid gap-4 md:grid-cols-2">
                {viewCharts.map((c) => (
                  <ReportChartView key={c.key} chart={c} />
                ))}
              </div>
            </div>
          )}

          {!reportHasFindings(viewing) ? (
            <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
              <p>
                This {TYPE_LABELS[viewing.report_type] ?? viewing.report_type.toLowerCase()} report has no vulnerability
                section, so there are no findings to show on screen. Download the PDF or CSV above for the full report.
              </p>
            </div>
          ) : (
            <div className="mt-4">
              <p className="text-sm text-slate-600 dark:text-slate-300">{viewScopeNote}</p>

              {/* Severity totals for the findings in this report's scope.
                  Clicking a chip filters the list below to that severity. */}
              <div className="mt-3 flex flex-wrap gap-2" aria-label="Findings by severity">
                <button
                  type="button"
                  onClick={() => setVfSeverity('')}
                  aria-pressed={vfSeverity === ''}
                  className={`rounded-full border px-3 py-1.5 text-xs font-medium ${vfSeverity === '' ? 'border-teal-600 bg-teal-600 text-white' : 'border-slate-300 bg-white text-slate-700 hover:border-teal-500 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200'}`}
                >
                  All · {severityCounts.total}
                </button>
                {SEVERITY_ORDER.map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setVfSeverity(vfSeverity === s ? '' : s)}
                    aria-pressed={vfSeverity === s}
                    className={`rounded-full border px-3 py-1.5 text-xs font-medium ${vfSeverity === s ? 'border-teal-600 bg-teal-600 text-white' : 'border-slate-300 bg-white text-slate-700 hover:border-teal-500 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200'}`}
                  >
                    {s[0].toUpperCase() + s.slice(1)} · {severityCounts[s] ?? 0}
                  </button>
                ))}
                <span className="self-center text-xs text-slate-500 dark:text-slate-400">
                  {severityCounts.withCve ?? 0} with a CVE
                </span>
              </div>

              <div className="mt-3 flex flex-wrap gap-2">
                <input
                  aria-label="Search findings in this report"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                  placeholder="Search name, template or CVE…"
                  value={vfSearch}
                  onChange={(e) => setVfSearch(e.target.value)}
                />
                <select
                  aria-label="Filter by severity"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                  value={vfSeverity}
                  onChange={(e) => setVfSeverity(e.target.value)}
                >
                  <option value="">All severities</option>
                  {SEVERITY_ORDER.map((s) => (
                    <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>
                  ))}
                </select>
                <select
                  aria-label="Filter by CVE"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                  value={vfCve}
                  onChange={(e) => setVfCve(e.target.value as 'all' | 'has' | 'no')}
                >
                  <option value="all">With or without CVE</option>
                  <option value="has">Has a CVE</option>
                  <option value="no">No CVE</option>
                </select>
                <select
                  aria-label="Filter by host"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                  value={vfHost}
                  onChange={(e) => setVfHost(e.target.value)}
                >
                  <option value="">All hosts</option>
                  {hostOptions.map((h) => (
                    <option key={h} value={h}>{h}</option>
                  ))}
                </select>
                <select
                  aria-label="Filter by source"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                  value={vfSource}
                  onChange={(e) => setVfSource(e.target.value)}
                >
                  <option value="">All sources</option>
                  {sourceOptions.map((s) => (
                    <option key={s} value={s}>{sourceLabelFor(s)}</option>
                  ))}
                </select>
                <select
                  aria-label="Sort findings"
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                  value={vfSort}
                  onChange={(e) => setVfSort(e.target.value as ReportSortKey)}
                >
                  {REPORT_SORTS.map((o) => (
                    <option key={o.value} value={o.value}>{o.label}</option>
                  ))}
                </select>
                {viewFiltersActive && (
                  <Button variant="secondary" onClick={clearViewFilters}>
                    Clear filters
                  </Button>
                )}
              </div>

              {viewLoading ? (
                <div className="mt-4"><Skeleton className="h-64" /></div>
              ) : viewError ? (
                <div className="mt-4"><ErrorBox message={viewError} onRetry={() => loadViewFindings(viewing)} /></div>
              ) : inScopeFindings.length === 0 ? (
                <EmptyState
                  title="No vulnerability findings in scope"
                  sub="This report covers no vulnerability findings — either the scan found none, or none meet the report's minimum severity."
                />
              ) : filteredFindings.length === 0 ? (
                <EmptyState
                  title="No findings match the current filters"
                  sub="Try widening the severity, CVE, host or source filter, or clearing the search."
                  action={
                    <Button variant="secondary" onClick={clearViewFilters}>
                      Clear filters
                    </Button>
                  }
                />
              ) : (
                <div className="mt-4 overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                        <th className="px-4 py-3">Severity</th>
                        <th className="px-4 py-3">CVSS</th>
                        <th className="px-4 py-3">Finding</th>
                        <th className="px-4 py-3">CVE</th>
                        <th className="px-4 py-3">Host</th>
                        <th className="px-4 py-3">Port</th>
                        <th className="px-4 py-3">Source</th>
                        <th className="px-4 py-3">Matched</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredFindings.map((f) => {
                        const expanded = expandedFindingId === String(f.id)
                        const cves = findingCves(f)
                        const cvss = findingCvssScore(f)
                        const firstCveUrl = cves.length > 0 ? nvdUrl(cves[0]) : null
                        return (
                          <Fragment key={String(f.id)}>
                            <tr
                              onClick={() => setExpandedFindingId(expanded ? null : String(f.id))}
                              aria-expanded={expanded}
                              className="cursor-pointer border-b border-slate-100 hover:bg-teal-50 dark:border-slate-800 dark:hover:bg-teal-950"
                            >
                              <td className="px-4 py-3"><SeverityBadge severity={f.severity} /></td>
                              <td className="px-4 py-3 tabular-nums">
                                {cvss !== null ? (
                                  <span className="font-medium">{cvss.toFixed(1)}</span>
                                ) : (
                                  <span className="text-xs text-slate-500" title="No CVE — tool severity only">No CVE</span>
                                )}
                              </td>
                              <td className="px-4 py-3 font-medium">{f.name}</td>
                              <td className="px-4 py-3 font-mono text-xs">
                                {cves.length === 0 ? (
                                  '—'
                                ) : firstCveUrl ? (
                                  <span onClick={(e) => e.stopPropagation()}>
                                    <a href={firstCveUrl} target="_blank" rel="noreferrer" className="text-teal-600 hover:underline">
                                      {cves[0].trim().toUpperCase()}
                                    </a>
                                    {cves.length > 1 && <span className="text-slate-500"> +{cves.length - 1} more</span>}
                                  </span>
                                ) : (
                                  cves[0]
                                )}
                              </td>
                              <td className="px-4 py-3 font-mono text-xs" onClick={(e) => e.stopPropagation()}>
                                {f.device_id ? (
                                  <Link to={`/devices/${f.device_id}`} className="hover:text-teal-600 hover:underline">
                                    {f.host || '—'}
                                  </Link>
                                ) : (
                                  f.host || '—'
                                )}
                              </td>
                              <td className="px-4 py-3 font-mono text-xs">{f.port ? `${f.port}${f.protocol ? `/${f.protocol}` : ''}` : '—'}</td>
                              <td className="px-4 py-3"><SourceBadge source={findingSource(f)} /></td>
                              <td className="px-4 py-3 text-xs text-slate-500">{formatDateTime(f.matched_at || f.created_at)}</td>
                            </tr>
                            {expanded && (
                              <tr className="border-b border-slate-100 bg-slate-50 dark:border-slate-800 dark:bg-slate-800/50">
                                <td colSpan={8} className="px-4 py-4">
                                  <FindingDetail finding={f} />
                                </td>
                              </tr>
                            )}
                          </Fragment>
                        )
                      })}
                    </tbody>
                  </table>
                  <p className="px-4 py-3 text-xs text-slate-500 dark:text-slate-400">
                    Showing {filteredFindings.length} of {inScopeFindings.length} finding{inScopeFindings.length === 1 ? '' : 's'} in
                    this report&apos;s scope (up to 500 loaded). Click a row for full detail. Filters and sort apply to the
                    loaded findings.
                    {viewing.scan_id ? (
                      <>
                        {' '}
                        <Link to={`/vulnerabilities?scan_id=${viewing.scan_id}`} className="font-medium text-teal-600 hover:underline">
                          Open the full list in Vulnerabilities
                        </Link>
                      </>
                    ) : viewing.device_id ? (
                      <>
                        {' '}
                        <Link to={`/vulnerabilities?device_id=${viewing.device_id}`} className="font-medium text-teal-600 hover:underline">
                          Open the full list in Vulnerabilities
                        </Link>
                      </>
                    ) : (
                      <>
                        {' '}
                        <Link to="/vulnerabilities" className="font-medium text-teal-600 hover:underline">
                          Open the full list in Vulnerabilities
                        </Link>
                      </>
                    )}
                  </p>
                </div>
              )}
            </div>
          )}
        </Card>
      )}
      <div className="grid gap-4 lg:grid-cols-3 [&>*]:min-w-0">
        <Card className="p-6">
          <h2 className="mb-4 text-base font-semibold">Generate report</h2>
          {!canGenerate && (
            <div className="mb-4">
              <PermissionNote permission="reports.generate" action="generating reports" />
            </div>
          )}
          <form onSubmit={generate}>
            <fieldset disabled={!canGenerate} className="border-0 p-0">
            <Field label="Report title (optional)" htmlFor="rep-title" hint="Left blank, a title is made from the type, detail level and today's date.">
              <input id="rep-title" className={inputCls} value={title} onChange={(e) => setTitle(e.target.value)} placeholder={autoTitle()} />
            </Field>

            <Field label="Report type" htmlFor="rep-type">
              <select id="rep-type" className={inputCls} value={type} onChange={(e) => changeType(e.target.value as ReportType)}>
                {REPORT_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{typeDesc}</p>
            </Field>

            <Field label="Detail level" htmlFor="rep-tier">
              <select id="rep-tier" className={inputCls} value={tier} onChange={(e) => setTier(e.target.value as 'executive' | 'senior' | 'junior')}>
                {TIERS.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{tierDesc}</p>
            </Field>

            <Field label="Scope" htmlFor="rep-scope">
              <select id="rep-scope" className={inputCls} value={scope} onChange={(e) => setScope(e.target.value as Scope)}>
                {scopeOptions.map((s) => (
                  <option key={s.value} value={s.value}>{s.label}</option>
                ))}
              </select>
            </Field>

            {isArpType && (
              <>
                <Field label="ARP sources" htmlFor="rep-arp-sources" hint="Leave all unticked for every enabled source. A disabled source is only included when you tick it.">
                  <div className="flex flex-col gap-1.5">
                    {arpSources.length === 0 ? (
                      <p className="text-sm text-slate-500 dark:text-slate-400">
                        No ARP sources yet — add one in System settings → ARP sources.
                      </p>
                    ) : (
                      arpSources.map((s) => {
                        const checked = arpSourceIds.includes(String(s.id))
                        return (
                          <label key={String(s.id)} className="flex items-center gap-2 text-sm">
                            <input
                              type="checkbox"
                              className="h-4 w-4 accent-teal-600"
                              checked={checked}
                              onChange={(e) =>
                                setArpSourceIds((prev) =>
                                  e.target.checked
                                    ? [...prev, String(s.id)]
                                    : prev.filter((id) => id !== String(s.id)),
                                )
                              }
                            />
                            <span className={s.enabled ? '' : 'text-slate-400 dark:text-slate-500'}>
                              {s.name}
                              {!s.enabled ? ' (disabled)' : ''}
                            </span>
                          </label>
                        )
                      })
                    )}
                  </div>
                </Field>
                <Field label="Interface / VLAN (optional)" htmlFor="rep-arp-interface" hint="Only entries from this interface.">
                  <select id="rep-arp-interface" className={inputCls} value={arpInterface} onChange={(e) => setArpInterface(e.target.value)}>
                    <option value="">All interfaces</option>
                    {arpInterfaces.map((i) => (
                      <option key={i} value={i}>{i}</option>
                    ))}
                  </select>
                </Field>
                <Field label="Stale after (days)" htmlFor="rep-arp-stale" hint="An entry counts as stale when it has not been seen for this long.">
                  <input
                    id="rep-arp-stale"
                    type="number"
                    min={1}
                    max={365}
                    className={inputCls}
                    value={arpStaleDays}
                    onChange={(e) => setArpStaleDays(Math.max(1, Math.min(365, Number(e.target.value) || 7)))}
                  />
                </Field>
                {type === 'arp-inventory' && (
                  <div className="mb-4 flex flex-col gap-1.5">
                    <label className="flex items-center gap-2 text-sm">
                      <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={arpNoMacOnly} onChange={(e) => setArpNoMacOnly(e.target.checked)} />
                      Devices without a MAC only
                    </label>
                    <label className="flex items-center gap-2 text-sm">
                      <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={arpUnknownVendorOnly} onChange={(e) => setArpUnknownVendorOnly(e.target.checked)} />
                      Unknown vendor only
                    </label>
                  </div>
                )}
                {ARP_GROUP_OPTIONS[type].length > 0 && (
                  <Field label="Group by" htmlFor="rep-arp-group">
                    <select id="rep-arp-group" className={inputCls} value={arpGroupBy} onChange={(e) => setArpGroupBy(e.target.value)}>
                      {ARP_GROUP_OPTIONS[type].map((o) => (
                        <option key={o.value} value={o.value}>{o.label}</option>
                      ))}
                    </select>
                  </Field>
                )}
                <Field label="Sort by" htmlFor="rep-arp-sort">
                  <select id="rep-arp-sort" className={inputCls} value={arpSortBy} onChange={(e) => setArpSortBy(e.target.value)}>
                    {ARP_SORT_OPTIONS[type].map((o) => (
                      <option key={o.value} value={o.value}>{o.label}</option>
                    ))}
                  </select>
                </Field>
              </>
            )}

            {effectiveScope === 'engine' && (
              <>
                <Field label="Engine" htmlFor="rep-engine">
                  <select
                    id="rep-engine"
                    className={inputCls}
                    value={engine}
                    onChange={(e) => {
                      setEngine(e.target.value)
                      setEngineRunId('')
                    }}
                  >
                    <option value="">Choose an engine…</option>
                    {ENGINES.map((en) => (
                      <option key={en.value} value={en.value}>{en.label}</option>
                    ))}
                  </select>
                </Field>
                {engine && (
                  <Field
                    label="Engine run"
                    htmlFor="rep-engine-run"
                    hint={
                      engineRunsLoading
                        ? 'Loading runs…'
                        : engineRuns.length === 0
                          ? 'No runs found yet — run this engine first (or enable it in Settings).'
                          : undefined
                    }
                  >
                    <select id="rep-engine-run" className={inputCls} value={engineRunId} onChange={(e) => setEngineRunId(e.target.value)}>
                      <option value="">Choose a run…</option>
                      {engineRuns.map((run) => (
                        <option key={String(run.id)} value={String(run.id)}>
                          {run.target}
                          {run.created_at ? ` — ${new Date(run.created_at).toLocaleDateString()}` : ''} ({run.status}
                          {run.results_count !== null && run.results_count !== undefined ? `, ${run.results_count} results` : ''})
                        </option>
                      ))}
                    </select>
                  </Field>
                )}
              </>
            )}

            {effectiveScope === 'scan' && (
              <Field label="Scan" htmlFor="rep-scan" hint={scans.length === 0 ? 'No scans found yet — run a scan first.' : undefined}>
                <select id="rep-scan" className={inputCls} value={scanId} onChange={(e) => setScanId(e.target.value)}>
                  <option value="">Choose a scan…</option>
                  {scans.map((s) => (
                    <option key={String(s.id)} value={String(s.id)}>{scanLabel(s)}</option>
                  ))}
                </select>
              </Field>
            )}

            {effectiveScope === 'device' && (
              <Field label="Device" htmlFor="rep-device" hint={devices.length === 0 ? 'No devices found yet — run a scan first.' : undefined}>
                <select id="rep-device" className={inputCls} value={deviceId} onChange={(e) => setDeviceId(e.target.value)}>
                  <option value="">Choose a device…</option>
                  {devices.map((d) => (
                    <option key={String(d.id)} value={String(d.id)}>{d.ip}{d.hostname ? ` — ${d.hostname}` : ''}</option>
                  ))}
                </select>
              </Field>
            )}

            {effectiveScope === 'all' && type !== 'scan' && (
              <>
                <Field label="Asset class (optional)" htmlFor="rep-class" hint="Limit this report to devices in one class.">
                  <select id="rep-class" className={inputCls} value={reportClass} onChange={(e) => setReportClass(e.target.value)}>
                    <option value="">All classes</option>
                    {assetClasses.map((c) => (
                      <option key={c.id} value={c.name}>{c.name}</option>
                    ))}
                  </select>
                </Field>
                <Field label="Tag (optional)" htmlFor="rep-tag" hint="Limit this report to devices carrying one tag.">
                  <select id="rep-tag" className={inputCls} value={reportTag} onChange={(e) => setReportTag(e.target.value)}>
                    <option value="">All tags</option>
                    {allTags.map((t) => (
                      <option key={t.id} value={t.name}>{t.name} ({t.device_count})</option>
                    ))}
                  </select>
                </Field>
              </>
            )}

            {effectiveScope === 'date' && (
              <div className="grid grid-cols-2 gap-3">
                <Field label="From" htmlFor="rep-date-from">
                  <input id="rep-date-from" type="date" className={inputCls} value={dateFrom} onChange={(e) => setDateFrom(e.target.value)} />
                </Field>
                <Field label="To" htmlFor="rep-date-to">
                  <input id="rep-date-to" type="date" className={inputCls} value={dateTo} onChange={(e) => setDateTo(e.target.value)} />
                </Field>
                <div className="col-span-2 -mt-2">
                  <Button
                    variant="secondary"
                    type="button"
                    disabled={!dashRange}
                    title={dashRange ? `Copy your dashboard range (${dashRangeLabel}) into these date fields` : 'Your dashboard range could not be loaded'}
                    onClick={() => {
                      if (!dashRange) return
                      const { from, to } = effectiveRange(dashRange)
                      setDateFrom(isoToLocalDate(from))
                      setDateTo(isoToLocalDate(to))
                      push('success', `Dashboard range (${dashRangeLabel}) copied — you can still change the dates.`)
                    }}
                  >
                    Use dashboard range{dashRangeLabel ? ` (${dashRangeLabel})` : ''}
                  </Button>
                </div>
              </div>
            )}

            {showSeverity && (
              <Field label="Severity filter" htmlFor="rep-severity" hint="Only findings at or above this severity are included.">
                <select id="rep-severity" className={inputCls} value={minSeverity} onChange={(e) => setMinSeverity(e.target.value as 'critical' | 'high' | 'medium' | 'all')}>
                  {SEVERITIES.map((s) => (
                    <option key={s.value} value={s.value}>{s.label}</option>
                  ))}
                </select>
              </Field>
            )}

            <div className="mb-4">
              <span className="mb-2 block text-sm font-medium text-slate-700 dark:text-slate-300">Sections to include</span>
              <div className="flex flex-wrap gap-2">
                {relevantSections.map((s) => {
                  const checked = sections.includes(s.key)
                  return (
                    <button
                      key={s.key}
                      type="button"
                      aria-pressed={checked}
                      onClick={() => toggleSection(s.key)}
                      className={`rounded-full border px-3 py-1.5 text-xs font-medium transition-colors ${
                        checked
                          ? 'border-teal-600 bg-teal-600 text-white'
                          : 'border-slate-300 bg-white text-slate-700 hover:border-teal-500 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200'
                      }`}
                    >
                      {s.label}
                    </button>
                  )
                })}
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Only sections that make sense for this report type are offered.</p>
              {tier === 'executive' && (
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  At the leadership detail level, detail sections are left out — the report is counts and plain words only. Only up to
                  two charts are included, and a chart the leadership level does not allow is left out even if you tick it.
                </p>
              )}
            </div>

            <Field label="Format" htmlFor="rep-format">
              <select id="rep-format" className={inputCls} value={format} onChange={(e) => setFormat(e.target.value as (typeof FORMATS)[number])}>
                {FORMATS.map((f) => (
                  <option key={f} value={f}>{f.toUpperCase()}</option>
                ))}
              </select>
            </Field>

            <Field label="Branding template" htmlFor="rep-template">
              <div className="flex items-center gap-2">
                <select id="rep-template" className={inputCls} value={templateId} onChange={(e) => setTemplateId(e.target.value)}>
                  <option value="">Default</option>
                  {templates
                    .filter((t) => !t.is_default)
                    .map((t) => (
                      <option key={t.id} value={t.id}>
                        {t.name}
                      </option>
                    ))}
                </select>
                {templates.find((t) => (templateId ? t.id === templateId : t.is_default)) && (
                  <span
                    className="h-4 w-4 shrink-0 rounded-full border border-slate-300 dark:border-slate-600"
                    style={{
                      backgroundColor: templates.find((t) => (templateId ? t.id === templateId : t.is_default))!.accent_color,
                    }}
                    title={`Accent colour ${templates.find((t) => (templateId ? t.id === templateId : t.is_default))!.accent_color}`}
                  />
                )}
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                The report keeps this look. A CSV carries only the organisation name and header text — the full look shows on PDFs and on screen.
              </p>
            </Field>

            {formError && (
              <p className="mb-3 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
                {formError}
              </p>
            )}
            <Button type="submit" disabled={busy} className="w-full">
              {busy ? 'Generating…' : 'Generate report'}
            </Button>
            </fieldset>
          </form>
          <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
            Reports are built in the background and may show as “generating” for a short while — the list refreshes itself until the
            report is ready to download.
          </p>
        </Card>

        <div className="lg:col-span-2">
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border border-slate-300 dark:border-slate-600" role="tablist" aria-label="Active or archived reports">
              {(['active', 'archived'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  role="tab"
                  aria-selected={tab === t}
                  onClick={() => {
                    setTab(t)
                    setSelectedIds(new Set())
                    setAllMatchingSelected(false)
                  }}
                  className={`px-3 py-2 text-sm font-medium ${tab === t ? 'bg-teal-600 text-white' : 'bg-white text-slate-700 hover:bg-slate-100 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'} ${t === 'active' ? 'rounded-l-lg' : 'rounded-r-lg'}`}
                >
                  {tabLabel(t, t === 'active' ? 'Active' : 'Archived')}
                </button>
              ))}
            </div>
            <input
              type="text"
              value={listSearch}
              onChange={(e) => setListSearch(e.target.value)}
              placeholder="Search title or type…"
              aria-label="Search reports by title or type"
              className="w-64 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
            />
            {/* 1.21.0: superadmins can narrow to one owner's reports. */}
            {isSuperadmin && (
              <select aria-label="Filter reports by owner" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={ownerFilter} onChange={(e) => setOwnerFilter(e.target.value)}>
                <option value="">All owners</option>
                <option value="mine">Mine</option>
                {ownerUsers.map((u) => (
                  <option key={String(u.id)} value={String(u.id)}>{u.username}</option>
                ))}
              </select>
            )}
          </div>
          {canPurge && (
            <div className="mb-4 flex flex-wrap items-end gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900">
              <span className="text-sm font-semibold">Purge reports</span>
              <label className="text-sm">
                <span className="mr-2 text-slate-500">Older than</span>
                <input
                  type="number"
                  min={0}
                  aria-label="Purge reports older than N days"
                  className="w-20 rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800"
                  value={purgeAge}
                  onChange={(e) => setPurgeAge(e.target.value)}
                  placeholder="days"
                />
                <span className="ml-2 text-slate-500">days</span>
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={purgeArchivedOnly} onChange={(e) => setPurgeArchivedOnly(e.target.checked)} />
                Archived only
              </label>
              <Button variant="danger" onClick={() => setPurgeOpen(true)}>
                Purge reports
              </Button>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                Permanently deletes matching reports and their files. With no filters it purges every report.
              </span>
            </div>
          )}
          {canManage && (
            <LifecycleBar
              count={selectedIds.size}
              onArchive={canArchive && tab === 'active' ? bulkArchive : undefined}
              archiveLabel="Archive"
              onDelete={isSuperadmin && canDelete ? () => setBulkDeleting(true) : undefined}
              onClear={() => {
                setSelectedIds(new Set())
                setAllMatchingSelected(false)
              }}
              busy={bulkBusy}
              matchingTotal={counts[tab]}
              allMatchingSelected={allMatchingSelected}
              onSelectAllMatching={selectAllMatching}
              selectAllBusy={selectAllBusy}
              matchingNoun="reports"
            />
          )}
          {canDelete && !isSuperadmin && (
            <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
              Bulk delete is superadmin-only — you can still delete reports one at a time. Ask a superadmin to delete many at once.
            </p>
          )}
          <Card>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <div>
                <h3 className="text-base font-semibold">Reports</h3>
                <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
                  {polling ? 'A report is still generating — refreshing…' : `${reports.length} report${reports.length === 1 ? '' : 's'}`}
                </p>
              </div>
              <Button variant="secondary" onClick={() => { load(true); refreshCounts() }} disabled={loading}>
                Refresh
              </Button>
            </div>
            {error ? (
              <div className="p-5"><ErrorBox message={error} onRetry={() => load()} /></div>
            ) : loading ? (
              <div className="p-5"><Skeleton className="h-64" /></div>
            ) : reports.length === 0 ? (
              <EmptyState title={tab === 'archived' ? 'No archived reports' : 'No reports yet'} sub={tab === 'archived' ? 'Archived reports will appear here.' : 'Generate your first report with the form.'} />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                      {canManage && (
                        <th className="px-4 py-3">
                          <input type="checkbox" aria-label="Select all reports" checked={allPageSelected} onChange={toggleSelectPage} />
                        </th>
                      )}
                      <th className="px-4 py-3">Title</th>
                      <th className="px-4 py-3">Type</th>
                      <th className="px-4 py-3">Detail</th>
                      <th className="px-4 py-3">Scope</th>
                      <th className="px-4 py-3">Format</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Created</th>
                      <th className="px-4 py-3">Owner</th>
                      <th className="px-4 py-3">View / Download</th>
                      {canManage && <th className="px-4 py-3">Actions</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {reports.map((r) => {
                      const generating = r.status.toLowerCase() === 'generating'
                      const failed = r.status.toLowerCase() === 'failed'
                      return (
                        <tr key={String(r.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                          {canManage && (
                            <td className="px-4 py-3">
                              <input type="checkbox" aria-label={`Select report ${r.title}`} checked={selectedIds.has(String(r.id))} onChange={() => toggleSelect(String(r.id))} />
                            </td>
                          )}
                          <td className="px-4 py-3 font-medium">
                            <button
                              type="button"
                              onClick={() => openReport(r)}
                              disabled={generating}
                              title={generating ? 'Still generating — it will be ready shortly' : 'View this report on screen'}
                              className="text-left font-medium text-teal-700 hover:underline disabled:cursor-not-allowed disabled:opacity-50 disabled:no-underline dark:text-teal-300"
                            >
                              {r.title}
                            </button>
                          </td>
                          <td className="px-4 py-3">{TYPE_LABELS[r.report_type] ?? r.report_type}</td>
                          <td className="px-4 py-3">{r.tier ? TIER_SHORT[r.tier] ?? r.tier : '—'}</td>
                          <td className="px-4 py-3 text-xs">{scopeSummary(r)}</td>
                          <td className="px-4 py-3 uppercase">{r.format ?? '—'}</td>
                          <td className="px-4 py-3">
                            <span className="inline-flex items-center gap-1.5">
                              {generating && <Spinner />}
                              <Badge color={statusColor(r.status)}>{r.status}</Badge>
                            </span>
                          </td>
                          <td className="px-4 py-3 text-xs text-slate-500">{formatDateTime(r.created_at)}</td>
                          <td className="px-4 py-3 text-xs">{r.owner_username ?? '—'}</td>
                          <td className="px-4 py-3">
                            {failed ? (
                              <span className="text-xs text-slate-500">Not available</span>
                            ) : (
                              <div className="flex flex-wrap gap-1">
                                <button
                                  onClick={() => openReport(r)}
                                  disabled={generating}
                                  title={generating ? 'Still generating — it will be ready shortly' : 'View this report on screen'}
                                  className="rounded bg-teal-600 px-2 py-1 text-xs font-medium text-white hover:bg-teal-700 disabled:cursor-not-allowed disabled:opacity-50"
                                >
                                  View
                                </button>
                                {FORMATS.map((f) => {
                                  const key = `${String(r.id)}:${f}`
                                  const isBusy = downloading === key
                                  return (
                                    <button
                                      key={f}
                                      onClick={() => download(r, f)}
                                      disabled={generating || isBusy}
                                      title={generating ? 'Still generating — it will be ready shortly' : `Download as ${f.toUpperCase()}`}
                                      className="rounded bg-slate-200 px-2 py-1 text-xs font-medium uppercase hover:bg-teal-600 hover:text-white disabled:cursor-not-allowed disabled:opacity-50 dark:bg-slate-700"
                                    >
                                      {isBusy ? '…' : f}
                                    </button>
                                  )
                                })}
                              </div>
                            )}
                          </td>
                          {canManage && (
                            <td className="px-4 py-3">
                              <div className="flex flex-wrap gap-1">
                                {canArchive && (
                                  <Button variant="secondary" onClick={() => archiveOne(r)}>
                                    {tab === 'archived' ? 'Restore' : 'Archive'}
                                  </Button>
                                )}
                                {canDelete && (
                                  <Button variant="danger" onClick={() => setDeleting(r)}>
                                    Delete
                                  </Button>
                                )}
                              </div>
                            </td>
                          )}
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      </div>
      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={removeOne}
        title="Delete report?"
        message={`Delete the report “${deleting?.title}”? This also deletes its report files. This is permanent.`}
      />
      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDelete}
        title="Delete reports?"
        message={
          allMatchingSelected
            ? `Delete all ${selectedIds.size} reports on this tab? This also deletes their report files. This is permanent.`
            : `Delete ${selectedIds.size} selected report${selectedIds.size === 1 ? '' : 's'}? This also deletes their report files. This is permanent.`
        }
        requireType="DELETE"
        requireTypeHint={`Type DELETE to permanently delete ${selectedIds.size} report${selectedIds.size === 1 ? '' : 's'}.`}
      />
      <ConfirmDialog
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        onConfirm={runPurge}
        title="Purge reports?"
        message={purgeDescription()}
        confirmLabel="Purge"
        requireType={purgeNeedsTyping() ? 'PURGE' : undefined}
        requireTypeHint="Purging with no filters deletes every report. Type PURGE to confirm."
      />
    </div>
  )
}

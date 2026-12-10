import { useCallback, useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { api, asArray, getErrorMessage, getPatchSummary, listConfigDriftDevices, listEngineResults, listEngineRuns, reorderCustomWidgets } from '../api/client'
import { CONFLICT_TYPE_LABELS, listCorrelationConflicts, listFlowRecords } from '../api/discovery'
import { getTrafficOverview, type TrafficOverview } from '../api/traffic'
import type { ConfigDriftDevice, DashboardStats, EngineRun, Device, DeviceHistoryEvent, Finding, FindingsSummary, NetworkPosture, PatchSummary, Scan, ServiceRow, SyslogIngestOverview, SyslogIngestStatus } from '../api/types'
import { DRIFT_STATE_LABELS, PATCH_STATES, PATCH_STATE_LABELS } from '../api/types'
import {
  DASHBOARD_TABS,
  DEFAULT_COLUMNS,
  DEFAULT_LAYOUT,
  DEFAULT_RANGE,
  DEFAULT_TABS_STATE,
  TAB_SLUGS,
  TEXT_SIZE_SCALE,
  chartTypeFor,
  computeDropTarget,
  displayModeFor,
  effectiveRange,
  entryChartTypes,
  entryDefaultChartType,
  entryDefaultDisplay,
  entryModes,
  formatRangeLocal,
  gridColsClasses,
  isoToLocalInput,
  localInputToIso,
  normaliseOrder,
  normaliseTextSize,
  normaliseWidgetsResponse,
  parseColumns,
  parseColumnsByTab,
  parseCustomWidgets,
  parseDashboardTabs,
  parseLayout,
  parseRange,
  rangePresetLabel,
  tabLabel,
  textSizeFor,
  validateCustomRange,
  widgetPermitted,
  withForbiddenHidden,
  COLUMN_OPTIONS,
  columnsForTab,
  DEFAULT_TEXT_SIZE,
  type ChartType,
  type CustomWidget,
  type DashboardColumns,
  type DashboardLayout,
  type DashboardRange,
  type DashboardTabBadge,
  type DashboardTabs,
  type DisplayMode,
  type RangePreset,
  type TextSize,
  type WidgetEntry,
} from '../api/dashboard'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, formatDateTime, statusColor } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePermissions } from '../context/AuthContext'
import { GenericBarChart, GenericLineChart, GenericPieChart, GenericTrendChart, OutcomeChart, OsPieChart, SeverityDonut, TopPortsChart, TopServicesChart, TrendChart } from '../components/Charts'
import { FindingsBySourceCards, FindingsSummaryCards, SEVERITY_HEX, SeverityBadge, sourceLabel, summaryBySource, worstSeverity } from '../components/Findings'
import { PostureHistoryChart, SCORE_COLORS, SCORE_LABELS, ScoreExplainer } from '../components/Posture'
import { WidgetCard } from '../components/WidgetCard'
import { PatchStateBadge } from '../components/PatchStatus'
import { EngineStatusWidget, MasterScanProgressWidget, NetBoxLookupWidget, NetBoxWritebackWidget, RadiusServerWidget, TacacsServerWidget, UpcomingScansWidget } from '../components/dashboard/NewWidgets'
import { AddWidgetModal, DeleteCustomWidgetDialog, LinksWidget, NoteWidget, RssWidget } from '../components/dashboard/CustomWidgets'
import { TabStrip } from '../components/dashboard/TabStrip'
import { EngineSummary } from '../components/dashboard/EngineSummary'

/**
 * Dashboard (1.13.0): rendered from GET /dashboard/widgets — never a
 * hardcoded widget list. Visible set = registry minus hidden; only
 * permitted widgets render; a hidden widget makes NO fetch (the fetch
 * list is built from the visible entries). Counts are server-side via
 * from/to on /dashboard/stats and /findings/summary; the 500-row lists
 * remain only for the activity feed and latest-devices sections.
 */

const KPI_KEYS = ['kpi-total-devices', 'kpi-active-hosts', 'kpi-open-ports', 'kpi-services', 'kpi-scans', 'kpi-vulnerabilities', 'kpi-unknown-devices']

const ICON_PATHS: Record<string, string> = {
  devices: 'M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2',
  active: 'M9 12l2 2 4-4M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  ports: 'M8 9l3 3-3 3M13 15h3M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  services: 'M4 7h16M4 12h16M4 17h10',
  scans: 'M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 15h.01',
  alert: 'M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0zM12 9v4M12 17h.01',
}

/** Human-readable byte count for the traffic widgets (1.30.5). */
function fmtBytes(n?: number | null): string {
  if (n === undefined || n === null) return '—'
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let v = n
  let u = -1
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u += 1 }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[u]}`
}

function KpiIcon({ name, color }: { name: string; color: string }) {
  return (
    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg" style={{ backgroundColor: `${color}1f`, color }}>
      <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d={ICON_PATHS[name] || ICON_PATHS.devices} />
      </svg>
    </span>
  )
}

function scanTargets(s: Scan): string {
  if (Array.isArray(s.targets)) return s.targets.join(', ')
  return s.targets
}

function historyBadgeColor(eventType: string): 'green' | 'red' | 'blue' | 'slate' {
  const t = (eventType || '').toLowerCase()
  if (t.includes('open') || t.includes('discover') || t.includes('new')) return 'green'
  if (t.includes('clos')) return 'red'
  if (t.includes('change') || t.includes('update')) return 'blue'
  return 'slate'
}

interface FeedItem {
  key: string
  kind: 'scan' | 'history' | 'finding'
  time: string
  title: string
  sub: string
  to: string
  dot: string
  badge: ReactNode
}

const PRESETS: { value: RangePreset; label: string }[] = [
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'custom', label: 'Custom' },
]

/** 1.30.20 summary-widget state: honest off (403), empty (no runs /
 *  nothing yet) and error states render as words, never fake zeros. */
interface SummaryWidgetState {
  state: 'ok' | 'off' | 'empty' | 'error'
  rows: { label: string; value: string }[]
  note?: string
  /** Extra per-feed rows (threat feeds widget). */
  extraRows?: { label: string; value: string }[]
}

interface IocSummary {
  enabled: boolean
  total_indicators: number
  cache_age_seconds: number | null
  fetched_at: string | null
  feeds: { key: string; name: string; count: number; last_pull: string | null; status: string }[]
}

function errorStatus(err: unknown): number {
  return err instanceof Error && 'status' in err ? (err as { status: number }).status : 0
}

/** "3 hours ago" style age for a timestamp, or the date itself. */
function ageLabel(iso: string | null | undefined): string {
  if (!iso) return 'never'
  const ms = Date.now() - new Date(iso).getTime()
  if (!Number.isFinite(ms) || ms < 0) return formatDateTime(iso)
  const mins = Math.floor(ms / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins} minute${mins === 1 ? '' : 's'} ago`
  const hours = Math.floor(mins / 60)
  if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'} ago`
  const days = Math.floor(hours / 24)
  return `${days} day${days === 1 ? '' : 's'} ago`
}

function durationLabel(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return 'never fetched'
  if (seconds < 60) return 'under a minute old'
  const mins = Math.floor(seconds / 60)
  if (mins < 60) return `${mins} minute${mins === 1 ? '' : 's'} old`
  const hours = Math.floor(mins / 60)
  if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'} old`
  const days = Math.floor(hours / 24)
  return `${days} day${days === 1 ? '' : 's'} old`
}

/** Short bucket label for a time-series point. */
function bucketLabel(iso: string): string {
  return iso.slice(0, 16).replace('T', ' ')
}

export default function Dashboard() {
  const navigate = useNavigate()
  const { pathname } = useLocation()
  // The active tab is the route (1.17.7): / or /dashboard is Global,
  // /dashboard/<slug> is that engine's tab. The route is the source
  // of truth — the stored `active` is only a fallback, never read here.
  // The slug MUST come from the pathname, not from route params:
  // the App routes are explicit paths (/dashboard/masscan, ...) with
  // no :slug param, so route params are always empty and every tab
  // rendered as Global (found live in 1.17.7 verification — the
  // strip changed the URL but the dashboard never switched).
  // An unknown slug falls back to Global rather than a blank page.
  const slug = pathname.startsWith('/dashboard/')
    ? pathname.split('/')[2] || undefined
    : undefined
  const activeTab = slug !== undefined && TAB_SLUGS.has(slug)
    ? slug
    : 'global'
  const { hasPermission } = usePermissions()
  const canCreateScan = hasPermission('scans.create')
  const canCustomise = hasPermission('dashboard.customise')
  const newScanAction = canCreateScan ? (
    <Link to="/scans/new">
      <Button>New Scan</Button>
    </Link>
  ) : undefined

  // ---- Registry + per-user layout/range (server state, not localStorage) ----
  const [widgets, setWidgets] = useState<WidgetEntry[] | null>(null)
  const [customWidgets, setCustomWidgets] = useState<CustomWidget[]>([])
  const [layout, setLayout] = useState<DashboardLayout>(DEFAULT_LAYOUT)
  const [range, setRange] = useState<DashboardRange>(DEFAULT_RANGE)
  const [columns, setColumns] = useState<DashboardColumns>(DEFAULT_COLUMNS)
  // Columns per dashboard page (1.26.0): {"global": 6, "nmap": 4, ...}
  // — the desktop column count for one tab, chosen on the page
  // itself. A tab with no entry falls back to columns.desktop.
  const [columnsByTab, setColumnsByTab] = useState<Record<string, number>>({})
  const columnsTimer = useRef<number | null>(null)
  const effectiveColumns = columnsForTab(columns, columnsByTab, activeTab)
  const [registryError, setRegistryError] = useState('')
  const [loading, setLoading] = useState(true)

  // ---- Dashboard tabs (1.17.7) ----
  // `layout`/`range` above are always the ACTIVE tab's working copy.
  // `tabsState` is the stored envelope (the other tabs + `seen`);
  // `tabsStateRef` is the latest envelope to persist — the debounced
  // PUT always sends the ref, so a `seen` update folded in after a
  // layout change still rides on the same write.
  const [tabsState, setTabsState] = useState<DashboardTabs>(DEFAULT_TABS_STATE)
  const tabsStateRef = useRef<DashboardTabs>(DEFAULT_TABS_STATE)
  const [tabBadges, setTabBadges] = useState<DashboardTabBadge[]>([
    { slug: 'global', label: 'Global', running: false, critical_since_seen: null },
  ])
  const tabsTimer = useRef<number | null>(null)

  // ---- Data (fetched only for visible, permitted widgets) ----
  const [stats, setStats] = useState<DashboardStats | null>(null)
  const [statsAllTime, setStatsAllTime] = useState<DashboardStats | null>(null)
  const [devices, setDevices] = useState<Device[]>([])
  const [findingsSummary, setFindingsSummary] = useState<FindingsSummary | null>(null)
  const [summaryAllTime, setSummaryAllTime] = useState<FindingsSummary | null>(null)
  const [services, setServices] = useState<ServiceRow[]>([])
  const [topFindings, setTopFindings] = useState<Finding[]>([])
  const [posture, setPosture] = useState<NetworkPosture | null>(null)
  const [unknownCount, setUnknownCount] = useState<number | null>(null)
  const [devicesInRange, setDevicesInRange] = useState<number | null>(null)
  const [portsInRange, setPortsInRange] = useState<number | null>(null)
  const [historyFeed, setHistoryFeed] = useState<{ event: DeviceHistoryEvent; device: Device }[]>([])
  const [feedLoading, setFeedLoading] = useState(true)
  // 1.28.0: patch summary for the Patch status widget (fetched only
  // when the widget is visible and permitted, like every other
  // widget's data below).
  const [patchSummary, setPatchSummary] = useState<PatchSummary | null>(null)
  // 1.30.0 audit G10: the three new summary widgets — open drift
  // findings by severity, syslog sources/alerts, flow last-hour +
  // top talkers. Each is null until its fetch lands (a failure
  // leaves the widget empty, never invented).
  const [driftSummary, setDriftSummary] = useState<{ counts: Record<string, number>; devices: number; total: number } | null>(null)
  const [syslogStatus, setSyslogStatus] = useState<SyslogIngestStatus | null>(null)
  const [syslogOverview, setSyslogOverview] = useState<SyslogIngestOverview | null>(null)
  const [flowSummary, setFlowSummary] = useState<{ flowsLastHour: number | null; topTalkers: { ip: string; count: number }[] } | null>(null)
  // 1.30.5 NetFlow: the four traffic widgets share one overview fetch
  // (last 24h rollups) — null until it lands; a failure leaves the
  // widgets empty, never invented.
  const [trafficOverview, setTrafficOverview] = useState<TrafficOverview | null>(null)
  // 1.30.20: flow/syslog chart series for the selected range, and
  // the nine new summary widgets' state (keyed by widget key).
  const [flowSeries, setFlowSeries] = useState<{ points: { date: string; value: number }[]; bucketHours: number; error: boolean } | null>(null)
  const [syslogSeries, setSyslogSeries] = useState<{ points: { date: string; value: number }[]; bucketHours: number; truncated: boolean; error: boolean } | null>(null)
  const [summaryWidgets, setSummaryWidgets] = useState<Record<string, SummaryWidgetState>>({})
  const [error, setError] = useState('')

  // ---- Custom-widget UI state ----
  const [addOpen, setAddOpen] = useState(false)
  const [editingCustom, setEditingCustom] = useState<CustomWidget | null>(null)
  const [deletingCustom, setDeletingCustom] = useState<CustomWidget | null>(null)

  // ---- Range picker draft state (Custom) ----
  const [customFrom, setCustomFrom] = useState('')
  const [customTo, setCustomTo] = useState('')
  const [rangeError, setRangeError] = useState('')

  const layoutTimer = useRef<number | null>(null)
  const rangeTimer = useRef<number | null>(null)

  // Persist the tabs envelope (debounced 500 ms). The timer always
  // sends tabsStateRef — the latest envelope — so a `seen` update
  // folded in after a layout change still rides on the same write.
  function persistTabs(next: DashboardTabs) {
    setTabsState(next)
    tabsStateRef.current = next
    if (tabsTimer.current !== null) window.clearTimeout(tabsTimer.current)
    tabsTimer.current = window.setTimeout(() => {
      api.put('/my-settings', { dashboard_tabs: tabsStateRef.current }).catch(() => undefined)
    }, 500)
  }

  /** Flush a pending tabs write now (before leaving the tab). */
  function flushTabsPersist() {
    if (tabsTimer.current !== null) {
      window.clearTimeout(tabsTimer.current)
      tabsTimer.current = null
      api.put('/my-settings', { dashboard_tabs: tabsStateRef.current }).catch(() => undefined)
    }
  }

  /** Update the active tab's stored entry (layout and/or range). */
  function upsertTabEntry(patch: { layout?: DashboardLayout; range?: DashboardRange }) {
    const cur = tabsStateRef.current
    const prev = cur.tabs[activeTab]
    persistTabs({
      ...cur,
      tabs: {
        ...cur.tabs,
        [activeTab]: {
          layout: patch.layout ?? prev?.layout ?? DEFAULT_LAYOUT,
          range: patch.range ?? prev?.range ?? DEFAULT_RANGE,
        },
      },
    })
  }

  function selectTab(slug: string) {
    flushTabsPersist()
    navigate(slug === 'global' ? '/dashboard' : `/dashboard/${slug}`)
  }

  // Load the registry + saved layout/range for the active tab. Runs
  // on mount and on every tab switch (the component stays mounted
  // across tab routes). Global reads dashboard_layout /
  // dashboard_range; an engine tab reads its dashboard_tabs entry
  // (a tab with no entry starts EMPTY). Opening a tab marks it seen
  // — the badge clears — and stores the tab as active.
  useEffect(() => {
    let cancelled = false
    setLoading(true)
    Promise.all([
      api.get(`/dashboard/widgets?tab=${activeTab}`).catch(() => null),
      api.get<Record<string, unknown>>('/my-settings').catch(() => null),
      api.get<{ tabs: DashboardTabBadge[] }>('/dashboard/tabs').catch(() => null),
    ])
      .then(([widgetsRes, settings, tabsRes]) => {
        if (cancelled) return
        const fetchedTabs = parseDashboardTabs(settings?.dashboard_tabs)
        // Adopt the fetched envelope only when no tabs write is
        // pending — a pending write's envelope is newer than the
        // fetch, and the timer will land it.
        if (tabsTimer.current === null) {
          setTabsState(fetchedTabs)
          tabsStateRef.current = fetchedTabs
        }
        const base = tabsTimer.current !== null ? tabsStateRef.current : fetchedTabs
        const entry = fetchedTabs.tabs[activeTab]
        const savedLayout = activeTab === 'global' ? parseLayout(settings?.dashboard_layout) : parseLayout(entry?.layout)
        const savedRange = activeTab === 'global' ? parseRange(settings?.dashboard_range) : parseRange(entry?.range)
        setLayout(savedLayout)
        setRange(savedRange)
        setColumns(parseColumns(settings?.dashboard_columns))
        setColumnsByTab(parseColumnsByTab(settings?.dashboard_columns_by_tab))
        if (tabsRes) setTabBadges(tabsRes.tabs)
        if (widgetsRes) {
          const norm = normaliseWidgetsResponse(widgetsRes, savedLayout)
          setWidgets(norm.widgets)
          setCustomWidgets(norm.custom_widgets)
        } else {
          // Backend not landed yet: local registry + saved layout/range.
          const norm = normaliseWidgetsResponse(null, savedLayout)
          setWidgets(norm.widgets)
          setCustomWidgets(parseCustomWidgets(settings?.dashboard_custom_widgets))
          setRegistryError('')
        }
        setCustomFrom(isoToLocalInput(savedRange.from))
        setCustomTo(isoToLocalInput(savedRange.to))
        // Mark this tab seen (badge clears) and store it as active.
        const now = new Date().toISOString()
        const seenNext: DashboardTabs = {
          ...base,
          active: activeTab,
          seen: { ...base.seen, [activeTab]: now },
        }
        setTabsState(seenNext)
        tabsStateRef.current = seenNext
        if (tabsTimer.current !== null) {
          window.clearTimeout(tabsTimer.current)
          tabsTimer.current = null
        }
        api
          .put('/my-settings', { dashboard_tabs: seenNext })
          .then(() => {
            if (cancelled) return
            api
              .get<{ tabs: DashboardTabBadge[] }>('/dashboard/tabs')
              .then((b) => {
                if (!cancelled) setTabBadges(b.tabs)
              })
              .catch(() => undefined)
          })
          .catch(() => undefined)
      })
      .catch((e) => {
        if (!cancelled) setRegistryError(getErrorMessage(e))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab])

  const visibleWidgets = useMemo(() => {
    if (!widgets) return []
    // Display order is the saved `order` (1.17.4, brief §3.1),
    // normalised against the live registry so a saved layout with
    // no order (or a stale key) still renders in registry order.
    const order = normaliseOrder(layout.order, widgets.map((w) => w.key))
    const rank = new Map(order.map((k, i) => [k, i]))
    return widgets
      .filter((w) => w.visible && widgetPermitted(w, hasPermission))
      .sort((a, b) => (rank.get(a.key) ?? 0) - (rank.get(b.key) ?? 0))
  }, [widgets, hasPermission, layout.order])
  const visibleKeys = useMemo(() => new Set(visibleWidgets.map((w) => w.key)), [visibleWidgets])
  const isVisible = useCallback((key: string) => visibleKeys.has(key), [visibleKeys])

  // Custom widgets live on one tab each (1.17.7): only this tab's
  // widgets render here; a widget without a `tab` lives on Global.
  const tabCustomWidgets = useMemo(
    () => customWidgets.filter((w) => (w.tab ?? 'global') === activeTab),
    [customWidgets, activeTab],
  )

  const { from, to } = useMemo(() => effectiveRange(range), [range])
  const rangeKey = `${range.preset}|${from}|${to}`
  const rangeLabel = range.preset === 'custom' ? formatRangeLocal(from, to) : rangePresetLabel(range)
  const rangeEndsInPast = new Date(to).getTime() < Date.now() - 60_000
  const liveCount = useMemo(() => visibleWidgets.filter((w) => w.kind === 'current-state').length, [visibleWidgets])

  // Persist the layout (debounced 500 ms) — one PUT saves the whole layout.
  // Global writes dashboard_layout; an engine tab writes its entry
  // in dashboard_tabs (§2.1).
  const persistLayout = useCallback(
    (next: DashboardLayout) => {
      setLayout(next)
      if (activeTab === 'global') {
        if (layoutTimer.current !== null) window.clearTimeout(layoutTimer.current)
        layoutTimer.current = window.setTimeout(() => {
          api.put('/my-settings', { dashboard_layout: next }).catch(() => undefined)
        }, 500)
      } else {
        upsertTabEntry({ layout: next })
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [activeTab],
  )

  const persistRange = useCallback(
    (next: DashboardRange) => {
      setRange(next)
      if (activeTab === 'global') {
        if (rangeTimer.current !== null) window.clearTimeout(rangeTimer.current)
        rangeTimer.current = window.setTimeout(() => {
          api.put('/my-settings', { dashboard_range: next }).catch(() => undefined)
        }, 500)
      } else {
        upsertTabEntry({ range: next })
      }
    },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [activeTab],
  )

  function applyLayoutChange(mut: (next: DashboardLayout) => DashboardLayout) {
    const next = mut({
      hidden: [...layout.hidden],
      sizes: { ...layout.sizes },
      labels: { ...layout.labels },
      order: [...layout.order],
      display: { ...layout.display },
      text_size: { ...layout.text_size },
      chart_type: { ...(layout.chart_type ?? {}) },
    })
    // The backend gate (§7.1) rejects any save whose visible set
    // contains a widget the caller may not see, so the persisted layout
    // — and the local state derived from it — must carry the forbidden
    // widgets in `hidden` (withForbiddenHidden). Without this a junior
    // lacking one widget's permission could never save any change.
    const toSave = widgets ? withForbiddenHidden(next, widgets, hasPermission) : next
    persistLayout(toSave)
    setWidgets((prev) =>
      prev
        ? prev.map((w) => ({
            ...w,
            visible: !toSave.hidden.includes(w.key),
            size: toSave.sizes[w.key] ?? w.size,
            label: toSave.labels[w.key] || w.title,
          }))
        : prev,
    )
  }

  function addBuiltIn(key: string) {
    // Add one built-in widget from the picker (§2.6): remove it from
    // `hidden` only — it appears at its default size, with no sizes
    // entry written. The picker stays open; the added widget leaves
    // the list because `widgets` state updates at once.
    applyLayoutChange((next) => {
      next.hidden = next.hidden.filter((k) => k !== key)
      return next
    })
  }

  function changeSize(key: string, size: [number, number]) {
    applyLayoutChange((next) => {
      next.sizes[key] = size
      return next
    })
  }

  function renameWidget(key: string, label: string) {
    applyLayoutChange((next) => {
      if (label === '') delete next.labels[key]
      else next.labels[key] = label.slice(0, 60)
      return next
    })
  }

  /** Display mode (1.24.0, brief §3 D2): only non-default choices
   *  are stored — picking a widget's default deletes the entry. */
  function changeDisplayMode(key: string, mode: DisplayMode) {
    applyLayoutChange((next) => {
      const entry = widgets?.find((w) => w.key === key)
      if (entry && mode === entryDefaultDisplay(entry)) delete next.display[key]
      else next.display[key] = mode
      return next
    })
  }

  /** Chart type (1.30.20): only non-default choices are stored —
   *  picking a widget's default chart deletes the entry, exactly
   *  like the display mode above. */
  function changeChartType(key: string, chart: ChartType) {
    applyLayoutChange((next) => {
      const entry = widgets?.find((w) => w.key === key)
      if (entry && chart === entryDefaultChartType(entry)) delete next.chart_type[key]
      else next.chart_type[key] = chart
      return next
    })
  }

  /** Text size (1.24.0, brief §4 D3; 1.26.0 numeric): only
   *  non-default choices stored — 14 is the default. */
  function changeTextSize(key: string, size: TextSize) {
    applyLayoutChange((next) => {
      if (size === DEFAULT_TEXT_SIZE) delete next.text_size[key]
      else next.text_size[key] = size
      return next
    })
  }

  /** Columns for this page (1.26.0): the desktop column count for
   *  the active tab, saved debounced through PUT /my-settings
   *  {dashboard_columns_by_tab}. Widgets reflow at once (the grid
   *  classes come from effectiveColumns); a resize after the change
   *  snaps to the new count. Tablet/phone keep the global values. */
  function changeColumnsForTab(count: number) {
    const next = { ...columnsByTab, [activeTab]: count }
    setColumnsByTab(next)
    if (columnsTimer.current !== null) window.clearTimeout(columnsTimer.current)
    columnsTimer.current = window.setTimeout(() => {
      api.put('/my-settings', { dashboard_columns_by_tab: next }).catch(() => undefined)
    }, 500)
  }

  // ---- Pointer-driven drag reorder (1.24.0, dashboard-ux-brief.md §2 D1) ----
  // Native HTML5 DnD is gone: the drag starts on pointer down on the
  // grip, a floating ghost clone follows the pointer, and an insertion
  // line marks the gap the card would land in. The drop target comes
  // from pointer position against live card rects (computeDropTarget),
  // never from dragover events. Built-ins reorder inside their own
  // zone only (a KPI cannot drop into the card grid or the other way
  // round); custom widgets reorder among themselves; cross-zone /
  // cross-kind drags show no line and drop nothing. The save path and
  // 500 ms debounce are unchanged. The ghost and the insertion line
  // are positioned imperatively (refs + direct DOM) so a pointermove
  // never re-renders the charts; React state only tracks which card
  // is dragging and which is the drop target (the teal outline).
  type DragZone = 'kpi' | 'cards' | 'custom'
  interface DragSession {
    key: string
    zone: DragZone
    startX: number
    startY: number
    offsetX: number
    offsetY: number
    active: boolean
    targetKey: string | null
    before: boolean
    invalid: boolean
  }
  const dragRef = useRef<DragSession | null>(null)
  const [dragKey, setDragKey] = useState<string | null>(null)
  const [dropKey, setDropKey] = useState<string | null>(null)
  const ghostRef = useRef<HTMLDivElement | null>(null)
  const kpiStripRef = useRef<HTMLDivElement | null>(null)
  const cardsGridRef = useRef<HTMLDivElement | null>(null)
  const kpiLineRef = useRef<HTMLDivElement | null>(null)
  const cardsLineRef = useRef<HTMLDivElement | null>(null)
  const layoutRef = useRef(layout)
  layoutRef.current = layout
  const widgetsRef = useRef(widgets)
  widgetsRef.current = widgets
  const tabCustomRef = useRef(tabCustomWidgets)
  tabCustomRef.current = tabCustomWidgets
  const customTimer = useRef<number | null>(null)

  function widgetZone(key: string): 'kpi' | 'cards' {
    return KPI_KEYS.includes(key) ? 'kpi' : 'cards'
  }

  function showGhost(session: DragSession, x: number, y: number) {
    let ghost = ghostRef.current
    if (!ghost) {
      const src = document.querySelector(`[data-widget-key="${CSS.escape(session.key)}"]`) as HTMLElement | null
      if (!src) return
      const rect = src.getBoundingClientRect()
      ghost = document.createElement('div')
      ghost.setAttribute('data-drag-ghost', 'true')
      ghost.style.cssText = `position: fixed; z-index: 200; pointer-events: none; opacity: 0.9; box-shadow: 0 10px 25px rgba(0,0,0,0.25); border-radius: 0.5rem; width: ${rect.width}px;`
      const clone = src.cloneNode(true) as HTMLElement
      clone.removeAttribute('data-widget-key')
      clone.removeAttribute('data-zone')
      clone.style.width = '100%'
      ghost.appendChild(clone)
      document.body.appendChild(ghost)
      ghostRef.current = ghost
    }
    ghost.style.left = `${x - session.offsetX}px`
    ghost.style.top = `${y - session.offsetY}px`
  }

  function hideGhost() {
    if (ghostRef.current) {
      ghostRef.current.remove()
      ghostRef.current = null
    }
  }

  function showInsertionLine(zone: DragZone, targetKey: string, before: boolean) {
    const line = zone === 'kpi' ? kpiLineRef.current : cardsLineRef.current
    const container = zone === 'kpi' ? kpiStripRef.current : cardsGridRef.current
    const target = document.querySelector(`[data-widget-key="${CSS.escape(targetKey)}"]`) as HTMLElement | null
    if (!line || !container || !target) return
    const cRect = container.getBoundingClientRect()
    const tRect = target.getBoundingClientRect()
    if (zone === 'kpi') {
      // KPI strip is a horizontal row: a vertical bar at the target's
      // left (before) or right (after) edge, spanning the strip height.
      const x = before ? tRect.left - cRect.left : tRect.right - cRect.left
      line.style.display = 'block'
      line.style.left = `${x - 1.5}px`
      line.style.top = '0px'
      line.style.width = '3px'
      line.style.height = `${cRect.height}px`
    } else {
      // Card grid: a horizontal bar spanning the grid width at the
      // target's top (before) or bottom (after) edge.
      const y = before ? tRect.top - cRect.top : tRect.bottom - cRect.top
      line.style.display = 'block'
      line.style.top = `${y - 1.5}px`
      line.style.left = '0px'
      line.style.height = '3px'
      line.style.width = `${cRect.width}px`
    }
  }

  function hideInsertionLine() {
    if (kpiLineRef.current) kpiLineRef.current.style.display = 'none'
    if (cardsLineRef.current) cardsLineRef.current.style.display = 'none'
  }

  function onDragMove(e: PointerEvent) {
    const session = dragRef.current
    if (!session) return
    const dx = e.clientX - session.startX
    const dy = e.clientY - session.startY
    if (!session.active) {
      if (Math.hypot(dx, dy) < 4) return
      session.active = true
      setDragKey(session.key)
    }
    // Zone check from the element under the pointer: a card in
    // another zone (or a custom widget while dragging a built-in,
    // or vice versa) is invalid; empty space inside the zone's own
    // grid is a valid gap (the target is the nearest card).
    const under = document.elementFromPoint(e.clientX, e.clientY)?.closest?.('[data-zone]') as HTMLElement | null
    const underZone = under?.getAttribute('data-zone') as DragZone | null
    const container = session.zone === 'kpi' ? kpiStripRef.current : cardsGridRef.current
    const cRect = container?.getBoundingClientRect()
    const inContainer =
      !!cRect &&
      e.clientX >= cRect.left &&
      e.clientX <= cRect.right &&
      e.clientY >= cRect.top &&
      e.clientY <= cRect.bottom
    let invalid = false
    let target: { key: string; before: boolean } | null = null
    if (underZone && underZone !== session.zone) {
      invalid = true
    } else if (!underZone && !inContainer) {
      invalid = true
    } else {
      const els = Array.from(document.querySelectorAll<HTMLElement>(`[data-zone="${session.zone}"]`))
      const rects = els
        .map((el) => {
          const r = el.getBoundingClientRect()
          return { key: el.getAttribute('data-widget-key') || '', top: r.top, bottom: r.bottom, left: r.left, right: r.right }
        })
        .filter((r) => r.key)
      target = computeDropTarget(e.clientX, e.clientY, rects, session.zone === 'kpi')
    }
    session.invalid = invalid
    if (invalid || !target) {
      session.targetKey = null
      setDropKey(null)
      hideInsertionLine()
    } else {
      if (session.targetKey !== target.key || session.before !== target.before) {
        session.targetKey = target.key
        session.before = target.before
        setDropKey(target.key)
      }
      showInsertionLine(session.zone, target.key, target.before)
    }
    showGhost(session, e.clientX, e.clientY)
    document.body.style.cursor = invalid ? 'not-allowed' : 'grabbing'
  }

  function endDrag(cancelled: boolean) {
    const session = dragRef.current
    dragRef.current = null
    window.removeEventListener('pointermove', onDragMove)
    window.removeEventListener('pointerup', onDragUp)
    window.removeEventListener('pointercancel', onDragUp)
    window.removeEventListener('keydown', onDragKey)
    hideGhost()
    hideInsertionLine()
    document.body.style.cursor = ''
    setDragKey(null)
    setDropKey(null)
    if (!session || !session.active || cancelled) return
    if (!session.targetKey || session.invalid) return
    if (session.zone === 'custom') {
      reorderCustom(session.key.slice('custom-'.length), session.targetKey.slice('custom-'.length), session.before)
    } else {
      reorderBuiltIn(session.key, session.targetKey, session.before)
    }
  }

  function onDragUp() {
    endDrag(false)
  }

  function onDragKey(e: KeyboardEvent) {
    if (e.key === 'Escape') endDrag(true)
  }

  function startDrag(key: string, zone: DragZone, e: ReactPointerEvent) {
    if (!canCustomise) return
    e.preventDefault()
    const src = (e.currentTarget as HTMLElement).closest('[data-widget-key]') as HTMLElement | null
    const rect = src?.getBoundingClientRect()
    dragRef.current = {
      key,
      zone,
      startX: e.clientX,
      startY: e.clientY,
      offsetX: rect ? e.clientX - rect.left : 0,
      offsetY: rect ? e.clientY - rect.top : 0,
      active: false,
      targetKey: null,
      before: true,
      invalid: false,
    }
    window.addEventListener('pointermove', onDragMove)
    window.addEventListener('pointerup', onDragUp)
    window.addEventListener('pointercancel', onDragUp)
    window.addEventListener('keydown', onDragKey)
  }

  function reorderBuiltIn(draggedKey: string, targetKey: string, before: boolean) {
    if (widgetZone(draggedKey) !== widgetZone(targetKey)) return
    const order = normaliseOrder(layoutRef.current.order, widgetsRef.current?.map((w) => w.key) ?? [])
    const from = order.indexOf(draggedKey)
    let to = order.indexOf(targetKey)
    if (from < 0 || to < 0) return
    const next = [...order]
    next.splice(from, 1)
    if (to > from) to -= 1
    next.splice(before ? to : to + 1, 0, draggedKey)
    if (next.join() === order.join()) return // no order change → no save (D8)
    applyLayoutChange((l) => {
      l.order = next
      return l
    })
  }

  function reorderCustom(fromId: string, targetId: string, before: boolean) {
    const tabIds = tabCustomRef.current.map((w) => w.id)
    const from = tabIds.indexOf(fromId)
    let to = tabIds.indexOf(targetId)
    if (from < 0 || to < 0) return
    const nextTab = [...tabIds]
    nextTab.splice(from, 1)
    if (to > from) to -= 1
    nextTab.splice(before ? to : to + 1, 0, fromId)
    if (nextTab.join() === tabIds.join()) return // no order change → no save (D8)
    // Reorder within this tab's subsequence, then merge it back into
    // the full list — the order endpoint needs the exact full set,
    // and other tabs' widgets keep their places.
    let ti = 0
    const next = customWidgets.map((w) => ((w.tab ?? 'global') === activeTab ? nextTab[ti++] : w.id))
    setCustomWidgets(next.map((x) => customWidgets.find((w) => w.id === x)!))
    if (customTimer.current !== null) window.clearTimeout(customTimer.current)
    customTimer.current = window.setTimeout(() => {
      reorderCustomWidgets(next).catch(() => undefined)
    }, 500)
  }

  function changePreset(preset: RangePreset) {
    setRangeError('')
    if (preset === 'custom') {
      // Switch to Custom without applying until Apply is pressed; keep
      // the draft inputs (pre-filled from the saved custom range, if any).
      setRange((r) => ({ ...r, preset: 'custom' }))
      return
    }
    persistRange({ preset, from: null, to: null })
  }

  function applyCustomRange() {
    const problem = validateCustomRange(customFrom, customTo)
    if (problem) {
      setRangeError(problem)
      return
    }
    setRangeError('')
    persistRange({ preset: 'custom', from: localInputToIso(customFrom), to: localInputToIso(customTo) })
  }

  // ---- Data fetches, built from the visible registry entries ----
  useEffect(() => {
    if (!widgets) return
    let cancelled = false
    setError('')
    const q = `from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`
    const needStats = ['kpi-total-devices', 'kpi-active-hosts', 'kpi-open-ports', 'kpi-services', 'kpi-scans', 'chart-top-ports', 'chart-os', 'chart-scan-outcomes', 'chart-hosts-discovered', 'chart-top-services', 'latest-devices', 'activity-feed'].some((k) => isVisible(k))
    const needSummary = ['kpi-vulnerabilities', 'vuln-summary', 'chart-severity-donut'].some((k) => isVisible(k))
    const needServices = isVisible('kpi-services') || isVisible('chart-top-services')
    const jobs: Promise<unknown>[] = []
    if (needStats) {
      jobs.push(
        api.get<DashboardStats>(`/dashboard/stats?${q}`).then((s) => {
          if (!cancelled) setStats(s)
        }),
      )
      // All-time totals for the kpi-scans / kpi-vulnerabilities sub-lines.
      if (isVisible('kpi-scans')) {
        jobs.push(
          api.get<DashboardStats>('/dashboard/stats').then((s) => {
            if (!cancelled) setStatsAllTime(s)
          }),
        )
      }
    }
    if (isVisible('chart-hosts-discovered') || isVisible('activity-feed')) {
      jobs.push(
        api
          .get('/devices?skip=0&limit=500')
          .catch(() => [] as Device[])
          .then((d) => {
            if (!cancelled) setDevices(asArray<Device>(d))
          }),
      )
    }
    if (needSummary) {
      jobs.push(
        api
          .get<FindingsSummary>(`/findings/summary?${q}`)
          .catch(() => null)
          .then((f) => {
            if (!cancelled) setFindingsSummary(f)
          }),
      )
      if (isVisible('kpi-vulnerabilities')) {
        jobs.push(
          api
            .get<FindingsSummary>('/findings/summary')
            .catch(() => null)
            .then((f) => {
              if (!cancelled) setSummaryAllTime(f)
            }),
        )
      }
    }
    if (needServices) {
      jobs.push(
        api
          .get('/services')
          .catch(() => [] as ServiceRow[])
          .then((svc) => {
            if (!cancelled) setServices(asArray<ServiceRow>(svc))
          }),
      )
    }
    if (isVisible('posture')) {
      jobs.push(
        api
          .get<NetworkPosture>('/posture')
          .catch(() => null)
          .then((p) => {
            if (!cancelled) setPosture(p)
          }),
      )
    }
    // 1.28.0: Patch status widget — counts by state from the patch
    // summary endpoint. A failure (backend not landed, tracking off)
    // leaves the widget empty, never invented.
    if (isVisible('patch-status')) {
      jobs.push(
        getPatchSummary()
          .catch(() => null)
          .then((p) => {
            if (!cancelled) setPatchSummary(p)
          }),
      )
    }
    // 1.30.0 audit G10: config-drift summary — open findings by
    // severity, summed from GET /config-drift/devices (open_counts
    // per device). A failure leaves the widget empty, never invented.
    if (isVisible('config-drift-summary')) {
      jobs.push(
        listConfigDriftDevices({ limit: 1000 })
          .catch(() => null)
          .then((page) => {
            if (!cancelled && page) {
              const counts: Record<string, number> = {}
              let devices = 0
              for (const d of page.items as ConfigDriftDevice[]) {
                const open = d.open_counts ?? {}
                let any = false
                for (const [sev, n] of Object.entries(open)) {
                  if (n > 0) {
                    counts[sev] = (counts[sev] ?? 0) + n
                    any = true
                  }
                }
                if (any) devices += 1
              }
              setDriftSummary({ counts, devices, total: page.items.length })
            }
          }),
      )
    }
    // 1.30.0 audit G10: syslog-ingest widget — sources up/down from
    // GET /syslog-ingest/status, alerts + reviews from the 24h
    // overview. A failure leaves the widget empty, never invented.
    if (isVisible('syslog-ingest')) {
      jobs.push(
        api
          .getSyslogIngestStatus()
          .catch(() => null)
          .then((s) => {
            if (!cancelled) setSyslogStatus(s)
          }),
        api
          .getSyslogIngestOverview(24)
          .catch(() => null)
          .then((o) => {
            if (!cancelled) setSyslogOverview(o)
          }),
      )
    }
    // 1.30.0 audit G10: flow widget — records in the last hour from
    // GET /flow/status, top talkers grouped client-side from the
    // newest 500 records. A failure leaves the widget empty, never
    // invented.
    if (isVisible('flow-summary')) {
      jobs.push(
        api
          .get<{ flows_last_hour?: number | null }>('/flow/status')
          .catch(() => null)
          .then((st) => {
            if (!cancelled) {
              setFlowSummary((prev) => ({ flowsLastHour: st?.flows_last_hour ?? null, topTalkers: prev?.topTalkers ?? [] }))
            }
          }),
        listFlowRecords({ limit: 500 })
          .catch(() => [])
          .then((recs) => {
            if (!cancelled) {
              const byIp = new Map<string, number>()
              for (const r of recs) byIp.set(r.src_ip, (byIp.get(r.src_ip) ?? 0) + 1)
              const topTalkers = [...byIp.entries()]
                .sort((a, b) => b[1] - a[1])
                .slice(0, 5)
                .map(([ip, count]) => ({ ip, count }))
              setFlowSummary((prev) => ({ flowsLastHour: prev?.flowsLastHour ?? null, topTalkers }))
            }
          }),
      )
    }
    // 1.30.5 NetFlow: one overview fetch (last 24h rollups) feeds
    // all four traffic widgets. A failure leaves them empty, never
    // invented — same rule as the flow widget above.
    if (isVisible('traffic-top-talkers') || isVisible('traffic-top-apps') ||
        isVisible('traffic-over-time') || isVisible('traffic-top-domains')) {
      jobs.push(
        getTrafficOverview(24)
          .catch(() => null)
          .then((o) => {
            if (!cancelled) setTrafficOverview(o)
          }),
      )
    }
    // 1.30.20 chart series: flow from GET /flow/series and syslog
    // from the rollups in range, fetched only when the widget is
    // visible/permitted AND a picture is showing (Numbers mode has
    // no chart to feed). A failure leaves the stats rows standing
    // and the chart area says so — never invented points.
    const pictureShowing = (key: string) => {
      const entry = widgets.find((w) => w.key === key)
      return !!entry && isVisible(key) && displayModeFor(layout, entry) !== 'stats'
    }
    if (pictureShowing('flow-summary')) {
      jobs.push(
        api
          .get<{ bucket_hours: number; series: { bucket: string; flows: number; bytes: number }[] }>(
            `/flow/series?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&bucket=hour`,
          )
          .then((r) => {
            if (!cancelled)
              setFlowSeries({
                points: (r.series ?? []).map((p) => ({ date: bucketLabel(p.bucket), value: p.flows })),
                bucketHours: r.bucket_hours ?? 1,
                error: false,
              })
          })
          .catch(() => {
            if (!cancelled) setFlowSeries({ points: [], bucketHours: 1, error: true })
          }),
      )
    }
    if (pictureShowing('syslog-ingest')) {
      jobs.push(
        api
          .listSyslogIngestRollupsPage({ from, to, limit: 1000 })
          .then((page) => {
            if (cancelled) return
            // Bucket hourly, widening so a long range stays at most
            // 168 points. Bounded fetch: at most 1,000 rollup rows,
            // and the widget says so when the range held more.
            const fromMs = new Date(from).getTime()
            const toMs = new Date(to).getTime()
            const spanHours = Math.max(1, (toMs - fromMs) / 3600000)
            const bucketHours = Math.max(1, Math.ceil(spanHours / 168))
            const bucketMs = bucketHours * 3600000
            const buckets = new Map<number, number>()
            for (const r of page.items) {
              const t = new Date(r.minute).getTime()
              if (!Number.isFinite(t)) continue
              const b = fromMs + Math.floor((t - fromMs) / bucketMs) * bucketMs
              buckets.set(b, (buckets.get(b) ?? 0) + (r.count ?? 0))
            }
            const points: { date: string; value: number }[] = []
            for (let b = fromMs; b < toMs; b += bucketMs) {
              points.push({ date: bucketLabel(new Date(b).toISOString()), value: buckets.get(b) ?? 0 })
            }
            setSyslogSeries({
              points,
              bucketHours,
              truncated: (page.total ?? page.items.length) > page.items.length,
              error: false,
            })
          })
          .catch(() => {
            if (!cancelled) setSyslogSeries({ points: [], bucketHours: 1, truncated: false, error: true })
          }),
      )
    }
    // 1.30.20: the seven Deep Discovery method widgets. Each reads
    // its own engine's latest run + that run's result counts (the
    // generic engine router); correlation reads its open conflicts.
    // Fetched only when visible — visible already means permitted.
    // 403 is the engine-off state; no runs is the empty state.
    const ddDefs: { key: string; slug: string; name: string; kindLabels: Record<string, string> }[] = [
      { key: 'neighbours-summary', slug: 'neighbours', name: 'Neighbours', kindLabels: { neighbour: 'Neighbours found', advertisement: 'Advertisements' } },
      { key: 'firewall-summary', slug: 'firewall', name: 'Firewall', kindLabels: { rule: 'Rules found', nat: 'NAT entries', object: 'Objects', vpn: 'VPN tunnels', zone: 'Zones', interface: 'Interfaces', ha: 'HA entries' } },
      { key: 'sweep-summary', slug: 'sweep', name: 'LAN sweep', kindLabels: { alive: 'Live hosts', arp: 'ARP answers', dns: 'DNS answers', netbios: 'NetBIOS answers', dhcp: 'DHCP leases' } },
      { key: 'wmi-summary', slug: 'wmi', name: 'WMI', kindLabels: { os: 'OS / build rows', hardware: 'Hardware rows', nic: 'Network cards', software: 'Software rows', service: 'Services', share: 'Shares', user: 'Users', patch: 'Patches' } },
      { key: 'zeroconf-summary', slug: 'zeroconf', name: 'mDNS / SSDP', kindLabels: { service: 'Services found', device: 'Devices' } },
      { key: 'banner-summary', slug: 'banner', name: 'Banner', kindLabels: { ssh: 'SSH banners', http: 'HTTP banners' } },
    ]
    for (const def of ddDefs) {
      if (!isVisible(def.key)) continue
      jobs.push(
        (async () => {
          const set = (st: SummaryWidgetState) => {
            if (!cancelled) setSummaryWidgets((prev) => ({ ...prev, [def.key]: st }))
          }
          try {
            const runs = asArray<EngineRun>(await listEngineRuns(def.slug, { limit: 1 }))
            const run = runs[0]
            if (!run) {
              set({
                state: 'empty',
                rows: [],
                note:
                  def.key === 'wmi-summary'
                    ? 'No WMI runs yet. WMI needs a Windows account in Settings → Credentials before it can inventory a host.'
                    : `No ${def.name} runs yet.`,
              })
              return
            }
            const when = run.started_at || run.created_at || null
            const rows: { label: string; value: string }[] = [
              { label: 'Latest run', value: run.status || 'unknown' },
              { label: 'When', value: when ? `${formatDateTime(when)} (${ageLabel(when)})` : '—' },
            ]
            let note: string | undefined
            if (def.key === 'firewall-summary') {
              // Counts only — rule contents are never shown here.
              // Per-kind totals (limit 1) so no rule row is read.
              const kinds = Object.keys(def.kindLabels)
              const counts = await Promise.all(
                kinds.map(async (kind) => {
                  const r = await listEngineResults(def.slug, run.id, { kind, limit: 1 }).catch(() => null)
                  return [kind, r ? (r.total ?? r.rows.length) : null] as const
                }),
              )
              for (const [kind, n] of counts) {
                if (n !== null && n > 0) rows.push({ label: def.kindLabels[kind], value: String(n) })
              }
              if (rows.length === 2) rows.push({ label: 'Results in latest run', value: String(run.results_count ?? 0) })
            } else {
              const { rows: results, total } = await listEngineResults(def.slug, run.id, { limit: 1000 })
              const byKind = new Map<string, number>()
              for (const r of results) byKind.set(r.kind, (byKind.get(r.kind) ?? 0) + 1)
              const top = [...byKind.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5)
              for (const [kind, n] of top) {
                rows.push({ label: def.kindLabels[kind] ?? kind, value: String(n) })
              }
              rows.push({ label: 'Results in latest run', value: String(total ?? results.length) })
              if (total !== null && total > results.length)
                note = `Kind counts cover the first ${results.length.toLocaleString('en-GB')} results of the latest run.`
            }
            set({ state: 'ok', rows, note })
          } catch (err) {
            const status = errorStatus(err)
            set({
              state: status === 403 ? 'off' : 'error',
              rows: [],
              note:
                status === 403
                  ? `${def.name} is off — enable it in Settings.`
                  : `${def.name} summary could not be loaded.`,
            })
          }
        })(),
      )
    }
    if (isVisible('correlation-summary')) {
      jobs.push(
        (async () => {
          const set = (st: SummaryWidgetState) => {
            if (!cancelled) setSummaryWidgets((prev) => ({ ...prev, 'correlation-summary': st }))
          }
          try {
            const open = await listCorrelationConflicts({ status: 'open' })
            if (open.length === 0) {
              set({ state: 'empty', rows: [{ label: 'Open conflicts', value: '0' }], note: 'No open conflicts right now.' })
              return
            }
            const byType = new Map<string, number>()
            let oldest: string | null = null
            for (const c of open) {
              byType.set(c.conflict_type, (byType.get(c.conflict_type) ?? 0) + 1)
              if (c.created_at && (!oldest || c.created_at < oldest)) oldest = c.created_at
            }
            const rows = [
              { label: 'Open conflicts', value: String(open.length) },
              ...[...byType.entries()]
                .sort((a, b) => b[1] - a[1])
                .slice(0, 5)
                .map(([t, n]) => ({ label: CONFLICT_TYPE_LABELS[t] ?? t, value: String(n) })),
              { label: 'Oldest open', value: oldest ? `${formatDateTime(oldest)} (${ageLabel(oldest)})` : '—' },
            ]
            set({ state: 'ok', rows })
          } catch (err) {
            const status = errorStatus(err)
            set({
              state: status === 403 ? 'off' : 'error',
              rows: [],
              note: status === 403 ? 'Correlation is off — enable it in Settings.' : 'Correlation summary could not be loaded.',
            })
          }
        })(),
      )
    }
    if (isVisible('ioc-summary')) {
      jobs.push(
        api
          .get<IocSummary>('/ioc/summary')
          .then((r) => {
            if (cancelled) return
            const rows = [
              { label: 'Threat feeds', value: r.enabled ? 'On' : 'Off' },
              { label: 'Indicators cached', value: (r.total_indicators ?? 0).toLocaleString('en-GB') },
              { label: 'Cache', value: durationLabel(r.cache_age_seconds) },
              { label: 'Last pull', value: r.fetched_at ? `${formatDateTime(r.fetched_at)} (${ageLabel(r.fetched_at)})` : 'Never fetched' },
            ]
            const extraRows = (r.feeds ?? []).map((f) => ({
              label: f.name || f.key,
              value: `${(f.count ?? 0).toLocaleString('en-GB')}${f.last_pull ? ` · ${ageLabel(f.last_pull)}` : ''}${f.status ? ` · ${f.status}` : ''}`,
            }))
            setSummaryWidgets((prev) => ({
              ...prev,
              'ioc-summary': {
                state: 'ok',
                rows,
                extraRows,
                note: !r.enabled
                  ? 'Threat feeds are off — counts show what is still cached.'
                  : !r.fetched_at
                    ? 'Threat feeds have never been fetched yet.'
                    : undefined,
              },
            }))
          })
          .catch((err) => {
            if (cancelled) return
            const status = errorStatus(err)
            setSummaryWidgets((prev) => ({
              ...prev,
              'ioc-summary': {
                state: status === 403 ? 'off' : 'error',
                rows: [],
                note: status === 403 ? 'Threat feeds are off — enable them in Settings.' : 'Threat feed summary could not be loaded.',
              },
            }))
          }),
      )
    }
    if (isVisible('topology-summary')) {
      jobs.push(
        api
          .get<{ nodes: { id: string | number; type?: string }[]; edges: { from: string | number; to: string | number }[] }>('/topology')
          .then((r) => {
            if (cancelled) return
            const nodes = r.nodes ?? []
            const edges = r.edges ?? []
            const devices = nodes.filter((n) => n.type !== 'subnet')
            const linked = new Set<string>()
            for (const e of edges) {
              linked.add(String(e.from))
              linked.add(String(e.to))
            }
            const isolated = devices.filter((n) => !linked.has(String(n.id))).length
            setSummaryWidgets((prev) => ({
              ...prev,
              'topology-summary': {
                state: devices.length === 0 ? 'empty' : 'ok',
                rows: [
                  { label: 'Devices on the map', value: String(devices.length) },
                  { label: 'Links', value: String(edges.length) },
                  { label: 'Devices with no links', value: String(isolated) },
                ],
                note:
                  devices.length === 0
                    ? 'No devices on the map yet — run a scan to populate the inventory.'
                    : nodes.length >= 200
                      ? 'The map is capped at 200 nodes — counts cover the nodes shown.'
                      : undefined,
              },
            }))
          })
          .catch((err) => {
            if (cancelled) return
            const status = errorStatus(err)
            setSummaryWidgets((prev) => ({
              ...prev,
              'topology-summary': {
                state: status === 403 ? 'off' : 'error',
                rows: [],
                note: status === 403 ? 'Network map is off — enable it in Settings.' : 'Network map summary could not be loaded.',
              },
            }))
          }),
      )
    }
    if (isVisible('kpi-unknown-devices')) {
      jobs.push(
        api
          .getPage<Device>('/devices?trusted=false&limit=1')
          .catch(() => null)
          .then((unk) => {
            if (!cancelled) setUnknownCount(unk?.total ?? null)
          }),
      )
    }
    if (isVisible('kpi-total-devices') || isVisible('kpi-active-hosts')) {
      jobs.push(
        api
          .getPage<Device>(`/devices?limit=1&${q}`)
          .catch(() => null)
          .then((p) => {
            if (!cancelled) setDevicesInRange(p?.total ?? null)
          }),
      )
    }
    if (isVisible('kpi-open-ports')) {
      jobs.push(
        api
          .getPage(`/ports?limit=1&${q}`)
          .catch(() => null)
          .then((p) => {
            if (!cancelled) setPortsInRange(p?.total ?? null)
          }),
      )
    }
    if (isVisible('activity-feed')) {
      jobs.push(
        Promise.all([
          api.get(`/findings?severity=critical&limit=5&${q}`).catch(() => [] as Finding[]),
          api.get(`/findings?severity=high&limit=5&${q}`).catch(() => [] as Finding[]),
        ]).then(([c, h]) => {
          if (cancelled) return
          setTopFindings(
            [...asArray<Finding>(c), ...asArray<Finding>(h)]
              .sort((a, b) => new Date(b.matched_at || b.created_at || 0).getTime() - new Date(a.matched_at || a.created_at || 0).getTime())
              .slice(0, 5),
          )
        }),
      )
    }
    Promise.all(jobs)
      .catch((e) => {
        if (!cancelled) setError(getErrorMessage(e))
      })
      .finally(() => {
        if (!cancelled && needStats) setLoading(false)
      })
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [widgets, rangeKey])

  // Port-change history for the activity feed: the 5 most recently seen
  // devices, 5 events each (bounded), merged newest-first, in range.
  useEffect(() => {
    if (!isVisible('activity-feed')) {
      setFeedLoading(false)
      return
    }
    if (devices.length === 0) {
      setFeedLoading(false)
      return
    }
    let cancelled = false
    const q = `from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`
    const latestFive = [...devices]
      .sort((a, b) => new Date(b.last_seen || 0).getTime() - new Date(a.last_seen || 0).getTime())
      .slice(0, 5)
    Promise.all(
      latestFive.map((d) =>
        api
          .get(`/devices/${d.id}/history?limit=5&${q}`)
          .then((h) => asArray<DeviceHistoryEvent>(h).map((event) => ({ event, device: d })))
          .catch(() => [] as { event: DeviceHistoryEvent; device: Device }[]),
      ),
    ).then((chunks) => {
      if (cancelled) return
      const merged = chunks
        .flat()
        .sort((a, b) => new Date(b.event.created_at || 0).getTime() - new Date(a.event.created_at || 0).getTime())
        .slice(0, 6)
      setHistoryFeed(merged)
      setFeedLoading(false)
    })
    return () => {
      cancelled = true
    }
  }, [devices, isVisible, from, to])

  const trend = stats?.discovery_trend ?? [] // server-side: devices first_seen per day over the range (1.13.0)
  const hasTrendData = trend.some((p) => p.count > 0)

  const topService = services.length ? [...services].sort((a, b) => b.count - a.count)[0] : null
  const totalScansInRange = stats ? stats.completed_scans + stats.failed_scans + stats.running_scans : 0
  const totalScansAllTime = statsAllTime ? statsAllTime.completed_scans + statsAllTime.failed_scans + statsAllTime.running_scans : null
  const worst = worstSeverity(findingsSummary)
  const vulnAccent = worst ? SEVERITY_HEX[worst] : '#0d9488'
  const findingsBySource = summaryBySource(findingsSummary)
  const postureHistoryInRange = useMemo(() => {
    if (!posture) return []
    const fromMs = new Date(from).getTime()
    const toMs = new Date(to).getTime()
    return posture.history.filter((h) => {
      if (!h.computed_at) return true
      const t = new Date(h.computed_at).getTime()
      return t >= fromMs && t < toMs
    })
  }, [posture, from, to])

  const feed: FeedItem[] = useMemo(() => {
    const items: FeedItem[] = []
    for (const s of asArray<Scan>(stats?.recent_scans).slice(0, 5)) {
      items.push({
        key: `scan-${s.id}`,
        kind: 'scan',
        time: s.created_at || '',
        title: scanTargets(s),
        sub: `Scan · ${s.scan_type || 'scan'}${s.hosts_discovered !== undefined ? ` · ${s.hosts_discovered} host${s.hosts_discovered === 1 ? '' : 's'}` : ''}${s.ports_found !== undefined ? ` · ${s.ports_found} port${s.ports_found === 1 ? '' : 's'}` : ''}`,
        to: `/scans/${s.id}`,
        dot: '#0d9488',
        badge: <Badge color={statusColor(s.status)}>{s.status}</Badge>,
      })
    }
    for (const { event, device } of historyFeed) {
      items.push({
        key: `hist-${event.id ?? `${device.id}-${event.created_at}`}`,
        kind: 'history',
        time: event.created_at || '',
        title: event.description || event.event_type,
        sub: `${device.hostname || device.ip} · ${event.event_type}${event.port ? ` · port ${event.port}${event.protocol ? `/${event.protocol}` : ''}` : ''}`,
        to: `/devices/${device.id}`,
        dot: '#0284c7',
        badge: <Badge color={historyBadgeColor(event.event_type)}>{event.event_type}</Badge>,
      })
    }
    for (const f of topFindings) {
      items.push({
        key: `finding-${f.id}`,
        kind: 'finding',
        time: f.matched_at || f.created_at || '',
        title: f.name,
        sub: `${f.host || '—'}${f.port ? `:${f.port}` : ''} · ${f.template_id} · ${sourceLabel(f.source || 'nuclei')}`,
        to: `/vulnerabilities?search=${encodeURIComponent(f.template_id)}`,
        dot: SEVERITY_HEX[(f.severity || '').toLowerCase()] || '#64748b',
        badge: <SeverityBadge severity={f.severity} />,
      })
    }
    return items
      .sort((a, b) => new Date(b.time || 0).getTime() - new Date(a.time || 0).getTime())
      .slice(0, 10)
  }, [stats, historyFeed, topFindings])

  function badgeFor(w: WidgetEntry): string | null {
    if (w.kind === 'tool') return null
    if (w.kind === 'range-aware') return `In range: ${rangeLabel}`
    return 'Live now'
  }

  function cardProps(w: WidgetEntry, zone: 'kpi' | 'cards') {
    return {
      label: w.label,
      badge: badgeFor(w),
      pastRangeNote: w.kind === 'current-state' && rangeEndsInPast,
      size: w.size,
      allowedSizes: w.sizes,
      canCustomise,
      isKpi: KPI_KEYS.includes(w.key),
      columns: effectiveColumns,
      draggable: canCustomise,
      dragging: dragKey === w.key,
      dropTarget: dropKey === w.key,
      onGripPointerDown: (e: ReactPointerEvent) => startDrag(w.key, zone, e),
      dataKey: w.key,
      dataZone: zone,
      textSize: textSizeFor(layout, w.key),
      onTextSizeChange: (s: TextSize) => changeTextSize(w.key, s),
      displayMode: displayModeFor(layout, w),
      displayModes: entryModes(w),
      onDisplayModeChange: (m: DisplayMode) => changeDisplayMode(w.key, m),
      chartType: chartTypeFor(layout, w),
      chartTypes: entryChartTypes(w),
      onChartTypeChange: (c: ChartType) => changeChartType(w.key, c),
      onSizeChange: (s: [number, number]) => changeSize(w.key, s),
      onRename: (label: string) => renameWidget(w.key, label),
    }
  }

  /** The numbers behind a chart (1.24.0, brief §3 D2/D7): the same
   *  aggregates the chart already receives, rendered as plain rows.
   *  The empty state is the chart's own EmptyState, passed in. */
  function StatsRows({ rows }: { rows: { label: string; value: string }[] }) {
    return (
      <ul className="divide-y divide-slate-100 dark:divide-slate-800">
        {rows.map((r) => (
          <li key={r.label} className="flex items-center justify-between gap-3 px-5 py-2 text-sm">
            <span className="min-w-0 truncate font-medium">{r.label}</span>
            <span className="shrink-0 font-semibold tabular-nums">{r.value}</span>
          </li>
        ))}
      </ul>
    )
  }

  /** One chart widget's body for a display mode (1.24.0, brief §3):
   *  graphical = the chart; stats = the numbers list; both = the
   *  list above the chart. No data shows the chart's own empty
   *  state in every mode. */
  function chartBody(
    mode: DisplayMode,
    hasData: boolean,
    chartEl: ReactNode,
    rows: { label: string; value: string }[],
    emptyEl: ReactNode,
  ) {
    if (!hasData) return <div className="p-4">{emptyEl}</div>
    if (mode === 'stats') return <StatsRows rows={rows} />
    if (mode === 'both')
      return (
        <>
          <StatsRows rows={rows} />
          <div className="p-4">{chartEl}</div>
        </>
      )
    return <div className="p-4">{chartEl}</div>
  }

  /** One time series in the chosen form (1.30.20): trend = area,
   *  line = the same points joined, bar = one bar per bucket. */
  function seriesChart(
    chart: ChartType | null,
    points: { date: string; value: number }[],
    name: string,
    tick: number,
    domain?: [number | 'auto', number | 'auto'],
    heightClass?: string,
  ) {
    if (chart === 'bar')
      return <GenericBarChart data={points.map((pt) => ({ label: pt.date, value: pt.value }))} name={name} fontSize={tick} heightClass={heightClass} />
    if (chart === 'line')
      return <GenericLineChart data={points} name={name} fontSize={tick} domain={domain ?? ['auto', 'auto']} heightClass={heightClass} />
    return <GenericTrendChart data={points} name={name} fontSize={tick} domain={domain} heightClass={heightClass} />
  }

  /** One categorical breakdown in the chosen form (1.30.20): pie
   *  (share of the whole) or bar (one bar per category), keeping
   *  the same click-through either way. */
  function categoryChart(
    chart: ChartType | null,
    data: { label: string; value: number }[],
    tick: number,
    onSelect?: (label: string) => void,
    colours?: string[],
  ) {
    if (chart === 'pie')
      return <GenericPieChart data={data} colours={colours} onSelect={onSelect} fontSize={tick} />
    return <GenericBarChart data={data} colours={colours} onSelect={onSelect} fontSize={tick} />
  }

  /** A 1.30.20 summary widget body: loading, then rows + honest
   *  note + View link; off/empty/error are words, never zeros. */
  function summaryBody(key: string, viewTo: string, viewLabel: string) {
    const st = summaryWidgets[key]
    if (!st) return <p className="p-5 text-sm text-slate-500 dark:text-slate-400">Loading…</p>
    return (
      <div className="space-y-3 p-5">
        {st.rows.length > 0 && <StatsRows rows={st.rows} />}
        {st.extraRows && st.extraRows.length > 0 && <StatsRows rows={st.extraRows} />}
        {st.note && <p className="text-xs text-slate-500 dark:text-slate-400">{st.note}</p>}
        <Link to={viewTo} className="inline-block text-sm font-medium text-teal-600 hover:underline">
          {viewLabel} →
        </Link>
      </div>
    )
  }

  function renderZoneB(w: WidgetEntry) {
    const props = cardProps(w, 'cards')
    const mode = displayModeFor(layout, w)
    const chart = chartTypeFor(layout, w)
    const tick = TEXT_SIZE_SCALE[textSizeFor(layout, w.key)].tick
    switch (w.key) {
      case 'posture': {
        if (!posture) return null
        const scale = TEXT_SIZE_SCALE[textSizeFor(layout, w.key)]
        const lastFive = [...posture.history]
          .sort((a, b) => new Date(b.computed_at || 0).getTime() - new Date(a.computed_at || 0).getTime())
          .slice(0, 5)
        const posturePoints = [...postureHistoryInRange]
          .reverse()
          .map((h) => ({ date: (h.computed_at || '').slice(0, 16).replace('T', ' '), value: h.score }))
        const postureChart =
          postureHistoryInRange.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">No score history yet — history is recorded whenever a scan completes.</p>
          ) : chart === 'line' || chart === 'bar' ? (
            seriesChart(chart, posturePoints, 'Score', tick, [0, 100], 'h-48')
          ) : (
            <PostureHistoryChart history={postureHistoryInRange} fontSize={tick} />
          )
        const scoreBlock = (
          <div>
            <p className="text-sm font-medium text-slate-500 dark:text-slate-400">Security posture — network score</p>
            <p className="mt-1 flex items-baseline gap-2">
              <span className={`${scale.postureScore} font-bold tabular-nums`} style={{ color: SCORE_COLORS[posture.band] }}>
                {posture.score}
              </span>
              <span className={`${scale.postureBand} text-slate-500`}>/ 100 · {SCORE_LABELS[posture.band]}</span>
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Mean of {posture.device_count} device score{posture.device_count === 1 ? '' : 's'}
              {posture.devices.length > 0 && posture.devices[0].score < 100
                ? ` · lowest: ${posture.devices[0].ip} (${posture.devices[0].score})`
                : ' · no issues found yet'}
            </p>
            <div className="mt-2">
              <ScoreExplainer />
            </div>
          </div>
        )
        return (
          <WidgetCard key={w.key} {...props} secondBadge={`In range: ${rangeLabel}`}>
            {mode === 'graphical' ? (
              <div className="p-5">
                <p className="mb-1 text-xs font-medium text-slate-500 dark:text-slate-400">Score history (recorded when scans complete)</p>
                {postureChart}
                <Link to="/topology" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline dark:text-teal-400">
                  View topology map →
                </Link>
              </div>
            ) : mode === 'stats' ? (
              <div className="p-5">
                {scoreBlock}
                <div className="mt-3">
                  {lastFive.length ? (
                    <StatsRows
                      rows={lastFive.map((h) => ({
                        label: formatDateTime(h.computed_at || ''),
                        value: String(h.score),
                      }))}
                    />
                  ) : (
                    <p className="text-sm text-slate-500 dark:text-slate-400">No score history yet — history is recorded whenever a scan completes.</p>
                  )}
                </div>
                <Link to="/topology" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline dark:text-teal-400">
                  View topology map →
                </Link>
              </div>
            ) : (
              <div className="p-5">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  {scoreBlock}
                  <div className="w-full max-w-md">
                    <p className="mb-1 text-xs font-medium text-slate-500 dark:text-slate-400">Score history (recorded when scans complete)</p>
                    {postureChart}
                  </div>
                </div>
                <Link to="/topology" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline dark:text-teal-400">
                  View topology map →
                </Link>
              </div>
            )}
          </WidgetCard>
        )
      }
      case 'vuln-summary':
        if (!findingsSummary) return null
        return (
          <WidgetCard key={w.key} {...props}>
            <div className="space-y-3 p-5">
              {findingsSummary.total > 0 ? (
                <>
                  <FindingsSummaryCards summary={findingsSummary} />
                  <FindingsBySourceCards summary={findingsSummary} />
                </>
              ) : (
                <EmptyState
                  title="No vulnerabilities found yet"
                  sub="No findings have been recorded. Run a scan with “Include vulnerability scan (Nuclei)” enabled, or add the ZAP website check or Metasploit exploit checks."
                  action={newScanAction}
                />
              )}
              <Link to="/vulnerabilities" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View all findings →
              </Link>
            </div>
          </WidgetCard>
        )
      case 'chart-hosts-discovered':
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              hasTrendData,
              chart === 'trend' || !chart ? (
                <TrendChart data={trend} fontSize={tick} />
              ) : (
                seriesChart(chart, trend.map((pt) => ({ date: pt.date, value: pt.count })), 'Hosts discovered', tick)
              ),
              trend.map((p) => ({ label: p.date, value: `${p.count} host${p.count === 1 ? '' : 's'}` })),
              <EmptyState title="No discovery data yet" sub="Run a scan to populate the trend." />,
            )}
          </WidgetCard>
        )
      case 'chart-top-ports':
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              !!(stats && stats.top_ports.length),
              chart === 'pie' ? (
                <GenericPieChart
                  data={(stats?.top_ports ?? []).slice(0, 10).map((pt) => ({ label: `Port ${pt.port}`, value: pt.count }))}
                  fontSize={tick}
                  onSelect={(label) => navigate(`/ports?port=${label.replace('Port ', '')}`)}
                />
              ) : (
                <TopPortsChart data={(stats?.top_ports ?? []).slice(0, 10)} fontSize={tick} onSelect={(port) => navigate(`/ports?port=${port}`)} />
              ),
              (stats?.top_ports ?? []).slice(0, 10).map((p) => ({ label: `Port ${p.port}`, value: `${p.count} host${p.count === 1 ? '' : 's'}` })),
              <EmptyState title="No open ports yet" sub="Run a scan to discover open ports." />,
            )}
          </WidgetCard>
        )
      case 'chart-os':
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              !!(stats && stats.os_distribution.length),
              chart === 'bar' ? (
                <GenericBarChart
                  data={(stats?.os_distribution ?? []).map((o) => ({ label: o.os, value: o.count }))}
                  fontSize={tick}
                  onSelect={(os) => navigate(`/inventory?os=${encodeURIComponent(os)}`)}
                />
              ) : (
                <OsPieChart data={stats?.os_distribution ?? []} fontSize={tick} onSelect={(os) => navigate(`/inventory?os=${encodeURIComponent(os)}`)} />
              ),
              (stats?.os_distribution ?? []).map((o) => ({ label: o.os, value: String(o.count) })),
              <EmptyState title="No OS data yet" sub="Enable OS detection in a scan profile." />,
            )}
          </WidgetCard>
        )
      case 'chart-scan-outcomes':
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              !!(stats && stats.completed_scans + stats.failed_scans + stats.running_scans > 0),
              chart === 'bar' ? (
                <GenericBarChart
                  data={[
                    { label: 'Completed', value: stats?.completed_scans ?? 0 },
                    { label: 'Failed', value: stats?.failed_scans ?? 0 },
                    { label: 'Running', value: stats?.running_scans ?? 0 },
                  ]}
                  colours={['#22c55e', '#ef4444', '#f59e0b']}
                  fontSize={tick}
                />
              ) : (
                <OutcomeChart completed={stats?.completed_scans ?? 0} failed={stats?.failed_scans ?? 0} running={stats?.running_scans ?? 0} fontSize={tick} />
              ),
              [
                { label: 'Completed', value: String(stats?.completed_scans ?? 0) },
                { label: 'Failed', value: String(stats?.failed_scans ?? 0) },
                { label: 'Running', value: String(stats?.running_scans ?? 0) },
              ],
              <EmptyState title="No scans yet" sub="Start your first scan to see outcomes here." />,
            )}
          </WidgetCard>
        )
      case 'chart-severity-donut':
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              !!(findingsSummary && findingsSummary.total > 0),
              chart === 'bar' ? (
                <GenericBarChart
                  data={(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => ({
                    label: sev[0].toUpperCase() + sev.slice(1),
                    value: findingsSummary?.[sev] ?? 0,
                  }))}
                  colours={(['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => SEVERITY_HEX[sev])}
                  fontSize={tick}
                  onSelect={(label) => navigate(`/vulnerabilities?severity=${label.toLowerCase()}`)}
                />
              ) : (
                <SeverityDonut summary={findingsSummary!} fontSize={tick} onSelect={(sev) => navigate(`/vulnerabilities?severity=${sev}`)} />
              ),
              findingsSummary
                ? [
                    { label: 'Critical', value: String(findingsSummary.critical) },
                    { label: 'High', value: String(findingsSummary.high) },
                    { label: 'Medium', value: String(findingsSummary.medium) },
                    { label: 'Low', value: String(findingsSummary.low) },
                    { label: 'Info', value: String(findingsSummary.info ?? 0) },
                  ]
                : [],
              <EmptyState
                title="No vulnerabilities found yet"
                sub="No findings have been recorded. Run a scan with “Include vulnerability scan (Nuclei)” enabled, or add the ZAP website check or Metasploit exploit checks."
                action={newScanAction}
              />,
            )}
          </WidgetCard>
        )
      case 'chart-top-services': {
        const topServices = [...services].sort((a, b) => b.count - a.count).slice(0, 10)
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              topServices.length > 0,
              chart === 'pie' ? (
                <GenericPieChart
                  data={topServices.map((sv) => ({ label: sv.service, value: sv.count }))}
                  fontSize={tick}
                  onSelect={(service) => navigate(`/services?service=${encodeURIComponent(service)}`)}
                />
              ) : (
                <TopServicesChart data={topServices} fontSize={tick} onSelect={(service) => navigate(`/services?service=${encodeURIComponent(service)}`)} />
              ),
              topServices.map((s) => ({ label: s.service, value: `${s.count} host${s.count === 1 ? '' : 's'}` })),
              <EmptyState title="No services discovered yet" sub="Run a scan with service detection enabled." />,
            )}
          </WidgetCard>
        )
      }
      case 'activity-feed':
        return (
          <WidgetCard key={w.key} {...props}>
            {feedLoading ? (
              <div className="space-y-3 p-5">
                {Array.from({ length: 5 }).map((_, i) => (
                  <Skeleton key={i} className="h-10" />
                ))}
              </div>
            ) : feed.length ? (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {feed.map((item) => (
                  <li key={item.key} className="flex items-start gap-3 px-5 py-3 text-sm">
                    <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: item.dot }} aria-hidden="true" />
                    <div className="min-w-0 flex-1">
                      <Link to={item.to} className="block truncate font-medium hover:text-teal-600">
                        {item.title}
                      </Link>
                      <p className="truncate text-xs text-slate-500 dark:text-slate-400">{item.sub}</p>
                    </div>
                    <span className="flex shrink-0 flex-col items-end gap-1">
                      {item.badge}
                      <span className="text-xs text-slate-500">{formatDateTime(item.time)}</span>
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState
                title="No recent activity yet"
                sub="Scans, port changes and new findings will appear here once activity is recorded."
                action={newScanAction}
              />
            )}
            <div className="border-t border-slate-200 px-5 py-3 dark:border-slate-800">
              <Link to="/history" className="text-sm font-medium text-teal-600 hover:underline">
                View all scans →
              </Link>
            </div>
          </WidgetCard>
        )
      case 'latest-devices': {
        const latest = asArray<Device>(stats?.latest_devices)
        return (
          <WidgetCard key={w.key} {...props}>
            {latest.length ? (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {latest.slice(0, 5).map((d) => (
                  <li key={String(d.id)} className="flex items-center justify-between gap-3 px-5 py-3 text-sm">
                    <Link to={`/devices/${d.id}`} className="min-w-0 truncate font-medium hover:text-teal-600">
                      {d.hostname || d.ip}
                      <span className="ml-2 text-xs text-slate-500">{d.ip}</span>
                    </Link>
                    <span className="flex shrink-0 items-center gap-2">
                      <span className="text-xs text-slate-500">{d.os_name || 'Unknown OS'}</span>
                      <Badge color={statusColor(d.status)}>{d.status}</Badge>
                    </span>
                  </li>
                ))}
              </ul>
            ) : (
              <EmptyState title="No devices discovered yet" sub="Run a scan to populate the inventory." />
            )}
            <div className="border-t border-slate-200 px-5 py-3 dark:border-slate-800">
              <Link to="/inventory" className="text-sm font-medium text-teal-600 hover:underline">
                View inventory →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      case 'engine-status':
        return (
          <WidgetCard key={w.key} {...props}>
            <EngineStatusWidget from={from} to={to} />
          </WidgetCard>
        )
      case 'netbox-lookup':
        return (
          <WidgetCard key={w.key} {...props}>
            <NetBoxLookupWidget />
          </WidgetCard>
        )
      case 'netbox-writeback':
        return (
          <WidgetCard key={w.key} {...props}>
            <NetBoxWritebackWidget />
          </WidgetCard>
        )
      case 'radius-server':
        return (
          <WidgetCard key={w.key} {...props}>
            <RadiusServerWidget />
          </WidgetCard>
        )
      case 'tacacs-server':
        return (
          <WidgetCard key={w.key} {...props}>
            <TacacsServerWidget />
          </WidgetCard>
        )
      case 'master-scan-progress':
        return (
          <WidgetCard key={w.key} {...props}>
            <MasterScanProgressWidget from={from} to={to} />
          </WidgetCard>
        )
      case 'patch-status': {
        if (!patchSummary) return null
        const counts = patchSummary.counts ?? {}
        const rows = PATCH_STATES.map((st) => ({
          label: PATCH_STATE_LABELS[st],
          value: String(counts[st] ?? 0),
        }))
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              true,
              categoryChart(chart, rows.map((r) => ({ label: r.label, value: Number(r.value) })), tick),
              rows,
              <EmptyState title="No patch data yet" />,
            )}
            <div className="space-y-3 px-5 pb-5">
              <div className="flex flex-wrap gap-1.5">
                {PATCH_STATES.map((st) => (
                  <Link key={st} to={`/patches?state=${st}`} title={`Show ${PATCH_STATE_LABELS[st].toLowerCase()} devices`}>
                    <PatchStateBadge state={st} />
                  </Link>
                ))}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {patchSummary.devices_with_signals != null && patchSummary.devices_total != null
                  ? `${patchSummary.devices_with_signals} of ${patchSummary.devices_total} devices have version data`
                  : 'No version data yet'}
                {patchSummary.advisories_as_of ? ` · Advisories checked ${formatDateTime(patchSummary.advisories_as_of)}` : ''}
              </p>
              <Link to="/patches" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View patch tracking →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      case 'config-drift-summary': {
        if (!driftSummary) return null
        const counts = driftSummary.counts
        const rows = (['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => ({
          label: DRIFT_STATE_LABELS[sev],
          value: String(counts[sev] ?? 0),
        }))
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(
              mode,
              true,
              categoryChart(
                chart,
                rows.map((r) => ({ label: r.label, value: Number(r.value) })),
                tick,
                undefined,
                (['critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => SEVERITY_HEX[sev]),
              ),
              rows,
              <EmptyState title="No drift data yet" />,
            )}
            <div className="space-y-3 px-5 pb-5">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {driftSummary.devices} device{driftSummary.devices === 1 ? '' : 's'} with open drift findings
                {driftSummary.total > 0 ? ` (of ${driftSummary.total} collected)` : ''}
              </p>
              <Link to="/config-drift" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View config drift →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      case 'syslog-ingest': {
        if (!syslogStatus && !syslogOverview) return null
        const sources = syslogStatus?.sources ?? []
        const up = sources.filter((s) => s.enabled && s.status === 'ok').length
        const down = sources.filter((s) => s.enabled && s.status !== 'ok').length
        const disabled = sources.filter((s) => !s.enabled).length
        const rows = [
          { label: 'Sources up', value: String(up) },
          { label: 'Sources down', value: String(down) },
          { label: 'Active alerts (24h)', value: String(syslogOverview?.active_alerts ?? 0) },
          { label: 'Reviews pending', value: String(syslogOverview?.pending_reviews ?? 0) },
        ]
        const chartEl = syslogSeries?.error ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">Messages chart could not be loaded for the selected range.</p>
        ) : syslogSeries && syslogSeries.points.some((pt) => pt.value > 0) ? (
          seriesChart(chart, syslogSeries.points, 'Messages', tick)
        ) : (
          <p className="text-sm text-slate-500 dark:text-slate-400">No messages in the selected range.</p>
        )
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(mode, true, chartEl, rows, <EmptyState title="No syslog data yet" />)}
            <div className="space-y-3 px-5 pb-5">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {syslogStatus?.enabled ? 'Receiver enabled' : 'Receiver disabled'}
                {disabled > 0 ? ` · ${disabled} source${disabled === 1 ? '' : 's'} disabled` : ''}
                {syslogStatus?.receiver?.received != null ? ` · ${syslogStatus.receiver.received.toLocaleString('en-GB')} messages received` : ''}
              </p>
              {mode !== 'stats' && syslogSeries && !syslogSeries.error && (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Messages per {syslogSeries.bucketHours === 1 ? 'hour' : `${syslogSeries.bucketHours} hours`} in the selected range.
                  {syslogSeries.truncated ? ' Based on the newest 1,000 rollup rows in range — totals may be incomplete.' : ''}
                </p>
              )}
              <Link to="/syslog-ingest" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View syslog ingest →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      case 'flow-summary': {
        if (!flowSummary) return null
        const rows = [
          { label: 'Flows in the last hour', value: String(flowSummary.flowsLastHour ?? 0) },
          ...flowSummary.topTalkers.map((t) => ({ label: t.ip, value: String(t.count) })),
        ]
        const chartEl = flowSeries?.error ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">Flow chart could not be loaded for the selected range.</p>
        ) : flowSeries && flowSeries.points.some((pt) => pt.value > 0) ? (
          seriesChart(chart, flowSeries.points, 'Flows', tick)
        ) : (
          <p className="text-sm text-slate-500 dark:text-slate-400">No flows in the selected range.</p>
        )
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(mode, true, chartEl, rows, <EmptyState title="No flow data yet" />)}
            <div className="space-y-3 px-5 pb-5">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Top talkers are the busiest source IPs in the newest 500 records.
              </p>
              {mode !== 'stats' && flowSeries && !flowSeries.error && (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  Flows per {flowSeries.bucketHours === 1 ? 'hour' : `${flowSeries.bucketHours} hours`} in the selected range.
                </p>
              )}
              <Link to="/flow" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View flow records →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      // 1.30.5 NetFlow widgets (brief §5.3): four widgets ADDITIONAL
      // to flow-summary, fed by one GET /traffic/overview (24h).
      // Chart form (1.30.20 picker): talkers/apps/domains bar or
      // pie, over-time trend/line/bar (line default preserved).
      // Display mode comes from the layout via chartBody.
      case 'traffic-top-talkers': {
        if (!trafficOverview) return null
        const rows = trafficOverview.top_talkers.slice(0, 5).map((t) => ({
          label: t.device_name || t.src_ip, value: fmtBytes(t.bytes),
        }))
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(mode, rows.length > 0,
              categoryChart(chart, trafficOverview.top_talkers.slice(0, 8).map((t) => ({ label: t.device_name || t.src_ip, value: t.bytes })), tick),
              rows,
              <EmptyState title="No traffic in the last 24 hours" />)}
            <div className="px-5 pb-4">
              <Link to="/traffic" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View traffic →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      case 'traffic-top-apps': {
        if (!trafficOverview) return null
        const rows = trafficOverview.top_apps.slice(0, 5).map((a) => ({
          label: a.app_label, value: fmtBytes(a.bytes),
        }))
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(mode, rows.length > 0,
              categoryChart(chart, trafficOverview.top_apps.slice(0, 8).map((a) => ({ label: a.app_label, value: a.bytes })), tick),
              rows,
              <EmptyState title="No applications in the last 24 hours" />)}
            <div className="px-5 pb-4">
              <Link to="/traffic" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View traffic →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      case 'traffic-over-time': {
        if (!trafficOverview) return null
        const rows = trafficOverview.series.slice(-5).map((p) => ({
          label: p.bucket, value: fmtBytes(p.bytes),
        }))
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(mode, trafficOverview.series.length > 0,
              seriesChart(chart, trafficOverview.series.map((p) => ({ date: bucketLabel(p.bucket), value: p.bytes })), 'Bytes', tick),
              rows,
              <EmptyState title="No traffic in the last 24 hours" />)}
            <div className="px-5 pb-4">
              <Link to="/traffic" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View traffic →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      case 'traffic-top-domains': {
        if (!trafficOverview) return null
        const rows = trafficOverview.top_domains.slice(0, 5).map((d) => ({
          label: d.domain, value: fmtBytes(d.bytes),
        }))
        return (
          <WidgetCard key={w.key} {...props}>
            {chartBody(mode, rows.length > 0,
              categoryChart(chart, trafficOverview.top_domains.slice(0, 8).map((d) => ({ label: d.domain, value: d.bytes })), tick),
              rows,
              <EmptyState title="No domains matched in the last 24 hours" />)}
            <div className="px-5 pb-4">
              <Link to="/traffic" className="inline-block text-sm font-medium text-teal-600 hover:underline">
                View traffic →
              </Link>
            </div>
          </WidgetCard>
        )
      }
      // 1.30.20: Deep Discovery method widgets + threat feeds +
      // network map. Data/state come from summaryWidgets (fetched
      // only when visible/permitted); each links to its page.
      case 'neighbours-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/neighbours', 'View neighbours')}
          </WidgetCard>
        )
      case 'firewall-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/firewall-engine', 'View firewall')}
          </WidgetCard>
        )
      case 'sweep-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/sweep', 'View LAN sweep')}
          </WidgetCard>
        )
      case 'wmi-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/wmi', 'View WMI')}
          </WidgetCard>
        )
      case 'zeroconf-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/zeroconf', 'View mDNS / SSDP')}
          </WidgetCard>
        )
      case 'banner-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/banner', 'View banner')}
          </WidgetCard>
        )
      case 'correlation-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/correlation', 'View correlation')}
          </WidgetCard>
        )
      case 'ioc-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/cve-watch', 'View CVE watch')}
          </WidgetCard>
        )
      case 'topology-summary':
        return (
          <WidgetCard key={w.key} {...props}>
            {summaryBody(w.key, '/topology', 'View topology')}
          </WidgetCard>
        )
      case 'upcoming-scans':
        return (
          <WidgetCard key={w.key} {...props}>
            <UpcomingScansWidget />
          </WidgetCard>
        )
      default:
        // Engine summary widgets (1.17.7): one card per engine tab,
        // fetching its own summary for the tab's range.
        if (w.key.startsWith('engine-') && w.key.endsWith('-summary')) {
          const slug = w.key.slice('engine-'.length, -'-summary'.length)
          return (
            <WidgetCard key={w.key} {...props}>
              <div className="p-5">
                <EngineSummary slug={slug} from={from} to={to} />
              </div>
            </WidgetCard>
          )
        }
        return null
    }
  }

  function renderKpi(w: WidgetEntry) {
    const props = cardProps(w, 'kpi')
    const scale = TEXT_SIZE_SCALE[textSizeFor(layout, w.key)]
    // Compact KPI card (1.17.4, brief §3.4): tighter padding, smaller
    // number, one truncated sub-line — the size menu is gone (the
    // WidgetCard renders a pencil rename instead for KPIs).
    // Wide [2,1] (1.24.0, brief §4 D4): number + icon on the left,
    // sub-line / delta / link stacked on the right.
    const wide = w.size[0] >= 2
    const body = (value: number | string, sub: string, icon: string, accent: string, to: string, delta?: { text: string; tone: 'good' | 'bad' | 'neutral' }) =>
      wide ? (
        <div className="flex h-full gap-3 px-3 py-2">
          <div className="flex shrink-0 flex-col items-start gap-1">
            <p className={`${scale.kpiValue} font-bold tabular-nums`}>{value}</p>
            <KpiIcon name={icon} color={accent} />
          </div>
          <div className="flex min-w-0 flex-1 flex-col">
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400" title={sub}>{sub}</p>
            {delta && (
              <p className={`mt-0.5 text-xs font-medium tabular-nums ${delta.tone === 'good' ? 'text-emerald-600 dark:text-emerald-400' : delta.tone === 'bad' ? 'text-red-600 dark:text-red-400' : 'text-slate-500 dark:text-slate-400'}`}>
                {delta.text}
              </p>
            )}
            <Link to={to} className="mt-auto pt-1 text-xs font-medium text-teal-600 hover:underline dark:text-teal-400">
              View →
            </Link>
          </div>
        </div>
      ) : (
        <div className="flex h-full flex-col px-3 py-2">
          <div className="flex items-start justify-between gap-2">
            <p className={`${scale.kpiValue} font-bold tabular-nums`}>{value}</p>
            <KpiIcon name={icon} color={accent} />
          </div>
          <p className="mt-1 truncate text-xs text-slate-500 dark:text-slate-400" title={sub}>{sub}</p>
          {delta && (
            <p className={`mt-0.5 text-xs font-medium tabular-nums ${delta.tone === 'good' ? 'text-emerald-600 dark:text-emerald-400' : delta.tone === 'bad' ? 'text-red-600 dark:text-red-400' : 'text-slate-500 dark:text-slate-400'}`}>
              {delta.text}
            </p>
          )}
          <Link to={to} className="mt-auto pt-1 text-xs font-medium text-teal-600 hover:underline dark:text-teal-400">
            View →
          </Link>
        </div>
      )
    if (!stats && w.key !== 'kpi-vulnerabilities' && w.key !== 'kpi-unknown-devices') return null
    switch (w.key) {
      case 'kpi-total-devices':
        return (
          <WidgetCard key={w.key} {...props}>
            {body(stats!.total_devices, `${stats!.active_hosts} active (${stats!.total_devices ? Math.round((stats!.active_hosts / stats!.total_devices) * 100) : 0}% of inventory)${devicesInRange !== null ? ` · ${devicesInRange} first seen in ${rangeLabel.toLowerCase()}` : ''}`, 'devices', '#0d9488', '/inventory')}
          </WidgetCard>
        )
      case 'kpi-active-hosts':
        return (
          <WidgetCard key={w.key} {...props}>
            {body(stats!.active_hosts, devicesInRange !== null ? `${devicesInRange} first seen in ${rangeLabel.toLowerCase()}` : 'Hosts seen recently', 'active', '#16a34a', '/inventory?status=active')}
          </WidgetCard>
        )
      case 'kpi-open-ports':
        return (
          <WidgetCard key={w.key} {...props}>
            {body(
              stats!.total_open_ports,
              `${stats!.active_hosts ? `Avg ${(stats!.total_open_ports / stats!.active_hosts).toFixed(1)} per active host` : 'No active hosts yet'}${portsInRange !== null ? ` · ${portsInRange} opened in ${rangeLabel.toLowerCase()}` : ''}`,
              'ports',
              '#0284c7',
              '/ports',
            )}
          </WidgetCard>
        )
      case 'kpi-services':
        return (
          <WidgetCard key={w.key} {...props}>
            {body(stats!.total_services, topService ? `Top: ${topService.service} on ${topService.count} host${topService.count === 1 ? '' : 's'}` : 'No services discovered yet', 'services', '#7c3aed', '/services')}
          </WidgetCard>
        )
      case 'kpi-scans':
        return (
          <WidgetCard key={w.key} {...props}>
            {body(
              totalScansInRange,
              `${stats!.failed_scans} failed in ${rangeLabel.toLowerCase()}${totalScansAllTime !== null ? ` · ${totalScansAllTime} all time` : ''}`,
              'scans',
              '#d97706',
              '/history',
            )}
          </WidgetCard>
        )
      case 'kpi-vulnerabilities':
        return (
          <WidgetCard key={w.key} {...props}>
            {body(
              findingsSummary ? findingsSummary.total : '—',
              findingsSummary
                ? findingsSummary.total > 0
                  ? `${findingsSummary.critical} critical · ${findingsSummary.high} high${findingsBySource ? ` · ZAP ${findingsBySource.zap ?? 0} · Metasploit ${findingsBySource.metasploit ?? 0}` : ''}${summaryAllTime ? ` · ${summaryAllTime.total} all time` : ''}`
                  : 'No findings recorded'
                : 'Totals unavailable',
              'shield',
              vulnAccent,
              '/vulnerabilities',
              findingsSummary && findingsSummary.total > 0 ? { text: worst ? `Worst: ${worst}` : '', tone: worst === 'critical' || worst === 'high' ? 'bad' : 'neutral' } : undefined,
            )}
          </WidgetCard>
        )
      case 'kpi-unknown-devices':
        return (
          <WidgetCard key={w.key} {...props}>
            {body(
              unknownCount ?? '—',
              unknownCount === null ? 'Untrusted devices not yet reviewed' : unknownCount === 0 ? 'Every known device is trusted' : 'Not yet marked trusted — review them',
              'alert',
              '#ea580c',
              '/inventory?trusted=false',
              unknownCount !== null && unknownCount > 0 ? { text: 'Needs review', tone: 'bad' } : undefined,
            )}
          </WidgetCard>
        )
      default:
        return null
    }
  }

  function renderCustom(w: CustomWidget) {
    const allowed = w.type === 'note' ? [[1, 1], [2, 1], [1, 2], [2, 2], [3, 2], [3, 3], [6, 1], [6, 2]] as [number, number][] : w.type === 'rss' ? [[2, 1], [3, 1], [3, 2], [3, 3], [6, 1]] as [number, number][] : [[1, 1], [2, 1], [1, 2], [2, 2], [3, 2]] as [number, number][]
    return (
      <WidgetCard
        key={`custom-${w.id}`}
        label={w.label}
        badge={null}
        size={w.size}
        allowedSizes={allowed}
        canCustomise={canCustomise}
        columns={effectiveColumns}
        draggable={canCustomise}
        dragging={dragKey === `custom-${w.id}`}
        dropTarget={dropKey === `custom-${w.id}`}
        onGripPointerDown={(e: ReactPointerEvent) => startDrag(`custom-${w.id}`, 'custom', e)}
        dataKey={`custom-${w.id}`}
        dataZone="custom"
        textSize={normaliseTextSize(w.text_size) ?? DEFAULT_TEXT_SIZE}
        onTextSizeChange={(s) => {
          api
            .put<CustomWidget>(`/dashboard/custom-widgets/${w.id}`, { text_size: s })
            .then((updated) => setCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? updated : x))))
            .catch(() => undefined)
          setCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? { ...x, text_size: s } : x)))
        }}
        onSizeChange={(s) => {
          api
            .put<CustomWidget>(`/dashboard/custom-widgets/${w.id}`, { size: s })
            .then((updated) => setCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? updated : x))))
            .catch(() => undefined)
          setCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? { ...x, size: s } : x)))
        }}
        onRename={(label) => {
          api
            .put<CustomWidget>(`/dashboard/custom-widgets/${w.id}`, { label: label || w.label })
            .then((updated) => setCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? updated : x))))
            .catch(() => undefined)
        }}
        onEdit={() => setEditingCustom(w)}
        onDelete={() => setDeletingCustom(w)}
      >
        {w.type === 'note' && <NoteWidget widget={w} onSaved={(updated) => setCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? updated : x)))} />}
        {w.type === 'rss' && <RssWidget widget={w} />}
        {w.type === 'links' && <LinksWidget widget={w} />}
      </WidgetCard>
    )
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Dashboard" sub="Network overview"
          actions={<HelpGuideLink guideId="dashboard" />}
        />
        {/* The KPI strip skeletons only on Global — an engine tab has no KPIs. */}
        {activeTab === 'global' && (
          <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-7">
            {Array.from({ length: 7 }).map((_, i) => (
              <Skeleton key={i} className="h-28" />
            ))}
          </div>
        )}
        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-3 xl:grid-cols-6 [grid-auto-rows:140px] [grid-auto-flow:dense]">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-80" />
          ))}
        </div>
      </div>
    )
  }
  // A stats failure blocks the page only when a stats-fed widget is
  // visible; a dashboard of stats-free widgets (e.g. only
  // upcoming-scans) renders without it.
  const statsNeeded = ['kpi-total-devices', 'kpi-active-hosts', 'kpi-open-ports', 'kpi-services', 'kpi-scans', 'chart-top-ports', 'chart-os', 'chart-scan-outcomes', 'chart-hosts-discovered', 'chart-top-services', 'latest-devices', 'activity-feed'].some((k) => isVisible(k))
  if (registryError || (error && statsNeeded && !stats)) {
    return <ErrorBox message={registryError || error || 'Could not load dashboard'} onRetry={() => window.location.reload()} />
  }

  const kpiWidgets = visibleWidgets.filter((w) => KPI_KEYS.includes(w.key))
  const zoneBWidgets = visibleWidgets.filter((w) => !KPI_KEYS.includes(w.key))

  return (
    <div>
      <PageHeader
        title="Dashboard"
        sub={`Showing ${rangeLabel} · ${liveCount} widget${liveCount === 1 ? '' : 's'} show${liveCount === 1 ? 's' : ''} live data`}
        actions={<><HelpGuideLink guideId="dashboard" />{
          <>
            {/* Range picker (brief §6.4) */}
            <div className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-white px-2 py-1.5 dark:border-slate-700 dark:bg-slate-900" role="group" aria-label="Date and time range">
              {PRESETS.map((p) => (
                <button
                  key={p.value}
                  type="button"
                  onClick={() => changePreset(p.value)}
                  aria-pressed={range.preset === p.value}
                  className={`rounded px-2.5 py-1 text-xs font-medium ${range.preset === p.value ? 'bg-teal-600 text-white' : 'text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800'}`}
                >
                  {p.label}
                </button>
              ))}
              <span className="hidden text-xs text-slate-500 dark:text-slate-400 sm:inline" title="Effective range in your local time">
                {formatRangeLocal(from, to)}
              </span>
            </div>
            {canCustomise && (
              <label className="flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-xs font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300">
                Columns
                <select
                  className="rounded bg-transparent text-xs font-medium focus:outline-none"
                  value={effectiveColumns.desktop}
                  aria-label={`Columns on the ${tabLabel(activeTab)} dashboard`}
                  title="How many columns this dashboard page uses — widgets reflow to fit"
                  onChange={(e) => changeColumnsForTab(Number(e.target.value))}
                >
                  {COLUMN_OPTIONS.map((c) => (
                    <option key={c} value={c}>
                      {c}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {canCustomise && (
              <Button variant="secondary" onClick={() => setAddOpen(true)}>
                Add widget
              </Button>
            )}
            {newScanAction}
          </>
        }</>}
      />

      {range.preset === 'custom' && (
        <Card className="mb-4 p-4">
          <div className="flex flex-wrap items-end gap-3">
            <label className="text-sm">
              <span className="mb-1 block font-medium">From</span>
              <input
                type="datetime-local"
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-teal-500 focus:outline-none focus:ring-2 focus:ring-teal-500/30 dark:border-slate-600 dark:bg-slate-800"
                value={customFrom}
                onChange={(e) => setCustomFrom(e.target.value)}
              />
            </label>
            <label className="text-sm">
              <span className="mb-1 block font-medium">To</span>
              <input
                type="datetime-local"
                className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-teal-500 focus:outline-none focus:ring-2 focus:ring-teal-500/30 dark:border-slate-600 dark:bg-slate-800"
                value={customTo}
                onChange={(e) => setCustomTo(e.target.value)}
              />
            </label>
            <Button onClick={applyCustomRange}>Apply</Button>
            <span className="pb-2 text-xs text-slate-500 dark:text-slate-400">Times are shown in your local timezone. The range must be 365 days or less.</span>
          </div>
          {rangeError && <p className="mt-2 text-sm text-red-600 dark:text-red-400">{rangeError}</p>}
        </Card>
      )}

      {/* The tab strip (1.17.7): Global first, then one tab per
          engine the caller may open. */}
      <TabStrip tabs={tabBadges} active={activeTab} onSelect={selectTab} />

      {/* Zone A — KPI strip: Global only (1.17.7); an engine tab has no KPIs. */}
      {activeTab === 'global' && (
        <div ref={kpiStripRef} className="relative mt-4 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-7">
          <div
            ref={kpiLineRef}
            data-insertion-line="kpi"
            className="pointer-events-none absolute z-50 hidden rounded bg-teal-500"
            aria-hidden="true"
          />
          {kpiWidgets.map((w) => renderKpi(w))}
        </div>
      )}

      {/* Zone B — card grid: columns per breakpoint from the user's
          dashboard_columns (1.17.4, brief §3.3), with the desktop
          count replaced by this page's own choice (1.26.0);
          140px rows; dense flow (§2.5). */}
      <div ref={cardsGridRef} className={`relative mt-4 grid gap-4 ${gridColsClasses(effectiveColumns)} [grid-auto-rows:140px] [grid-auto-flow:dense]`}>
        <div
          ref={cardsLineRef}
          data-insertion-line="cards"
          className="pointer-events-none absolute z-50 hidden rounded bg-teal-500"
          aria-hidden="true"
        />
        {zoneBWidgets.map((w) => renderZoneB(w))}
        {tabCustomWidgets.map((w) => renderCustom(w))}
      </div>

      {visibleWidgets.length === 0 && tabCustomWidgets.length === 0 && (
        <Card className="mt-4 p-5">
          <EmptyState
            title={activeTab === 'global' ? 'Your dashboard is empty' : `Your ${tabLabel(activeTab)} dashboard is empty`}
            sub={
              activeTab === 'global'
                ? 'Add the widgets you want — nothing is here until you choose it.'
                : `Add the widgets you want on this tab — nothing is here until you choose it. Each tab keeps its own widgets.`
            }
            action={
              <div className="flex flex-col items-center gap-2">
                {canCustomise ? (
                  <Button onClick={() => setAddOpen(true)}>Add widget</Button>
                ) : (
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    You don&apos;t have permission to change the dashboard — ask an admin.
                  </p>
                )}
                <Link to="/my-settings" className="text-sm font-medium text-teal-600 hover:underline">
                  Or manage widgets in My settings →
                </Link>
              </div>
            }
          />
        </Card>
      )}

      <AddWidgetModal
        open={addOpen || editingCustom !== null}
        editing={editingCustom}
        columns={effectiveColumns.desktop}
        activeTab={activeTab}
        tabs={tabBadges}
        onClose={() => {
          setAddOpen(false)
          setEditingCustom(null)
        }}
        onCreated={(w) => setCustomWidgets((prev) => [...prev, w])}
        onUpdated={(w) => setCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? w : x)))}
        builtIns={
          widgets
            ? widgets.filter((w) => {
                if (w.visible || !widgetPermitted(w, hasPermission)) return false
                // The picker is scoped to the active tab (1.17.7):
                // an engine tab offers its own summary + the shared
                // widgets, never the KPIs or another engine's summary.
                const scope = w.scope ?? 'all'
                return activeTab === 'global' || scope === 'all' || scope === activeTab
              })
            : []
        }
        onAddBuiltIn={(key) => addBuiltIn(key)}
      />
      <DeleteCustomWidgetDialog
        widget={deletingCustom}
        onClose={() => setDeletingCustom(null)}
        onDeleted={(id) => setCustomWidgets((prev) => prev.filter((x) => x.id !== id))}
      />
    </div>
  )
}

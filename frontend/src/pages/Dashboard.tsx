import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { api, asArray, getErrorMessage, reorderCustomWidgets } from '../api/client'
import type { DashboardStats, Device, DeviceHistoryEvent, Finding, FindingsSummary, NetworkPosture, Scan, ServiceRow } from '../api/types'
import {
  DASHBOARD_TABS,
  DEFAULT_COLUMNS,
  DEFAULT_LAYOUT,
  DEFAULT_RANGE,
  DEFAULT_TABS_STATE,
  TAB_SLUGS,
  effectiveRange,
  formatRangeLocal,
  gridColsClasses,
  isoToLocalInput,
  localInputToIso,
  normaliseOrder,
  normaliseWidgetsResponse,
  parseColumns,
  parseCustomWidgets,
  parseDashboardTabs,
  parseLayout,
  parseRange,
  rangePresetLabel,
  tabLabel,
  validateCustomRange,
  widgetPermitted,
  withForbiddenHidden,
  type CustomWidget,
  type DashboardColumns,
  type DashboardLayout,
  type DashboardRange,
  type DashboardTabBadge,
  type DashboardTabs,
  type RangePreset,
  type WidgetEntry,
} from '../api/dashboard'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, formatDateTime, statusColor } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { usePermissions } from '../context/AuthContext'
import { OutcomeChart, OsPieChart, SeverityDonut, TopPortsChart, TopServicesChart, TrendChart } from '../components/Charts'
import { FindingsBySourceCards, FindingsSummaryCards, SEVERITY_HEX, SeverityBadge, sourceLabel, summaryBySource, worstSeverity } from '../components/Findings'
import { PostureHistoryChart, SCORE_COLORS, SCORE_LABELS, ScoreExplainer } from '../components/Posture'
import { WidgetCard } from '../components/WidgetCard'
import { EngineStatusWidget, MasterScanProgressWidget, NetBoxLookupWidget, UpcomingScansWidget } from '../components/dashboard/NewWidgets'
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
    const next = mut({ hidden: [...layout.hidden], sizes: { ...layout.sizes }, labels: { ...layout.labels }, order: [...layout.order] })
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

  // ---- Drag-and-drop reorder (1.17.4, brief §3.2) ----
  // Built-ins reorder inside their own zone only (a KPI cannot drop
  // into the card grid or the other way round); the order saves on
  // drop through the same debounced layout PUT. Custom widgets
  // reorder among themselves through PUT /dashboard/custom-widgets/order.
  const [dragKey, setDragKey] = useState<string | null>(null)
  const [dropKey, setDropKey] = useState<string | null>(null)
  const customTimer = useRef<number | null>(null)

  function widgetZone(key: string): 'kpi' | 'cards' {
    return KPI_KEYS.includes(key) ? 'kpi' : 'cards'
  }

  function onWidgetDragStart(key: string) {
    if (!canCustomise) return
    setDragKey(key)
    setDropKey(null)
  }

  function onWidgetDragEnd() {
    setDragKey(null)
    setDropKey(null)
  }

  function onWidgetDragOver(key: string) {
    if (!dragKey || dragKey === key || dragKey.startsWith('custom-')) return
    if (widgetZone(dragKey) !== widgetZone(key)) return
    setDropKey(key)
  }

  function onWidgetDrop(key: string) {
    if (!dragKey || dragKey === key || dragKey.startsWith('custom-')) return
    if (widgetZone(dragKey) !== widgetZone(key)) return
    const order = normaliseOrder(layout.order, widgets?.map((w) => w.key) ?? [])
    const from = order.indexOf(dragKey)
    const to = order.indexOf(key)
    if (from < 0 || to < 0) return
    const next = [...order]
    next.splice(from, 1)
    next.splice(to, 0, dragKey)
    applyLayoutChange((l) => {
      l.order = next
      return l
    })
    setDragKey(null)
    setDropKey(null)
  }

  function onCustomDragStart(id: string) {
    if (!canCustomise) return
    setDragKey(`custom-${id}`)
    setDropKey(null)
  }

  function onCustomDragOver(id: string) {
    if (!dragKey?.startsWith('custom-') || dragKey === `custom-${id}`) return
    setDropKey(`custom-${id}`)
  }

  function onCustomDrop(id: string) {
    if (!dragKey?.startsWith('custom-') || dragKey === `custom-${id}`) return
    const fromId = dragKey.slice('custom-'.length)
    // Reorder within this tab's subsequence, then merge it back into
    // the full list — the order endpoint needs the exact full set,
    // and other tabs' widgets keep their places.
    const tabIds = tabCustomWidgets.map((w) => w.id)
    const from = tabIds.indexOf(fromId)
    const to = tabIds.indexOf(id)
    if (from < 0 || to < 0) return
    const nextTab = [...tabIds]
    nextTab.splice(from, 1)
    nextTab.splice(to, 0, fromId)
    let ti = 0
    const next = customWidgets.map((w) => ((w.tab ?? 'global') === activeTab ? nextTab[ti++] : w.id))
    setCustomWidgets(next.map((x) => customWidgets.find((w) => w.id === x)!))
    if (customTimer.current !== null) window.clearTimeout(customTimer.current)
    customTimer.current = window.setTimeout(() => {
      reorderCustomWidgets(next).catch(() => undefined)
    }, 500)
    setDragKey(null)
    setDropKey(null)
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
      columns,
      draggable: canCustomise,
      dragging: dragKey === w.key,
      dropTarget: dropKey === w.key,
      onDragStart: () => onWidgetDragStart(w.key),
      onDragEnd: onWidgetDragEnd,
      onDragOver: () => onWidgetDragOver(w.key),
      onDrop: () => onWidgetDrop(w.key),
      onSizeChange: (s: [number, number]) => changeSize(w.key, s),
      onRename: (label: string) => renameWidget(w.key, label),
    }
  }

  function renderZoneB(w: WidgetEntry) {
    const props = cardProps(w, 'cards')
    switch (w.key) {
      case 'posture':
        if (!posture) return null
        return (
          <WidgetCard key={w.key} {...props} secondBadge={`In range: ${rangeLabel}`}>
            <div className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <p className="text-sm font-medium text-slate-500 dark:text-slate-400">Security posture — network score</p>
                  <p className="mt-1 flex items-baseline gap-2">
                    <span className="text-4xl font-bold tabular-nums" style={{ color: SCORE_COLORS[posture.band] }}>
                      {posture.score}
                    </span>
                    <span className="text-lg text-slate-500">/ 100 · {SCORE_LABELS[posture.band]}</span>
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
                <div className="w-full max-w-md">
                  <p className="mb-1 text-xs font-medium text-slate-500 dark:text-slate-400">Score history (recorded when scans complete)</p>
                  <PostureHistoryChart history={postureHistoryInRange} />
                </div>
              </div>
              <Link to="/topology" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline dark:text-teal-400">
                View topology map →
              </Link>
            </div>
          </WidgetCard>
        )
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
            <div className="p-4">
              {hasTrendData ? (
                <TrendChart data={trend} />
              ) : (
                <EmptyState title="No discovery data yet" sub="Run a scan to populate the trend." />
              )}
            </div>
          </WidgetCard>
        )
      case 'chart-top-ports':
        return (
          <WidgetCard key={w.key} {...props}>
            <div className="p-4">
              {stats && stats.top_ports.length ? (
                <TopPortsChart data={stats.top_ports.slice(0, 10)} onSelect={(port) => navigate(`/ports?port=${port}`)} />
              ) : (
                <EmptyState title="No open ports recorded" sub="Run a scan to discover open ports." />
              )}
            </div>
          </WidgetCard>
        )
      case 'chart-os':
        return (
          <WidgetCard key={w.key} {...props}>
            <div className="p-4">
              {stats && stats.os_distribution.length ? (
                <OsPieChart data={stats.os_distribution} onSelect={(os) => navigate(`/inventory?os=${encodeURIComponent(os)}`)} />
              ) : (
                <EmptyState title="No OS data yet" sub="Enable OS detection in a scan profile." />
              )}
            </div>
          </WidgetCard>
        )
      case 'chart-scan-outcomes':
        return (
          <WidgetCard key={w.key} {...props}>
            <div className="p-4">
              {stats && stats.completed_scans + stats.failed_scans + stats.running_scans > 0 ? (
                <OutcomeChart completed={stats.completed_scans} failed={stats.failed_scans} running={stats.running_scans} />
              ) : (
                <EmptyState title="No scans yet" sub="Start your first scan to see outcomes here." />
              )}
            </div>
          </WidgetCard>
        )
      case 'chart-severity-donut':
        return (
          <WidgetCard key={w.key} {...props}>
            <div className="p-4">
              {findingsSummary && findingsSummary.total > 0 ? (
                <SeverityDonut summary={findingsSummary} onSelect={(sev) => navigate(`/vulnerabilities?severity=${sev}`)} />
              ) : (
                <EmptyState
                  title="No vulnerabilities found yet"
                  sub="No findings have been recorded. Run a scan with “Include vulnerability scan (Nuclei)” enabled, or add the ZAP website check or Metasploit exploit checks."
                  action={newScanAction}
                />
              )}
            </div>
          </WidgetCard>
        )
      case 'chart-top-services': {
        const topServices = [...services].sort((a, b) => b.count - a.count).slice(0, 10)
        return (
          <WidgetCard key={w.key} {...props}>
            <div className="p-4">
              {topServices.length ? (
                <TopServicesChart data={topServices} onSelect={(service) => navigate(`/services?service=${encodeURIComponent(service)}`)} />
              ) : (
                <EmptyState title="No services discovered yet" sub="Run a scan with service detection enabled." />
              )}
            </div>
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
      case 'master-scan-progress':
        return (
          <WidgetCard key={w.key} {...props}>
            <MasterScanProgressWidget from={from} to={to} />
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
    // Compact KPI card (1.17.4, brief §3.4): tighter padding, smaller
    // number, one truncated sub-line — the size menu is gone (the
    // WidgetCard renders a pencil rename instead for KPIs).
    const body = (value: number | string, sub: string, icon: string, accent: string, to: string, delta?: { text: string; tone: 'good' | 'bad' | 'neutral' }) => (
      <div className="flex h-full flex-col px-3 py-2">
        <div className="flex items-start justify-between gap-2">
          <p className="text-2xl font-bold tabular-nums">{value}</p>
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
        columns={columns}
        draggable={canCustomise}
        dragging={dragKey === `custom-${w.id}`}
        dropTarget={dropKey === `custom-${w.id}`}
        onDragStart={() => onCustomDragStart(w.id)}
        onDragEnd={onWidgetDragEnd}
        onDragOver={() => onCustomDragOver(w.id)}
        onDrop={() => onCustomDrop(w.id)}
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
        <PageHeader title="Dashboard" sub="Network overview" />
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
        actions={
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
              <Button variant="secondary" onClick={() => setAddOpen(true)}>
                Add widget
              </Button>
            )}
            {newScanAction}
          </>
        }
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
        <div className="mt-4 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-7">
          {kpiWidgets.map((w) => renderKpi(w))}
        </div>
      )}

      {/* Zone B — card grid: columns per breakpoint from the user's
          dashboard_columns (1.17.4, brief §3.3); 140px rows; dense flow (§2.5). */}
      <div className={`mt-4 grid gap-4 ${gridColsClasses(columns)} [grid-auto-rows:140px] [grid-auto-flow:dense]`}>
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
        columns={columns.desktop}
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

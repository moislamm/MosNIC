import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { api, asArray, getErrorMessage } from '../api/client'
import type { NotificationSetting, ScheduledReport } from '../api/types'
import {
  DASHBOARD_TABS,
  DEFAULT_COLUMNS,
  DEFAULT_LAYOUT,
  DEFAULT_RANGE,
  DEFAULT_TABS_STATE,
  chartTypeFor,
  displayModeFor,
  entryChartTypes,
  entryDefaultChartType,
  entryDefaultDisplay,
  entryModes,
  normaliseTextSize,
  normaliseWidgetsResponse,
  parseColumns,
  parseDashboardTabs,
  parseLayout,
  sizeLabel,
  tabLabel,
  textSizeFor,
  widgetPermitted,
  withForbiddenHidden,
  DEFAULT_TEXT_SIZE,
  type ChartType,
  type CustomWidget,
  type DashboardColumns,
  type DashboardLayout,
  type DashboardTabBadge,
  type DashboardTabs,
  type DisplayMode,
  type TextSize,
  type WidgetEntry,
} from '../api/dashboard'
import { Badge, Button, Card, CardHeader, CollapseToggle, ConfirmDialog, EmptyState, ErrorBox, Field, Skeleton, inputCls, selectAutoCls, useToast } from '../components/ui'
import { CHART_TYPE_LABELS, DISPLAY_MODE_LABELS } from '../components/WidgetCard'
import { useCollapseAll } from '../components/useCollapseAll'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import AppearancePicker from '../components/AppearancePicker'
import { useAuth } from '../context/AuthContext'

/** "My settings" — the logged-in user's OWN settings (Alembic 0025).
 *  Everything on this page is per-user: notification preferences and
 *  rules, the user's own Telegram chat id, their report-delivery
 *  email and report defaults, their own NetBox connection, and their
 *  own scheduled reports. Nothing here shows or edits another user's
 *  settings (the backend 403s any such attempt, even for a
 *  superadmin). System-wide settings (SMTP server, Telegram bot
 *  token, RADIUS, roles, backups) live under System
 *  settings instead and are superadmin-only. */

const CHANNELS = ['email', 'telegram', 'webhook'] as const

const EVENT_TYPES = [
  { value: 'scan_completed', label: 'Scan completed' },
  { value: 'scan_failed', label: 'Scan failed' },
  { value: 'vulnerability_found', label: 'Vulnerability found (critical/high)' },
  // 1.23.0 MISP light IOC feeds: the nightly CVE-watch step alerts
  // through deliver_event_notifications ("cve_watch") when a watched
  // vendor/product gains a new CVE.
  { value: 'cve_watch', label: 'CVE watch: new CVE for a watched product' },
  { value: 'scheduled_scan_failed', label: 'Scheduled scan failed' },
  { value: 'new_host', label: 'New host discovered' },
  { value: 'rogue_device', label: 'Unknown device discovered (rogue)' },
  { value: 'host_lost', label: 'Host lost' },
  { value: 'port_opened', label: 'Port opened' },
  { value: 'port_closed', label: 'Port closed' },
  { value: 'service_changed', label: 'Service changed' },
  { value: 'os_changed', label: 'OS changed' },
]

const ALL_SECTIONS = [
  { value: 'summary', label: 'Summary' },
  { value: 'devices', label: 'Devices' },
  { value: 'ports', label: 'Ports' },
  { value: 'services', label: 'Services' },
  { value: 'vulnerabilities', label: 'Vulnerabilities' },
  { value: 'port_changes', label: 'Port changes' },
  { value: 'recommendations', label: 'Recommendations' },
  { value: 'risks', label: 'Risks' },
  { value: 'changes', label: 'Changes' },
  { value: 'trends', label: 'Trends' },
] as const

const MASKED = '********'

/** Collapse state key (1.25.0, settings-ux-brief.md §3 D2b): one key
 *  per page, same pattern as `mosnic.settingsCollapsed`. */
const MY_SETTINGS_COLLAPSED_KEY = 'mosnic.mySettingsCollapsed'

/** The five collapsible cards on this page (the Profile link strip
 *  above the grid is not a card and does not collapse). */
const MY_SETTINGS_CARD_IDS = ['dashboard', 'appearance', 'notifications', 'telegram', 'reports', 'integrations'] as const

/** Text-size options (1.25.0; 1.26.0 numeric): the same 10–20 px the
 *  dashboard page offers per widget; 14 is today's sizes. */
const TEXT_SIZE_OPTIONS: { value: TextSize; label: string }[] = [
  { value: 10, label: '10 px' },
  { value: 12, label: '12 px' },
  { value: 14, label: '14 px' },
  { value: 16, label: '16 px' },
  { value: 18, label: '18 px' },
  { value: 20, label: '20 px' },
]

type MySettings = Record<string, string>

function configString(config: Record<string, unknown> | null | undefined, key: string): string {
  if (!config) return ''
  const v = config[key]
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v)
}

function parseSections(raw: string | undefined): string[] {
  if (!raw) return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.map(String) : []
  } catch {
    return []
  }
}

export default function MySettings() {
  const { push } = useToast()
  const { user, hasPermission } = useAuth()
  const canCustomise = hasPermission('dashboard.customise')
  const [settings, setSettings] = useState<MySettings | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState<string | null>(null)

  // Notifications section
  const [notificationsEnabled, setNotificationsEnabled] = useState(true)
  const [telegramEnabled, setTelegramEnabled] = useState(true)
  const [rows, setRows] = useState<NotificationSetting[]>([])
  const [newChannel, setNewChannel] = useState<string>('telegram')
  const [newEvent, setNewEvent] = useState('scan_completed')
  const [cfgChatId, setCfgChatId] = useState('')
  const [cfgRecipients, setCfgRecipients] = useState('')
  const [cfgUrl, setCfgUrl] = useState('')
  const [rowBusy, setRowBusy] = useState(false)

  // Telegram section
  const [telegramChatId, setTelegramChatId] = useState('')
  const [telegramTestResult, setTelegramTestResult] = useState('')
  const [telegramTesting, setTelegramTesting] = useState(false)

  // Reports section
  const [reportEmail, setReportEmail] = useState('')
  const [reportTier, setReportTier] = useState('senior')
  const [reportSections, setReportSections] = useState<string[]>([])
  const [scheduled, setScheduled] = useState<ScheduledReport[]>([])

  // Integrations section (own NetBox)
  const [netboxUrl, setNetboxUrl] = useState('')
  const [netboxToken, setNetboxToken] = useState('')
  const [netboxTokenSaved, setNetboxTokenSaved] = useState(false)
  const [netboxSource, setNetboxSource] = useState<string>('none')
  const [netboxTesting, setNetboxTesting] = useState(false)
  const [netboxTestResult, setNetboxTestResult] = useState('')

  // Dashboard section (1.13.0): the toggle list — only widgets the
  // user may see, never a forbidden widget, not even disabled.
  // dashWidgetsAll keeps the FULL registry (unfiltered) so layout saves
  // can carry the forbidden widgets in `hidden` (withForbiddenHidden);
  // dashWidgets is the permitted-only display list.
  const [dashWidgets, setDashWidgets] = useState<WidgetEntry[]>([])
  const [dashWidgetsAll, setDashWidgetsAll] = useState<WidgetEntry[]>([])
  const [dashLayout, setDashLayout] = useState<DashboardLayout>(DEFAULT_LAYOUT)
  // The Global layout, kept apart from the selected tab's layout
  // (1.17.7): dashLayout is always the SELECTED tab's working copy.
  const [dashGlobalLayout, setDashGlobalLayout] = useState<DashboardLayout>(DEFAULT_LAYOUT)
  // The tab the Dashboard card is editing (1.17.7) + the stored
  // envelope + the visible tabs (for the selector + the custom
  // widgets' tab picker).
  const [dashTab, setDashTab] = useState('global')
  const [dashTabsState, setDashTabsState] = useState<DashboardTabs>(DEFAULT_TABS_STATE)
  const [dashTabBadges, setDashTabBadges] = useState<DashboardTabBadge[]>([])
  const [dashCustomWidgets, setDashCustomWidgets] = useState<CustomWidget[]>([])
  const [dashColumns, setDashColumns] = useState<DashboardColumns>(DEFAULT_COLUMNS)
  const [columnsDraft, setColumnsDraft] = useState<Record<keyof DashboardColumns, string>>({ desktop: '6', tablet: '3', phone: '1' })
  const columnsTimer = useRef<number | null>(null)
  const [resetOpen, setResetOpen] = useState(false)
  const [resetting, setResetting] = useState(false)
  // 1.17.13: rename is click-to-edit — the name is plain text until
  // the pencil is tapped, then an inline input (Enter or blur saves,
  // Esc cancels). The old always-visible rename input cost a line
  // of width on every widget row.
  const [renamingWidget, setRenamingWidget] = useState<string | null>(null)
  const [renameDraft, setRenameDraft] = useState('')

  // 1.25.0 collapse (settings-ux-brief.md §3, D2b): every card
  // collapses like System Settings, remembered per browser in
  // `mosnic.mySettingsCollapsed`. Default expanded.
  const {
    isCollapsed: isCardCollapsed,
    toggle: toggleCard,
    collapseAll: collapseAllCards,
    expandAll: expandAllCards,
  } = useCollapseAll(MY_SETTINGS_COLLAPSED_KEY)

  const loadRows = useCallback(() => {
    api
      .get('/notifications/settings')
      .then((d) => setRows(asArray<NotificationSetting>(d)))
      .catch(() => undefined)
  }, [])

  const loadScheduled = useCallback(() => {
    api
      .get<ScheduledReport[]>('/scheduled-reports')
      .then((d) => setScheduled(asArray<ScheduledReport>(d)))
      .catch(() => undefined)
  }, [])

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    api
      .get<MySettings>('/my-settings')
      .then((s) => {
        setSettings(s)
        setNotificationsEnabled(s.notifications_enabled !== 'false')
        setTelegramEnabled(s.telegram_enabled !== 'false')
        setTelegramChatId(s.telegram_chat_id ?? '')
        setReportEmail(s.report_email ?? '')
        setReportTier(s.report_default_tier ?? 'senior')
        setReportSections(parseSections(s.report_default_sections))
        setNetboxUrl(s.netbox_url ?? '')
        if (s.netbox_token) {
          setNetboxToken(MASKED)
          setNetboxTokenSaved(true)
        }
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    api
      .get<{ source?: string }>('/netbox/status')
      .then((s) => setNetboxSource(s.source ?? 'none'))
      .catch(() => undefined)
    // Dashboard widgets (1.13.0): registry + this user's layout.
    // The layout comes from the same /my-settings response above, so
    // this fetch reads it from the state setter's source via a second
    // read of the settings object (kept in a local for this load).
    api
      .get<MySettings>('/my-settings')
      .then((s) => {
        const layout = parseLayout(s.dashboard_layout)
        setDashLayout(layout)
        setDashGlobalLayout(layout)
        setDashTabsState(parseDashboardTabs(s.dashboard_tabs))
        const cols = parseColumns(s.dashboard_columns)
        setDashColumns(cols)
        setColumnsDraft({ desktop: String(cols.desktop), tablet: String(cols.tablet), phone: String(cols.phone) })
        return api
          .get('/dashboard/widgets')
          .then((w) => normaliseWidgetsResponse(w, layout))
          .catch(() => normaliseWidgetsResponse(null, layout))
      })
      .then((norm) => {
        setDashWidgetsAll(norm.widgets)
        setDashWidgets(norm.widgets.filter((x) => widgetPermitted(x, hasPermission)))
        setDashCustomWidgets(norm.custom_widgets)
      })
      .catch(() => undefined)
    // The visible tabs (1.17.7): the Dashboard card's tab selector
    // and the custom widgets' tab picker list these only.
    api
      .get<{ tabs: DashboardTabBadge[] }>('/dashboard/tabs')
      .then((b) => setDashTabBadges(b.tabs ?? []))
      .catch(() => undefined)
    loadRows()
    loadScheduled()
  }, [loadRows, loadScheduled, hasPermission])
  useEffect(load, [load])

  /** The tabs the Dashboard card may offer: the visible tabs when
   *  known, else Global + every engine tab. */
  const dashTabOptions: DashboardTabBadge[] =
    dashTabBadges.length > 0
      ? dashTabBadges
      : [{ slug: 'global', label: 'Global', running: false, critical_since_seen: null },
         ...DASHBOARD_TABS.map((t) => ({ slug: t.slug, label: t.label, running: false, critical_since_seen: null }))]

  /** Switch the Dashboard card to another tab (1.17.7): the toggle
   *  list shows that tab's widgets — the KPIs and other engines'
   *  summary widgets never appear on an engine tab. */
  function switchDashTab(tab: string) {
    setDashTab(tab)
    const layoutForTab =
      tab === 'global' ? dashGlobalLayout : (dashTabsState.tabs[tab]?.layout ?? DEFAULT_LAYOUT)
    setDashLayout(layoutForTab)
    api
      .get(`/dashboard/widgets?tab=${tab}`)
      .then((w) => normaliseWidgetsResponse(w, layoutForTab))
      .then((norm) => {
        setDashWidgetsAll(norm.widgets)
        setDashWidgets(
          norm.widgets.filter(
            (x) =>
              widgetPermitted(x, hasPermission) &&
              (tab === 'global' || (x.scope ?? 'all') === 'all' || (x.scope ?? 'all') === tab),
          ),
        )
        setDashCustomWidgets(norm.custom_widgets)
      })
      .catch(() => undefined)
  }

  /** Move one of the user's own widgets to another tab (1.17.7). */
  async function moveCustomWidget(w: CustomWidget, tab: string) {
    try {
      const updated = await api.put<CustomWidget>(`/dashboard/custom-widgets/${w.id}`, { tab })
      setDashCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? updated : x)))
      push('success', `Moved “${w.label}” to the ${tabLabel(tab)} dashboard`)
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function save(section: string, body: Record<string, unknown>): Promise<boolean> {
    setSaving(section)
    try {
      const saved = await api.put<MySettings>('/my-settings', body)
      setSettings(saved)
      push('success', 'Your settings saved')
      return true
    } catch (e) {
      push('error', getErrorMessage(e))
      return false
    } finally {
      setSaving(null)
    }
  }

  function buildRowConfig(): Record<string, unknown> {
    if (newChannel === 'webhook') return { url: cfgUrl.trim() }
    if (newChannel === 'telegram') return { chat_id: cfgChatId.trim() }
    return { recipients: cfgRecipients.trim() }
  }

  async function createRow(e: FormEvent) {
    e.preventDefault()
    setRowBusy(true)
    try {
      await api.post('/notifications/settings', {
        channel: newChannel,
        event_type: newEvent,
        enabled: true,
        config: buildRowConfig(),
      })
      push('success', 'Notification rule saved')
      setCfgChatId('')
      setCfgRecipients('')
      setCfgUrl('')
      loadRows()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setRowBusy(false)
    }
  }

  async function toggleRow(row: NotificationSetting) {
    if (row.id === undefined || row.id === null) return
    try {
      await api.put(`/notifications/settings/${row.id}`, { enabled: !row.enabled })
      loadRows()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function deleteRow(row: NotificationSetting) {
    if (row.id === undefined || row.id === null) return
    try {
      await api.deleteNotificationSetting(row.id)
      push('success', 'Notification rule deleted')
      loadRows()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function testTelegram() {
    setTelegramTesting(true)
    setTelegramTestResult('')
    try {
      await api.post('/my-settings/telegram/test', {})
      setTelegramTestResult('Test message sent — check Telegram.')
      push('success', 'Telegram test sent')
    } catch (e) {
      setTelegramTestResult(getErrorMessage(e))
    } finally {
      setTelegramTesting(false)
    }
  }

  async function testNetbox() {
    setNetboxTesting(true)
    setNetboxTestResult('')
    try {
      const r = await api.post<{ ok: boolean; detail?: string; sections?: string[] }>('/netbox/test', {})
      setNetboxTestResult(
        r.ok
          ? `Connected to NetBox — API sections: ${(r.sections ?? []).join(', ') || 'none listed'}.`
          : (r.detail ?? 'NetBox connection failed.'),
      )
    } catch (e) {
      setNetboxTestResult(getErrorMessage(e))
    } finally {
      setNetboxTesting(false)
    }
  }

  function toggleSection(section: string) {
    setReportSections((prev) =>
      prev.includes(section) ? prev.filter((s) => s !== section) : [...prev, section],
    )
  }

  // ---- Dashboard section (1.13.0) ----
  async function saveDashboardLayout(next: DashboardLayout) {
    // The backend gate (§7.1) rejects any save whose visible set
    // contains a widget the caller may not see — the persisted layout
    // must carry the forbidden widgets in `hidden` (withForbiddenHidden).
    // Without this a user lacking one widget's permission could never
    // save any layout change at all.
    const toSave = withForbiddenHidden(next, dashWidgetsAll, hasPermission)
    setDashLayout(toSave)
    setDashWidgets((prev) =>
      prev.map((w) => ({
        ...w,
        visible: !toSave.hidden.includes(w.key),
        size: toSave.sizes[w.key] ?? w.size,
        label: toSave.labels[w.key] || w.title,
      })),
    )
    try {
      if (dashTab === 'global') {
        setDashGlobalLayout(toSave)
        await api.put('/my-settings', { dashboard_layout: toSave })
      } else {
        // An engine tab writes its entry in dashboard_tabs (§2.1).
        const nextTabs: DashboardTabs = {
          ...dashTabsState,
          tabs: {
            ...dashTabsState.tabs,
            [dashTab]: {
              layout: toSave,
              range: dashTabsState.tabs[dashTab]?.range ?? DEFAULT_RANGE,
            },
          },
        }
        setDashTabsState(nextTabs)
        await api.put('/my-settings', { dashboard_tabs: nextTabs })
      }
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  function toggleDashboardWidget(w: WidgetEntry) {
    const hidden = dashLayout.hidden.includes(w.key)
      ? dashLayout.hidden.filter((k) => k !== w.key)
      : [...dashLayout.hidden, w.key]
    void saveDashboardLayout({ ...dashLayout, hidden })
  }

  function resizeDashboardWidget(w: WidgetEntry, size: [number, number]) {
    void saveDashboardLayout({ ...dashLayout, sizes: { ...dashLayout.sizes, [w.key]: size } })
  }

  function renameDashboardWidget(w: WidgetEntry, label: string) {
    const labels = { ...dashLayout.labels }
    if (label.trim() === '') delete labels[w.key]
    else labels[w.key] = label.trim().slice(0, 60)
    void saveDashboardLayout({ ...dashLayout, labels })
  }

  /** 1.25.0 (dashboard-ux-brief.md §5): the Dashboard card gains
   *  the same per-widget display-mode and text-size controls the
   *  dashboard page has — same field names (`display` / `text_size`
   *  in `dashboard_layout`), same values ('stats'/'graphical'/
   *  'both', 10/12/14/16/18/20 px), same rule (a default choice
   *  is not stored — it is deleted from the map, exactly as the
   *  dashboard page does it). */
  function setDashboardWidgetMode(w: WidgetEntry, mode: DisplayMode) {
    const display = { ...dashLayout.display }
    if (mode === entryDefaultDisplay(w)) delete display[w.key]
    else display[w.key] = mode
    void saveDashboardLayout({ ...dashLayout, display })
  }

  /** 1.30.20: the same per-widget chart-type choice the dashboard
   *  page offers — same `chart_type` field, same rule (a default
   *  choice is deleted from the map, never stored). */
  function setDashboardWidgetChartType(w: WidgetEntry, chart: ChartType) {
    const chartType = { ...(dashLayout.chart_type ?? {}) }
    if (chart === entryDefaultChartType(w)) delete chartType[w.key]
    else chartType[w.key] = chart
    void saveDashboardLayout({ ...dashLayout, chart_type: chartType })
  }

  function setDashboardWidgetTextSize(w: WidgetEntry, size: TextSize) {
    const textSize = { ...dashLayout.text_size }
    if (size === DEFAULT_TEXT_SIZE) delete textSize[w.key]
    else textSize[w.key] = size
    void saveDashboardLayout({ ...dashLayout, text_size: textSize })
  }

  /** Custom widgets gain text size only (1.24.0): a note/rss/links
   *  widget has no chart, so no display mode. Same PUT the
   *  dashboard page uses. */
  function setCustomWidgetTextSize(w: CustomWidget, size: TextSize) {
    api
      .put<CustomWidget>(`/dashboard/custom-widgets/${w.id}`, { text_size: size })
      .then((updated) => setDashCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? updated : x))))
      .catch(() => undefined)
    setDashCustomWidgets((prev) => prev.map((x) => (x.id === w.id ? { ...x, text_size: size } : x)))
  }

  /** Columns per breakpoint (1.17.4, brief §3.3): saved debounced
   *  through PUT /my-settings {dashboard_columns}; the backend
   *  refuses anything outside 1–12, so only a valid number saves.
   *  Resetting the dashboard to empty leaves the columns alone —
   *  they are a display preference, not widgets. */
  function saveColumns(next: DashboardColumns) {
    setDashColumns(next)
    if (columnsTimer.current !== null) window.clearTimeout(columnsTimer.current)
    columnsTimer.current = window.setTimeout(() => {
      api.put('/my-settings', { dashboard_columns: next }).catch((e) => push('error', getErrorMessage(e)))
    }, 500)
  }

  function changeColumns(bp: keyof DashboardColumns, raw: string) {
    setColumnsDraft((prev) => ({ ...prev, [bp]: raw }))
    const n = Number(raw)
    if (!Number.isInteger(n) || n < 1 || n > 12) return
    saveColumns({ ...dashColumns, [bp]: n })
  }

  /** The seven KPI widgets (1.17.4, brief §3.4; Compact + Wide
   *  sizes since 1.24.0) — identified by key, not by size list. */
  function isKpiWidget(w: WidgetEntry): boolean {
    return w.key.startsWith('kpi-')
  }

  /** The Dashboard card's grouped table (1.17.13, brief §4.2): the
   *  widget rows in four groups — KPI strip first, then In range,
   *  Live now, Shortcut. A KPI is never listed twice: the strip
   *  takes precedence over the kind, and any kind that is neither
   *  range-aware nor a tool falls under Live now. */
  const dashGroups: { key: string; label: string; widgets: WidgetEntry[] }[] = [
    { key: 'kpi', label: 'KPI strip', widgets: dashWidgets.filter(isKpiWidget) },
    { key: 'range', label: 'In range', widgets: dashWidgets.filter((w) => !isKpiWidget(w) && w.kind === 'range-aware') },
    { key: 'live', label: 'Live now', widgets: dashWidgets.filter((w) => !isKpiWidget(w) && w.kind !== 'range-aware' && w.kind !== 'tool') },
    { key: 'tool', label: 'Shortcut', widgets: dashWidgets.filter((w) => !isKpiWidget(w) && w.kind === 'tool') },
  ].filter((g) => g.widgets.length > 0)

  async function resetDashboard() {
    setResetting(true)
    try {
      // The endpoint returns the empty defaults (§2.6) — set state
      // from them, never from a hardcoded full layout. Reset clears
      // every tab (1.17.7), not just Global.
      const res = await api.del<{ dashboard_layout: unknown; dashboard_range: unknown; dashboard_tabs: unknown }>('/my-settings/dashboard')
      const layout = parseLayout(res.dashboard_layout)
      setDashLayout(layout)
      setDashGlobalLayout(layout)
      setDashTabsState(parseDashboardTabs(res.dashboard_tabs))
      setDashTab('global')
      setDashWidgetsAll((prev) =>
        prev.map((w) => ({
          ...w,
          visible: !layout.hidden.includes(w.key),
          size: w.default_size,
          label: w.title,
        })),
      )
      setDashWidgets((prev) =>
        prev.map((w) => ({
          ...w,
          visible: !layout.hidden.includes(w.key),
          size: w.default_size,
          label: w.title,
        })),
      )
      push('success', 'Dashboard reset to empty on every tab — your own widgets (notes, feeds, links) were kept.')
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setResetting(false)
      setResetOpen(false)
    }
  }

  // 1.17.0 global search deep-link: /my-settings#section-<id> scrolls
  // that card into view. Runs on hash change and once the page has
  // loaded, so a link landed on while loading still resolves.
  const location = useLocation()
  useEffect(() => {
    const hash = location.hash || ''
    if (!hash.startsWith('#section-')) return
    const t = window.setTimeout(() => {
      document.getElementById(hash.slice(1))?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }, 100)
    return () => window.clearTimeout(t)
  }, [location.hash, loading])

  if (loading) {
    return (
      <div>
        <PageHeader title="My settings" sub="Your own notification, Telegram, report and integration settings"
          actions={<HelpGuideLink guideId="my-settings" />}
        />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={load} />

  return (
    <div>
      <PageHeader
        title="My settings"
        sub={`Signed in as ${user?.username ?? ''} — these are your own settings. Nobody else sees them, and changing them never affects another user.`}
        actions={<HelpGuideLink guideId="my-settings" />}
      />

      {/* 1.25.0 collapse-all (settings-ux-brief.md §3, D2b): same
          wording and place as System Settings. Collapse never saves,
          never discards, and never disables a card's own save. */}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Button type="button" variant="secondary" onClick={() => collapseAllCards([...MY_SETTINGS_CARD_IDS])}>
          Collapse all
        </Button>
        <Button type="button" variant="secondary" onClick={() => expandAllCards([...MY_SETTINGS_CARD_IDS])}>
          Expand all
        </Button>
      </div>

      {/* Profile card (1.13.0): the profile page lives at /profile. */}
      <Link to="/profile" className="mb-4 block rounded-xl border border-slate-200 bg-white p-5 shadow-sm hover:ring-1 hover:ring-teal-500/50 dark:border-slate-800 dark:bg-slate-900">
        <p className="font-semibold">Your profile — name, photo and password</p>
        <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">Change your display name, username, email, profile photo and password.</p>
      </Link>

      {/* 1.25.0: the min-w-0 guards System Settings already has
          (a wide row inside a grid item used to force the page
          wider than the screen on a phone). */}
      <div className="grid min-w-0 gap-4 lg:grid-cols-2 [&>*]:min-w-0">
        {/* Dashboard (1.13.0) */}
        <Card id="section-dashboard" className="scroll-mt-20 p-4 lg:col-span-2">
          <CardHeader
            title="Dashboard"
            sub="Your dashboard starts empty — switch on the widgets you want. A hidden widget keeps its size and comes back at that size when shown again."
            actions={<CollapseToggle collapsed={isCardCollapsed('dashboard')} onToggle={() => toggleCard('dashboard')} label="Dashboard" />}
          />
          <div className={isCardCollapsed('dashboard') ? 'hidden' : 'space-y-3 p-4'}>
            {!canCustomise && (
              <p className="text-sm text-slate-500 dark:text-slate-400">Your role does not allow changing the dashboard layout.</p>
            )}
            {/* Dashboard tab (1.17.7): the toggles, sizes and names
                below apply to the selected tab — Global first, then
                one tab per engine. */}
            <div className="flex flex-wrap items-center gap-2">
              <label className="text-sm font-medium" htmlFor="ms-dash-tab">
                Dashboard tab
              </label>
              <select
                id="ms-dash-tab"
                className={inputCls}
                value={dashTab}
                disabled={!canCustomise}
                onChange={(e) => switchDashTab(e.target.value)}
              >
                {dashTabOptions.map((t) => (
                  <option key={t.slug} value={t.slug}>
                    {t.label}
                  </option>
                ))}
              </select>
              <span className="text-xs text-slate-500 dark:text-slate-400">The widgets below belong to this tab.</span>
            </div>
            {/* Columns per breakpoint (1.17.4, brief §3.3): how many
                columns the card grid uses on a wide screen, a tablet
                and a phone. 1–12 each; widgets wider than the grid
                shrink to fit. */}
            <div className="flex flex-wrap items-end gap-4 rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-700">
              {(
                [
                  ['desktop', 'Columns on a wide screen'],
                  ['tablet', 'Columns on a tablet'],
                  ['phone', 'Columns on a phone'],
                ] as [keyof DashboardColumns, string][]
              ).map(([bp, label]) => (
                <label key={bp} className="text-sm">
                  <span className="mb-1 block font-medium">{label}</span>
                  <input
                    type="number"
                    min={1}
                    max={12}
                    step={1}
                    className={`${inputCls} w-20 py-1 text-sm`}
                    value={columnsDraft[bp]}
                    disabled={!canCustomise}
                    aria-label={label}
                    onChange={(e) => changeColumns(bp, e.target.value)}
                  />
                </label>
              ))}
              <p className="pb-1 text-xs text-slate-500 dark:text-slate-400">1–12 columns each. Widgets wider than the grid shrink to fit.</p>
            </div>
            {dashWidgets.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">Loading widgets…</p>
            ) : (
              <div className="space-y-3">
                {dashGroups.map((g) => (
                  <div key={g.key}>
                    <h3 className="mb-1 text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
                      {g.label} ({g.widgets.length})
                    </h3>
                    <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200 dark:divide-slate-800 dark:border-slate-700">
                      {g.widgets.map((w) => {
                        const hidden = dashLayout.hidden.includes(w.key)
                        const renaming = renamingWidget === w.key
                        return (
                          <li key={w.key} className="flex flex-wrap items-center gap-2 px-2 py-1.5 text-sm">
                            <label className="flex min-w-0 items-center gap-2 font-medium">
                              <input
                                type="checkbox"
                                className="h-4 w-4 shrink-0 accent-teal-600"
                                checked={!hidden}
                                disabled={!canCustomise}
                                onChange={() => toggleDashboardWidget(w)}
                              />
                              <span className="truncate">
                                {w.label}
                                {w.label !== w.title && <span className="ml-1 text-xs font-normal text-slate-500">({w.title})</span>}
                              </span>
                            </label>
                            {/* 1.17.14: no flex-wrap INSIDE the
                                controls — the size select used to
                                fill the span (w-full beat w-auto)
                                and push the pencil onto a second
                                line. The row itself still wraps, so
                                on a phone the whole control group
                                drops below the label instead. */}
                            <span className="ml-auto flex items-center gap-2">
                              {isKpiWidget(w) ? (
                                <span className="text-xs text-slate-500 dark:text-slate-400">Always compact</span>
                              ) : (
                                <select
                                  className={selectAutoCls}
                                  value={`${w.size[0]}x${w.size[1]}`}
                                  disabled={!canCustomise}
                                  aria-label={`Size of ${w.label}`}
                                  onChange={(e) => {
                                    const [c, r] = e.target.value.split('x').map(Number)
                                    resizeDashboardWidget(w, [c, r])
                                  }}
                                >
                                  {w.sizes.map((s) => (
                                    <option key={`${s[0]}x${s[1]}`} value={`${s[0]}x${s[1]}`}>
                                      {sizeLabel(s, dashColumns.desktop)}
                                    </option>
                                  ))}
                                </select>
                              )}
                              {/* 1.25.0 (dashboard-ux-brief.md §5): the
                                  same display-mode + text-size choice
                                  the dashboard page offers — mode only
                                  where the widget has both a number and
                                  a picture to show. */}
                              {entryModes(w).length > 1 && (
                                <select
                                  className={selectAutoCls}
                                  value={displayModeFor(dashLayout, w)}
                                  disabled={!canCustomise}
                                  aria-label={`Display mode of ${w.label}`}
                                  title="Numbers, picture, or both"
                                  onChange={(e) => setDashboardWidgetMode(w, e.target.value as DisplayMode)}
                                >
                                  {entryModes(w).map((m) => (
                                    <option key={m} value={m}>
                                      {DISPLAY_MODE_LABELS[m]}
                                    </option>
                                  ))}
                                </select>
                              )}
                              {entryChartTypes(w).length > 1 && (
                                <select
                                  className={selectAutoCls}
                                  value={chartTypeFor(dashLayout, w) ?? ''}
                                  disabled={!canCustomise}
                                  aria-label={`Chart type of ${w.label}`}
                                  title="Chart type"
                                  onChange={(e) => setDashboardWidgetChartType(w, e.target.value as ChartType)}
                                >
                                  {entryChartTypes(w).map((c) => (
                                    <option key={c} value={c}>
                                      {CHART_TYPE_LABELS[c]}
                                    </option>
                                  ))}
                                </select>
                              )}
                              <select
                                className={selectAutoCls}
                                value={textSizeFor(dashLayout, w.key)}
                                disabled={!canCustomise}
                                aria-label={`Text size of ${w.label}`}
                                title="Text size"
                                onChange={(e) => setDashboardWidgetTextSize(w, Number(e.target.value) as TextSize)}
                              >
                                {TEXT_SIZE_OPTIONS.map((o) => (
                                  <option key={o.value} value={o.value}>
                                    {o.label}
                                  </option>
                                ))}
                              </select>
                              {renaming ? (
                                <input
                                  className={`${inputCls} w-40 py-1 text-xs`}
                                  value={renameDraft}
                                  maxLength={60}
                                  autoFocus
                                  aria-label={`Rename ${w.title}`}
                                  onChange={(e) => setRenameDraft(e.target.value)}
                                  onBlur={() => {
                                    if (renameDraft !== w.label) renameDashboardWidget(w, renameDraft)
                                    setRenamingWidget(null)
                                  }}
                                  onKeyDown={(e) => {
                                    if (e.key === 'Enter') {
                                      if (renameDraft !== w.label) renameDashboardWidget(w, renameDraft)
                                      setRenamingWidget(null)
                                    } else if (e.key === 'Escape') {
                                      setRenamingWidget(null)
                                    }
                                  }}
                                />
                              ) : (
                                <button
                                  type="button"
                                  className="rounded p-1 text-slate-500 hover:bg-slate-100 hover:text-slate-700 disabled:opacity-50 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-200"
                                  disabled={!canCustomise}
                                  aria-label={`Rename ${w.title}`}
                                  title={`Rename ${w.title}`}
                                  onClick={() => {
                                    setRenameDraft(w.label)
                                    setRenamingWidget(w.key)
                                  }}
                                >
                                  <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                    <path d="M17 3a2.83 2.83 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z" />
                                  </svg>
                                </button>
                              )}
                            </span>
                          </li>
                        )
                      })}
                    </ul>
                  </div>
                ))}
              </div>
            )}
            {/* My widgets (1.17.7): each of the user's own widgets
                shows which tab it lives on, and moving it there moves
                the widget — it leaves the tab it was on. */}
            {dashCustomWidgets.length > 0 && (
              <div>
                <h3 className="mb-2 text-sm font-semibold">My widgets ({dashCustomWidgets.length})</h3>
                <ul className="space-y-2">
                  {dashCustomWidgets.map((w) => (
                    <li key={w.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                      <span className="font-medium">{w.label}</span>
                      <span className="text-xs text-slate-500 dark:text-slate-400">on: {tabLabel(w.tab ?? 'global')}</span>
                      {/* 1.25.0: custom widgets gain text size only
                          (no display mode — a note/rss/links widget
                          has no chart), same as the dashboard page. */}
                      <select
                        className={selectAutoCls}
                        value={normaliseTextSize(w.text_size) ?? DEFAULT_TEXT_SIZE}
                        disabled={!canCustomise}
                        aria-label={`Text size of ${w.label}`}
                        title="Text size"
                        onChange={(e) => setCustomWidgetTextSize(w, Number(e.target.value) as TextSize)}
                      >
                        {TEXT_SIZE_OPTIONS.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </select>
                      <select
                        className={`${selectAutoCls} ml-auto`}
                        value={w.tab ?? 'global'}
                        disabled={!canCustomise}
                        aria-label={`Move ${w.label} to another dashboard tab`}
                        onChange={(e) => void moveCustomWidget(w, e.target.value)}
                      >
                        {dashTabOptions.map((t) => (
                          <option key={t.slug} value={t.slug}>
                            {t.label}
                          </option>
                        ))}
                      </select>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="flex flex-wrap items-center gap-3">
              <Button variant="secondary" disabled={!canCustomise || resetting} onClick={() => setResetOpen(true)}>
                Reset dashboard to empty
              </Button>
              <p className="text-xs text-slate-500 dark:text-slate-400">Reset removes all built-in widgets from every dashboard tab. Your own widgets — notes, feeds, links — stay.</p>
            </div>
          </div>
        </Card>

        {/* Appearance (1.27.0): theme + topology icon set, per user. */}
        <Card id="section-appearance" className="scroll-mt-20 p-4">
          <CardHeader title="Appearance" sub="Your theme and topology icon set — yours only. The theme applies to the whole of MosNIC." actions={<CollapseToggle collapsed={isCardCollapsed('appearance')} onToggle={() => toggleCard('appearance')} label="Appearance" />} />
          <div className={isCardCollapsed('appearance') ? 'hidden' : 'space-y-3 p-4'}>
            <AppearancePicker />
          </div>
        </Card>

        {/* Notifications */}
        <Card id="section-notifications" className="scroll-mt-20 p-4">
          <CardHeader title="Notifications" sub="Which events alert you, and how. Turn everything off here to silence your own alerts without affecting anyone else." actions={<CollapseToggle collapsed={isCardCollapsed('notifications')} onToggle={() => toggleCard('notifications')} label="Notifications" />} />
          <div className={isCardCollapsed('notifications') ? 'hidden' : 'space-y-3 p-4'}>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={notificationsEnabled} onChange={(e) => setNotificationsEnabled(e.target.checked)} />
              All notifications for me
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={telegramEnabled} onChange={(e) => setTelegramEnabled(e.target.checked)} />
              Telegram alerts for me
            </label>
            <Button
              disabled={saving === 'notifications'}
              onClick={() =>
                void save('notifications', {
                  notifications_enabled: notificationsEnabled,
                  telegram_enabled: telegramEnabled,
                })
              }
            >
              {saving === 'notifications' ? 'Saving…' : 'Save notification preferences'}
            </Button>
          </div>

          <div className="border-t border-slate-200 px-4 py-3 dark:border-slate-800">
            <h3 className="mb-2 text-sm font-semibold">My notification rules ({rows.length})</h3>
            {rows.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">No rules yet — add one below. Each rule is yours only.</p>
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-slate-500 dark:text-slate-400">
                    <th scope="col" className="py-1 pr-2 font-medium">Status</th>
                    <th scope="col" className="py-1 pr-2 font-medium">Channel</th>
                    <th scope="col" className="py-1 pr-2 font-medium">Event</th>
                    <th scope="col" className="py-1 pr-2 font-medium">Details</th>
                    <th scope="col" className="py-1 text-right font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr key={String(row.id)} className="border-t border-slate-200 dark:border-slate-800">
                      <td className="py-1.5 pr-2">
                        <Badge color={row.enabled ? 'green' : 'slate'}>{row.enabled ? 'on' : 'off'}</Badge>
                      </td>
                      <td className="py-1.5 pr-2 font-medium whitespace-nowrap">{row.channel}</td>
                      <td className="py-1.5 pr-2 whitespace-nowrap text-slate-500">{row.event_type}</td>
                      <td className="py-1.5 pr-2 text-xs break-all text-slate-500">
                        {row.channel === 'telegram'
                          ? (configString(row.config, 'chat_id') || 'my chat id from below')
                          : row.channel === 'email'
                            ? configString(row.config, 'recipients')
                            : configString(row.config, 'url')}
                      </td>
                      <td className="py-1.5 text-right whitespace-nowrap">
                        <span className="inline-flex gap-1">
                          <Button variant="secondary" onClick={() => void toggleRow(row)}>
                            {row.enabled ? 'Disable' : 'Enable'}
                          </Button>
                          <Button variant="danger" onClick={() => void deleteRow(row)}>
                            Delete
                          </Button>
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            <form onSubmit={createRow} className="mt-4 grid gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="grid gap-3 md:grid-cols-2">
                <Field dense label="Channel" htmlFor="ms-channel">
                  <select id="ms-channel" className={inputCls} value={newChannel} onChange={(e) => setNewChannel(e.target.value)}>
                    {CHANNELS.map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                </Field>
                <Field dense label="Event" htmlFor="ms-event">
                  <select id="ms-event" className={inputCls} value={newEvent} onChange={(e) => setNewEvent(e.target.value)}>
                    {EVENT_TYPES.map((t) => (
                      <option key={t.value} value={t.value}>{t.label}</option>
                    ))}
                  </select>
                </Field>
              </div>
              {newChannel === 'telegram' && (
                <Field dense label="Chat ID" htmlFor="ms-chat" hint="Leave blank to use your chat id from the Telegram section below.">
                  <input id="ms-chat" className={inputCls} value={cfgChatId} onChange={(e) => setCfgChatId(e.target.value)} placeholder="e.g. 1537591525" />
                </Field>
              )}
              {newChannel === 'email' && (
                <Field dense label="Recipients" htmlFor="ms-email" hint="Comma-separated email addresses.">
                  <input id="ms-email" className={inputCls} value={cfgRecipients} onChange={(e) => setCfgRecipients(e.target.value)} placeholder="noc@example.com" />
                </Field>
              )}
              {newChannel === 'webhook' && (
                <Field dense label="Webhook URL" htmlFor="ms-url" hint="Events are POSTed here as JSON.">
                  <input id="ms-url" type="url" className={inputCls} value={cfgUrl} onChange={(e) => setCfgUrl(e.target.value)} placeholder="https://example.com/mosnic-events" required />
                </Field>
              )}
              <div>
                <Button type="submit" disabled={rowBusy}>
                  {rowBusy ? 'Saving…' : 'Add notification rule'}
                </Button>
              </div>
            </form>
          </div>
        </Card>

        {/* Telegram */}
        <Card id="section-telegram" className="scroll-mt-20 p-4">
          <CardHeader title="Telegram" sub="Your own Telegram chat. Messages are sent via the shared bot — the bot token itself is a system setting, set by a superadmin in System settings." actions={<CollapseToggle collapsed={isCardCollapsed('telegram')} onToggle={() => toggleCard('telegram')} label="Telegram" />} />
          <div className={isCardCollapsed('telegram') ? 'hidden' : 'space-y-3 p-4'}>
            <Field dense label="My Telegram chat ID" htmlFor="ms-telegram-chat" hint="Your personal or group chat id (e.g. 1537591525). Find it by messaging the bot and asking for your chat id, or from a message you already received.">
              <input id="ms-telegram-chat" className={inputCls} value={telegramChatId} onChange={(e) => setTelegramChatId(e.target.value)} placeholder="e.g. 1537591525" inputMode="numeric" />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button disabled={saving === 'telegram'} onClick={() => void save('telegram', { telegram_chat_id: telegramChatId.trim() })}>
                {saving === 'telegram' ? 'Saving…' : 'Save chat ID'}
              </Button>
              <Button variant="secondary" disabled={telegramTesting || !telegramChatId.trim()} onClick={() => void testTelegram()}>
                {telegramTesting ? 'Testing…' : 'Send test message'}
              </Button>
            </div>
            {telegramTestResult && <p className="text-sm text-slate-600 dark:text-slate-300">{telegramTestResult}</p>}
          </div>
        </Card>

        {/* Reports */}
        <Card id="section-reports" className="scroll-mt-20 p-4">
          <CardHeader title="Reports" sub="Where your scheduled reports go, and how detailed they are by default. The organisation's logo and name are set by an admin in Report Branding, not here." actions={<CollapseToggle collapsed={isCardCollapsed('reports')} onToggle={() => toggleCard('reports')} label="Reports" />} />
          <div className={isCardCollapsed('reports') ? 'hidden' : 'space-y-3 p-4'}>
            <Field dense label="My report email" htmlFor="ms-report-email" hint="Scheduled reports you create are emailed here unless you give different recipients. Blank means your account email.">
              <input id="ms-report-email" type="email" className={inputCls} value={reportEmail} onChange={(e) => setReportEmail(e.target.value)} placeholder={user?.email ?? 'you@example.com'} />
            </Field>
            <Field dense label="My default detail level" htmlFor="ms-report-tier" hint="Used when you schedule a report without picking a level.">
              <select id="ms-report-tier" className={inputCls} value={reportTier} onChange={(e) => setReportTier(e.target.value)}>
                <option value="executive">For leadership (Executive)</option>
                <option value="senior">For team leads (Senior)</option>
                <option value="junior">For engineers (Junior)</option>
              </select>
            </Field>
            <div>
              <p className="mb-2 text-sm font-medium">My default report sections</p>
              <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">Used when you schedule a report without picking sections. Tick none to use the usual sections for the report type.</p>
              <div className="flex flex-wrap gap-2">
                {ALL_SECTIONS.map((s) => (
                  <label key={s.value} className="flex items-center gap-1.5 rounded-full border border-slate-200 px-3 py-1 text-sm dark:border-slate-700">
                    <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={reportSections.includes(s.value)} onChange={() => toggleSection(s.value)} />
                    {s.label}
                  </label>
                ))}
              </div>
            </div>
            <Button
              disabled={saving === 'reports'}
              onClick={() =>
                void save('reports', {
                  report_email: reportEmail.trim(),
                  report_default_tier: reportTier,
                  report_default_sections: reportSections,
                })
              }
            >
              {saving === 'reports' ? 'Saving…' : 'Save report preferences'}
            </Button>
            <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
              <h3 className="mb-2 text-sm font-semibold">My scheduled reports ({scheduled.length})</h3>
              {scheduled.length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  None yet — <Link className="text-teal-600 hover:underline" to="/reports/scheduled">schedule one</Link>.
                </p>
              ) : (
                <ul className="space-y-1 text-sm">
                  {scheduled.map((r) => (
                    <li key={String(r.id)} className="flex flex-wrap gap-2">
                      <span className="font-medium">{r.name}</span>
                      <span className="text-slate-500">
                        {r.report_type} · {r.tier} · {r.schedule_type} · {(r.recipients ?? []).join(', ')}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </Card>

        {/* Integrations — own NetBox */}
        <Card id="section-integrations" className="scroll-mt-20 p-4">
          <CardHeader
            title="Integrations — NetBox"
            sub={
              netboxSource === 'mine'
                ? 'You are using your own NetBox connection (set below).'
                : netboxSource === 'system_default'
                  ? 'You are using the shared system NetBox connection. Set your own URL and token below to use a different instance instead.'
                  : 'Connect your own NetBox instance. The API token is stored server-side and never shown here.'
            }
            actions={<CollapseToggle collapsed={isCardCollapsed('integrations')} onToggle={() => toggleCard('integrations')} label="Integrations — NetBox" />}
          />
          <div className={isCardCollapsed('integrations') ? 'hidden' : 'space-y-3 p-4'}>
            <Field dense label="NetBox URL" htmlFor="ms-netbox-url" hint="Base URL of your NetBox, e.g. http://192.168.1.17:8000">
              <input id="ms-netbox-url" className={inputCls} value={netboxUrl} onChange={(e) => setNetboxUrl(e.target.value)} placeholder="http://192.168.1.17:8000" />
            </Field>
            <Field
              label="API token"
              htmlFor="ms-netbox-token"
              hint={
                netboxTokenSaved
                  ? 'A token is saved (shown as ********). Leave it as-is to keep it, or paste a new one to replace it. The token needs read access to devices.'
                  : 'Create one in NetBox: Admin → API Tokens, with read access to devices.'
              }
            >
              <input
                id="ms-netbox-token"
                className={inputCls}
                type="password"
                value={netboxToken}
                onChange={(e) => {
                  setNetboxToken(e.target.value)
                  setNetboxTokenSaved(false)
                }}
                placeholder="NetBox API token"
                autoComplete="off"
              />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button
                disabled={saving === 'netbox'}
                onClick={() => {
                  const body: Record<string, unknown> = { netbox_url: netboxUrl.trim() }
                  if (netboxToken && netboxToken !== MASKED) body.netbox_token = netboxToken
                  void save('netbox', body).then((ok) => {
                    if (ok && body.netbox_token) {
                      setNetboxToken(MASKED)
                      setNetboxTokenSaved(true)
                    }
                  })
                }}
              >
                {saving === 'netbox' ? 'Saving…' : 'Save my NetBox connection'}
              </Button>
              <Button variant="secondary" disabled={netboxTesting} onClick={() => void testNetbox()}>
                {netboxTesting ? 'Testing…' : 'Test connection'}
              </Button>
            </div>
            {netboxTestResult && <p className="text-sm text-slate-600 dark:text-slate-300">{netboxTestResult}</p>}
            <p className="text-xs text-slate-500 dark:text-slate-400">
              You can also browse NetBox on the <Link className="text-teal-600 hover:underline" to="/netbox">NetBox page</Link> — it uses this connection.
            </p>
          </div>
        </Card>
      </div>

      {settings !== null && (
        <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
          System settings — the SMTP server, the Telegram bot token, RADIUS, roles and backups — are not here. A superadmin manages them in{' '}
          <Link className="text-teal-600 hover:underline" to="/settings">System settings</Link>.
        </p>
      )}

      <ConfirmDialog
        open={resetOpen}
        onClose={() => setResetOpen(false)}
        onConfirm={() => void resetDashboard()}
        title="Reset dashboard to empty"
        message="Resets your dashboard to empty — all built-in widgets are removed. Your own widgets — notes, feeds, links — stay."
        confirmLabel="Reset dashboard"
      />
    </div>
  )
}

import { api } from './client'

/**
 * Dashboard widgets + profile + date/time range (1.13.0, brief
 * the design notes/dashboard-widgets-brief.md §2, §6, §7).
 *
 * The registry is the server's (`GET /dashboard/widgets`); this file
 * only holds the shape + the fallback registry used when that endpoint
 * has not landed yet (the backend build runs in parallel). Empty by
 * default (1.15.0, brief §2.6): a fresh user sees an EMPTY dashboard
 * — DEFAULT_LAYOUT hides every registry key — and adds only the
 * widgets they want. A saved layout is untouched; reset returns to
 * this empty default.
 */

export type WidgetKind = 'range-aware' | 'current-state' | 'tool'

/** Display mode (1.24.0, dashboard-ux-brief.md §3): stats = the
 *  numbers behind the widget as plain rows; graphical = the chart;
 *  both = stats above the chart. Only widgets that have both a
 *  number and a picture offer all three. */
export type DisplayMode = 'stats' | 'graphical' | 'both'
export const DISPLAY_MODES: DisplayMode[] = ['stats', 'graphical', 'both']

/** Chart type (1.30.20): the picture form a chartable widget draws.
 *  Only the forms a widget's data can honestly draw are offered
 *  (registry `chart_types`); trend is the area chart, line the same
 *  series without the fill. */
export type ChartType = 'pie' | 'bar' | 'line' | 'trend'
export const CHART_TYPES: ChartType[] = ['pie', 'bar', 'line', 'trend']

/** Text size (1.24.0, §4; 1.26.0 numeric): per widget, in px —
 *  10/12/14/16/18/20, steps of 2, agreed with the user 2026-12-03
 *  (the 1.24.0 S/M/L steps felt flat). 14 is the default, exactly
 *  today's sizes. Layouts saved under 1.24.0/1.25.x carry
 *  'small'/'medium'/'large': they map through LEGACY_TEXT_SIZE_MAP
 *  (S→12, M→14, L→16) on read and re-store as numbers on the next
 *  save — never dropped, never a 400. */
export type TextSize = 10 | 12 | 14 | 16 | 18 | 20
export const TEXT_SIZES: TextSize[] = [10, 12, 14, 16, 18, 20]
export const DEFAULT_TEXT_SIZE: TextSize = 14
export const LEGACY_TEXT_SIZE_MAP: Record<string, TextSize> = {
  small: 12,
  medium: 14,
  large: 16,
}

/** One text-size value to its numeric px size, or null when it is
 *  not a size at all. Accepts the 1.26.0 numbers and the 1.24.0
 *  S/M/L strings. */
export function normaliseTextSize(value: unknown): TextSize | null {
  if (typeof value === 'number' && Number.isInteger(value) && (TEXT_SIZES as number[]).includes(value))
    return value as TextSize
  if (typeof value === 'string' && LEGACY_TEXT_SIZE_MAP[value.trim().toLowerCase()] !== undefined)
    return LEGACY_TEXT_SIZE_MAP[value.trim().toLowerCase()]
  return null
}

export interface WidgetEntry {
  key: string
  title: string
  permission: string
  kind: WidgetKind
  /** Allowed sizes as [cols, rows] pairs. */
  sizes: [number, number][]
  default_size: [number, number]
  visible: boolean
  size: [number, number]
  label: string
  /** False only for a widget whose feature has not landed yet —
   *  it renders "not available yet" and is never
   *  permission-gated. Absent means true. */
  available?: boolean
  /** When present, the widget is permitted when the caller holds ANY
   *  of these (engine-status, per engine — brief §4.1). */
  engine_permissions?: string[]
  /** Which tab(s) the widget belongs to (1.17.7): "global" (the KPI
   *  strip, Global only), "all" (every tab), or an engine slug (that
   *  tab, and Global where it is also addable). Absent means "all". */
  scope?: string
  /** Display modes the widget offers (1.24.0); absent means
   *  stats-only. The server sends this from the registry. */
  modes?: DisplayMode[]
  /** The mode rendered when the layout stores none for this widget. */
  default_display?: DisplayMode
  /** Chart forms the widget offers (1.30.20); absent/empty means no
   *  chart choice. The server sends this from the registry. */
  chart_types?: ChartType[]
  /** The chart form rendered when the layout stores none. */
  default_chart_type?: ChartType
}

export type CustomWidgetType = 'note' | 'rss' | 'links'

export interface CustomWidget {
  id: string
  type: CustomWidgetType
  label: string
  size: [number, number]
  config: Record<string, unknown>
  /** The tab the widget lives on (1.17.7): "global" or one engine
   *  slug. Absent means Global, as before. */
  tab?: string
  /** Text size (1.24.0): custom widgets gain text_size only — no
   *  display mode (a note/rss/links widget has no chart). Absent
   *  means Medium. */
  text_size?: TextSize
}

export interface DashboardWidgetsResponse {
  widgets: WidgetEntry[]
  custom_widgets: CustomWidget[]
}

export type RangePreset = '24h' | '7d' | '30d' | 'custom'

export interface DashboardRange {
  preset: RangePreset
  from: string | null
  to: string | null
}

export interface DashboardLayout {
  hidden: string[]
  sizes: Record<string, [number, number]>
  labels: Record<string, string>
  /** Display order of the built-in widgets (1.17.4, brief §3.1):
   *  drag-and-drop writes it; an empty/absent order means registry
   *  order. Stored canonically (every key exactly once) by the
   *  backend; normaliseOrder below is the frontend safety net. */
  order: string[]
  /** Display mode per widget (1.24.0): only non-default choices are
   *  stored — a missing entry means the widget's default. */
  display: Record<string, DisplayMode>
  /** Text size per widget (1.24.0): only non-Medium choices stored. */
  text_size: Record<string, TextSize>
  /** Chart type per widget (1.30.20): only non-default choices are
   *  stored — a missing entry means the widget's default chart. */
  chart_type: Record<string, ChartType>
}

/** Text-size scale (1.24.0, brief §4 D3; 1.26.0 numeric): one table
 *  in one place, next to SIZE_LABELS. 14 is exactly today's sizes
 *  (title text-sm, KPI number text-2xl, posture text-4xl, chart
 *  ticks 12, tooltip 13); each step moves everything two px, so the
 *  change is visible — including the big KPI numbers, which grow
 *  with the size. Body text scales through the .widget-text-N
 *  classes in index.css (the card body wrapper carries them), so no
 *  per-element edit is needed in every widget. */
export const TEXT_SIZE_SCALE: Record<
  TextSize,
  { title: string; kpiValue: string; postureScore: string; postureBand: string; tick: number; tooltip: number }
> = {
  10: { title: 'text-[10px]', kpiValue: 'text-base', postureScore: 'text-2xl', postureBand: 'text-sm', tick: 9, tooltip: 11 },
  12: { title: 'text-xs', kpiValue: 'text-xl', postureScore: 'text-3xl', postureBand: 'text-base', tick: 11, tooltip: 12 },
  14: { title: 'text-sm', kpiValue: 'text-2xl', postureScore: 'text-4xl', postureBand: 'text-lg', tick: 12, tooltip: 13 },
  16: { title: 'text-base', kpiValue: 'text-3xl', postureScore: 'text-5xl', postureBand: 'text-xl', tick: 13, tooltip: 14 },
  18: { title: 'text-lg', kpiValue: 'text-4xl', postureScore: 'text-6xl', postureBand: 'text-2xl', tick: 14, tooltip: 15 },
  20: { title: 'text-xl', kpiValue: 'text-5xl', postureScore: 'text-7xl', postureBand: 'text-2xl', tick: 15, tooltip: 16 },
}

/** Display modes a widget offers, resolved from the entry (server
 *  registry) with the fallback-registry mirror for entries that
 *  predate the field. An explicit server value always wins. */
export function entryModes(entry: WidgetEntry): DisplayMode[] {
  if (entry.modes && entry.modes.length > 0)
    return entry.modes.filter((m) => DISPLAY_MODES.includes(m))
  const def = FALLBACK_REGISTRY.find((w) => w.key === entry.key)
  if (def?.modes && def.modes.length > 0) return def.modes
  if (entry.key === 'posture' || entry.key.startsWith('chart-'))
    return ['stats', 'graphical', 'both']
  return ['stats']
}

/** The mode a widget renders with when the layout stores none. */
export function entryDefaultDisplay(entry: WidgetEntry): DisplayMode {
  const modes = entryModes(entry)
  if (entry.default_display && modes.includes(entry.default_display)) return entry.default_display
  const def = FALLBACK_REGISTRY.find((w) => w.key === entry.key)
  if (def?.default_display && modes.includes(def.default_display)) return def.default_display
  if (entry.key === 'posture') return 'both'
  return modes.includes('graphical') ? 'graphical' : 'stats'
}

/** Effective display mode for a widget: the stored choice when it is
 *  one the widget offers, else the widget's default. */
export function displayModeFor(layout: DashboardLayout, entry: WidgetEntry): DisplayMode {
  const stored = layout.display?.[entry.key]
  const modes = entryModes(entry)
  if (stored && modes.includes(stored)) return stored
  return entryDefaultDisplay(entry)
}

/** Chart forms a widget offers (1.30.20), resolved from the entry
 *  (server registry) with the fallback mirror for entries that
 *  predate the field. An explicit server list — even an empty one —
 *  always wins; a widget with no chart forms offers no choice. */
export function entryChartTypes(entry: WidgetEntry): ChartType[] {
  if (Array.isArray(entry.chart_types))
    return entry.chart_types.filter((c) => CHART_TYPES.includes(c))
  const def = FALLBACK_REGISTRY.find((w) => w.key === entry.key)
  return def?.chart_types ? [...def.chart_types] : []
}

/** The chart form a widget renders with when the layout stores
 *  none, or null when it offers no chart choice. */
export function entryDefaultChartType(entry: WidgetEntry): ChartType | null {
  const types = entryChartTypes(entry)
  if (types.length === 0) return null
  if (entry.default_chart_type && types.includes(entry.default_chart_type))
    return entry.default_chart_type
  const def = FALLBACK_REGISTRY.find((w) => w.key === entry.key)
  if (def?.default_chart_type && types.includes(def.default_chart_type))
    return def.default_chart_type
  return types[0]
}

/** Effective chart type for a widget: the stored choice when it is
 *  one the widget offers, else the widget's default (null when the
 *  widget offers no chart choice). */
export function chartTypeFor(layout: DashboardLayout, entry: WidgetEntry): ChartType | null {
  const stored = layout.chart_type?.[entry.key]
  if (stored && entryChartTypes(entry).includes(stored)) return stored
  return entryDefaultChartType(entry)
}

/** Effective text size for a widget: the stored choice, else 14.
 *  A legacy S/M/L value maps to its number. */
export function textSizeFor(layout: DashboardLayout, key: string): TextSize {
  return normaliseTextSize(layout.text_size?.[key]) ?? DEFAULT_TEXT_SIZE
}

/** Pure drop-target geometry (1.24.0, brief §2 D1): given the pointer
 *  position and the live rects of the cards in ONE zone, the card the
 *  pointer is over and whether the dragged card lands before or after
 *  it (from the pointer's position within that card's box). When the
 *  pointer is in a gap between cards, the nearest card by centre
 *  decides, so gaps and the empty space past the last card still land
 *  somewhere sensible. Call only when the pointer is inside the
 *  zone's grid container. Returns null when the zone has no cards.
 *  `horizontal` is the KPI strip (left/right halves); the card grid
 *  uses top/bottom halves. */
export interface DropTargetRect {
  key: string
  top: number
  bottom: number
  left: number
  right: number
}

export function computeDropTarget(
  x: number,
  y: number,
  rects: DropTargetRect[],
  horizontal: boolean,
): { key: string; before: boolean } | null {
  if (rects.length === 0) return null
  let best = rects[0]
  let bestDist = Infinity
  for (const r of rects) {
    const cx = (r.left + r.right) / 2
    const cy = (r.top + r.bottom) / 2
    const d = (cx - x) * (cx - x) + (cy - y) * (cy - y)
    if (d < bestDist) {
      bestDist = d
      best = r
    }
  }
  const mid = horizontal ? (best.left + best.right) / 2 : (best.top + best.bottom) / 2
  const pos = horizontal ? x : y
  return { key: best.key, before: pos < mid }
}

/** Columns per breakpoint (1.17.4, brief §3.3): how many grid
 *  columns the card grid uses on a wide screen, a tablet and a
 *  phone. Defaults 6/3/1; the backend refuses anything outside
 *  1–12, parseColumns below is the tolerant frontend safety net. */
export interface DashboardColumns {
  desktop: number
  tablet: number
  phone: number
}

export const DEFAULT_COLUMNS: DashboardColumns = { desktop: 6, tablet: 3, phone: 1 }

export function parseColumns(raw: unknown): DashboardColumns {
  const v = parseSettingValue<Partial<DashboardColumns>>(raw, {})
  const n = (x: unknown, d: number) =>
    typeof x === 'number' && Number.isInteger(x) && x >= 1 && x <= 12 ? x : d
  return { desktop: n(v.desktop, 6), tablet: n(v.tablet, 3), phone: n(v.phone, 1) }
}

/** Columns per dashboard page (1.26.0): {"global": 6, "nmap": 4, ...}
 *  — the desktop column count for one tab. The choice on the page
 *  offers 4/6/8/12; anything else in the stored value is dropped
 *  (a tab with no entry falls back to dashboard_columns.desktop).
 *  Unknown tabs and non-integer counts are dropped, never a 400. */
export const COLUMN_OPTIONS = [4, 6, 8, 12]

export function parseColumnsByTab(raw: unknown): Record<string, number> {
  const v = parseSettingValue<Record<string, unknown>>(raw, {})
  const out: Record<string, number> = {}
  if (v && typeof v === 'object') {
    for (const [slug, count] of Object.entries(v)) {
      if (slug !== 'global' && !TAB_SLUGS.has(slug)) continue
      if (typeof count !== 'number' || !Number.isInteger(count) || count < 1 || count > 12) continue
      out[slug] = count
    }
  }
  return out
}

/** Effective column counts for one tab: the global triple, with the
 *  desktop count replaced by that tab's per-page choice when one is
 *  stored. Tablet/phone keep the global values. */
export function columnsForTab(
  columns: DashboardColumns,
  byTab: Record<string, number>,
  tab: string,
): DashboardColumns {
  const desktop = byTab[tab]
  return typeof desktop === 'number' ? { ...columns, desktop } : columns
}

export const DEFAULT_RANGE: DashboardRange = { preset: '24h', from: null, to: null }

/** Plain-language size labels (brief §2.5). Key is "colsxrows". */
export const SIZE_LABELS: Record<string, string> = {
  '1x1': 'Compact — 1 column × 1 row',
  '2x1': 'Wide — 2 columns × 1 row',
  '1x2': 'Tall — 1 column × 2 rows',
  '2x2': 'Large — 2 columns × 2 rows',
  '3x1': 'Extra wide — 3 columns × 1 row',
  '3x2': 'Grand — 3 columns × 2 rows',
  '3x3': 'Tower — 3 columns × 3 rows',
  '6x1': 'Full width — all 6 columns × 1 row',
  '6x2': 'Banner — all 6 columns × 2 rows',
}

export function sizeLabel(size: [number, number], columns = 6): string {
  // A size that spans the whole grid names the grid width: with 4
  // desktop columns a [6, 1] widget is "Full width — all 4 columns".
  // A 6-wide size on a wider grid is no longer full width, so it
  // falls back to the plain "6 columns × 1 row" wording.
  if (size[0] >= columns) {
    return size[1] === 1
      ? `Full width — all ${columns} columns × 1 row`
      : size[1] === 2
        ? `Banner — all ${columns} columns × 2 rows`
        : `Full width — all ${columns} columns × ${size[1]} rows`
  }
  if (size[0] === 6) {
    return `${size[0]} columns × ${size[1]} row${size[1] === 1 ? '' : 's'}`
  }
  return SIZE_LABELS[`${size[0]}x${size[1]}`] ?? `${size[0]} columns × ${size[1]} rows`
}

export function sizeKey(size: [number, number]): string {
  return `${size[0]}x${size[1]}`
}

/**
 * Grid span classes. These are literal strings (not built at runtime)
 * so Tailwind's content scanner picks them up at build time.
 * A widget span wider than the grid at a breakpoint clamps to that
 * breakpoint's column count (brief §3.3): clampedSpanClasses does
 * the clamping per breakpoint from the user's dashboard_columns.
 * Phone is the unprefixed table (base grid), tablet md:, desktop xl:.
 */
export const COL_SPAN_CLASS: Record<number, string> = {
  1: '',
  2: 'col-span-2',
  3: 'col-span-3',
  4: 'col-span-4',
  5: 'col-span-5',
  6: 'col-span-6',
  7: 'col-span-7',
  8: 'col-span-8',
  9: 'col-span-9',
  10: 'col-span-10',
  11: 'col-span-11',
  12: 'col-span-12',
}
export const MD_COL_SPAN_CLASS: Record<number, string> = {
  1: '',
  2: 'md:col-span-2',
  3: 'md:col-span-3',
  4: 'md:col-span-4',
  5: 'md:col-span-5',
  6: 'md:col-span-6',
  7: 'md:col-span-7',
  8: 'md:col-span-8',
  9: 'md:col-span-9',
  10: 'md:col-span-10',
  11: 'md:col-span-11',
  12: 'md:col-span-12',
}
export const XL_COL_SPAN_CLASS: Record<number, string> = {
  1: '',
  2: 'xl:col-span-2',
  3: 'xl:col-span-3',
  4: 'xl:col-span-4',
  5: 'xl:col-span-5',
  6: 'xl:col-span-6',
  7: 'xl:col-span-7',
  8: 'xl:col-span-8',
  9: 'xl:col-span-9',
  10: 'xl:col-span-10',
  11: 'xl:col-span-11',
  12: 'xl:col-span-12',
}

/** Span classes for a widget of `cols` columns, clamped per
 *  breakpoint to the user's column counts (brief §3.3). */
export function clampedSpanClasses(cols: number, columns: DashboardColumns): string {
  const base = Math.min(cols, columns.phone)
  const md = Math.min(cols, columns.tablet)
  const xl = Math.min(cols, columns.desktop)
  return [COL_SPAN_CLASS[base] ?? '', MD_COL_SPAN_CLASS[md] ?? '', XL_COL_SPAN_CLASS[xl] ?? '']
    .filter(Boolean)
    .join(' ')
}

/** Grid column-count classes per breakpoint (literal tables, same
 *  Tailwind-scanner rule as the span tables). */
export const GRID_COLS_CLASS: Record<number, string> = {
  1: 'grid-cols-1',
  2: 'grid-cols-2',
  3: 'grid-cols-3',
  4: 'grid-cols-4',
  5: 'grid-cols-5',
  6: 'grid-cols-6',
  7: 'grid-cols-7',
  8: 'grid-cols-8',
  9: 'grid-cols-9',
  10: 'grid-cols-10',
  11: 'grid-cols-11',
  12: 'grid-cols-12',
}
export const MD_GRID_COLS_CLASS: Record<number, string> = {
  1: 'md:grid-cols-1',
  2: 'md:grid-cols-2',
  3: 'md:grid-cols-3',
  4: 'md:grid-cols-4',
  5: 'md:grid-cols-5',
  6: 'md:grid-cols-6',
  7: 'md:grid-cols-7',
  8: 'md:grid-cols-8',
  9: 'md:grid-cols-9',
  10: 'md:grid-cols-10',
  11: 'md:grid-cols-11',
  12: 'md:grid-cols-12',
}
export const XL_GRID_COLS_CLASS: Record<number, string> = {
  1: 'xl:grid-cols-1',
  2: 'xl:grid-cols-2',
  3: 'xl:grid-cols-3',
  4: 'xl:grid-cols-4',
  5: 'xl:grid-cols-5',
  6: 'xl:grid-cols-6',
  7: 'xl:grid-cols-7',
  8: 'xl:grid-cols-8',
  9: 'xl:grid-cols-9',
  10: 'xl:grid-cols-10',
  11: 'xl:grid-cols-11',
  12: 'xl:grid-cols-12',
}

/** Grid classes for the card grid at the user's column counts. */
export function gridColsClasses(columns: DashboardColumns): string {
  return [GRID_COLS_CLASS[columns.phone] ?? 'grid-cols-1',
    MD_GRID_COLS_CLASS[columns.tablet] ?? 'md:grid-cols-3',
    XL_GRID_COLS_CLASS[columns.desktop] ?? 'xl:grid-cols-6'].join(' ')
}
export const ROW_SPAN_CLASS: Record<number, string> = {
  1: 'row-span-1',
  2: 'row-span-2',
  3: 'row-span-3',
}

/** Fallback registry (brief §3) — used only when GET /dashboard/widgets 404s. */
export const FALLBACK_REGISTRY: Omit<WidgetEntry, 'visible' | 'size' | 'label'>[] = [
  { key: 'kpi-total-devices', title: 'Total Devices', permission: 'dashboard.view', kind: 'current-state', sizes: [[1, 1], [2, 1]], default_size: [1, 1], scope: 'global' },
  { key: 'kpi-active-hosts', title: 'Active Hosts', permission: 'dashboard.view', kind: 'current-state', sizes: [[1, 1], [2, 1]], default_size: [1, 1], scope: 'global' },
  { key: 'kpi-open-ports', title: 'Open Ports', permission: 'dashboard.view', kind: 'current-state', sizes: [[1, 1], [2, 1]], default_size: [1, 1], scope: 'global' },
  { key: 'kpi-services', title: 'Services', permission: 'dashboard.view', kind: 'current-state', sizes: [[1, 1], [2, 1]], default_size: [1, 1], scope: 'global' },
  { key: 'kpi-scans', title: 'Scans', permission: 'dashboard.view', kind: 'range-aware', sizes: [[1, 1], [2, 1]], default_size: [1, 1], scope: 'global' },
  { key: 'kpi-vulnerabilities', title: 'Vulnerabilities', permission: 'dashboard.view', kind: 'range-aware', sizes: [[1, 1], [2, 1]], default_size: [1, 1], scope: 'global' },
  { key: 'kpi-unknown-devices', title: 'Unknown Devices', permission: 'dashboard.view', kind: 'current-state', sizes: [[1, 1], [2, 1]], default_size: [1, 1], scope: 'global' },
  { key: 'posture', title: 'Security posture', permission: 'dashboard.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'both', chart_types: ['trend', 'line', 'bar'], default_chart_type: 'trend' },
  { key: 'vuln-summary', title: 'Vulnerabilities (summary + by source)', permission: 'findings.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2] },
  { key: 'chart-hosts-discovered', title: 'Hosts discovered', permission: 'dashboard.view', kind: 'range-aware', sizes: [[2, 1], [3, 1], [3, 2], [6, 1]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'graphical', chart_types: ['trend', 'line', 'bar'], default_chart_type: 'trend' },
  { key: 'chart-top-ports', title: 'Top open ports', permission: 'dashboard.view', kind: 'current-state', sizes: [[2, 1], [3, 1], [3, 2], [6, 1]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'graphical', chart_types: ['bar', 'pie'], default_chart_type: 'bar' },
  { key: 'chart-os', title: 'OS distribution', permission: 'dashboard.view', kind: 'current-state', sizes: [[2, 1], [3, 1], [3, 2], [6, 1]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'graphical', chart_types: ['pie', 'bar'], default_chart_type: 'pie' },
  { key: 'chart-scan-outcomes', title: 'Scan outcomes', permission: 'dashboard.view', kind: 'range-aware', sizes: [[2, 1], [3, 1], [3, 2], [6, 1]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'graphical', chart_types: ['pie', 'bar'], default_chart_type: 'pie' },
  { key: 'chart-severity-donut', title: 'Findings by severity', permission: 'findings.view', kind: 'range-aware', sizes: [[2, 1], [3, 1], [3, 2], [6, 1]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'graphical', chart_types: ['pie', 'bar'], default_chart_type: 'pie' },
  { key: 'chart-top-services', title: 'Top services', permission: 'dashboard.view', kind: 'current-state', sizes: [[2, 1], [3, 1], [3, 2], [6, 1]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'graphical', chart_types: ['bar', 'pie'], default_chart_type: 'bar' },
  { key: 'activity-feed', title: 'Recent activity', permission: 'dashboard.view', kind: 'range-aware', sizes: [[1, 2], [2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 3] },
  { key: 'latest-devices', title: 'Latest devices', permission: 'dashboard.view', kind: 'current-state', sizes: [[1, 2], [2, 2], [3, 2]], default_size: [3, 2] },
  { key: 'engine-status', title: 'Engine status', permission: 'dashboard.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], engine_permissions: ['whatweb.view', 'nikto.view', 'findings.view', 'scans.view'] },
  { key: 'netbox-lookup', title: 'NetBox lookup', permission: 'inventory.view', kind: 'tool', sizes: [[2, 1], [3, 2], [6, 1]], default_size: [3, 2] },
  { key: 'netbox-writeback', title: 'NetBox write-back', permission: 'netbox.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2] },
  { key: 'radius-server', title: 'RADIUS server', permission: 'radius_server.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2] },
  { key: 'tacacs-server', title: 'TACACS+ server', permission: 'tacacs.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2] },
  { key: 'master-scan-progress', title: 'Master Scan progress', permission: 'masterscan.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], available: true },
  { key: 'upcoming-scans', title: 'Upcoming scheduled scans', permission: 'schedules.manage', kind: 'current-state', sizes: [[2, 1], [2, 2], [3, 2]], default_size: [3, 2] },
  // Engine summary widgets (1.17.7): one per tabbed engine, scoped
  // to its own tab (and addable on Global). Sizes Large/Grand/Tower/
  // Banner, default [3, 2] — same as the other summary cards.
  { key: 'engine-nmap-summary', title: 'Nmap summary', permission: 'scans.create', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'nmap' },
  { key: 'engine-masscan-summary', title: 'Masscan summary', permission: 'masscan.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'masscan' },
  { key: 'engine-zmap-summary', title: 'ZMap summary', permission: 'zmap.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'zmap' },
  { key: 'engine-amass-summary', title: 'Amass summary', permission: 'amass.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'amass' },
  { key: 'engine-subfinder-summary', title: 'subfinder summary', permission: 'subfinder.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'subfinder' },
  { key: 'engine-massdns-summary', title: 'massdns summary', permission: 'massdns.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'massdns' },
  { key: 'engine-harvester-summary', title: 'theHarvester summary', permission: 'harvester.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'harvester' },
  { key: 'engine-whatweb-summary', title: 'WhatWeb summary', permission: 'whatweb.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'whatweb' },
  { key: 'engine-nikto-summary', title: 'Nikto summary', permission: 'nikto.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'nikto' },
  { key: 'engine-gobuster-summary', title: 'Gobuster summary', permission: 'gobuster.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'gobuster' },
  { key: 'engine-ffuf-summary', title: 'ffuf summary', permission: 'ffuf.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'ffuf' },
  { key: 'engine-snmp-summary', title: 'SNMP summary', permission: 'snmp.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'snmp' },
  { key: 'engine-prowler-summary', title: 'Prowler summary', permission: 'prowler.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'prowler' },
  // 1.32.0 NetExec summary widget, scoped to its own tab.
  { key: 'engine-netexec-summary', title: 'NetExec summary', permission: 'netexec.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'netexec' },
  // 1.33.0 BloodHound summary widget, scoped to its own tab.
  { key: 'engine-bloodhound-summary', title: 'BloodHound summary', permission: 'bloodhound.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'bloodhound' },
  // 1.34.0 Traceroute summary widget, scoped to its own tab.
  { key: 'engine-traceroute-summary', title: 'Traceroute summary', permission: 'traceroute.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3], [6, 2]], default_size: [3, 2], scope: 'traceroute' },
  // 1.28.0 patch tracking: counts by patch state, gated by
  // patch.view, current-state (not range-aware — patch status is a
  // now-view, not a trend). Not in any default layout.
  { key: 'patch-status', title: 'Patch status', permission: 'patch.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'stats', chart_types: ['pie', 'bar'], default_chart_type: 'pie' },
  // 1.30.0 audit G10: config-drift, syslog-ingest and flow summary
  // widgets — same shape as patch-status (current-state, not
  // range-aware), gated by their engine's .view permission.
  // 1.30.1 D2: all three are scoped to the "Deep Discovery" tab
  // (and addable on Global, like an engine-summary widget).
  { key: 'config-drift-summary', title: 'Config drift', permission: 'config_drift.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery', modes: ['stats', 'graphical', 'both'], default_display: 'stats', chart_types: ['pie', 'bar'], default_chart_type: 'pie' },
  { key: 'syslog-ingest', title: 'Syslog ingest', permission: 'syslog_ingest.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery', modes: ['stats', 'graphical', 'both'], default_display: 'stats', chart_types: ['trend', 'line', 'bar'], default_chart_type: 'trend' },
  { key: 'flow-summary', title: 'Flow', permission: 'flow.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery', modes: ['stats', 'graphical', 'both'], default_display: 'stats', chart_types: ['trend', 'line', 'bar'], default_chart_type: 'trend' },
  // 1.30.5 NetFlow traffic widgets (traffic.view, scope all) — in
  // the server registry since 1.30.5; the mirror gains them in
  // 1.30.20 (it was stale at 38 and they never rendered).
  { key: 'traffic-top-talkers', title: 'Top talkers (traffic)', permission: 'traffic.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'both', chart_types: ['bar', 'pie'], default_chart_type: 'bar' },
  { key: 'traffic-top-apps', title: 'Top applications (traffic)', permission: 'traffic.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'both', chart_types: ['bar', 'pie'], default_chart_type: 'bar' },
  { key: 'traffic-over-time', title: 'Traffic over time', permission: 'traffic.view', kind: 'range-aware', sizes: [[2, 1], [3, 1], [3, 2], [6, 1]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'graphical', chart_types: ['trend', 'line', 'bar'], default_chart_type: 'line' },
  { key: 'traffic-top-domains', title: 'Top domains (traffic)', permission: 'traffic.view', kind: 'range-aware', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], modes: ['stats', 'graphical', 'both'], default_display: 'both', chart_types: ['bar', 'pie'], default_chart_type: 'bar' },
  // 1.30.20: seven more Deep Discovery method widgets (scope
  // deep-discovery, like the three 1.30.0 widgets) plus threat
  // feeds and the network map (scope all). All start hidden.
  { key: 'neighbours-summary', title: 'Neighbours', permission: 'neighbours.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery' },
  { key: 'firewall-summary', title: 'Firewall', permission: 'firewall.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery' },
  { key: 'sweep-summary', title: 'LAN sweep', permission: 'sweep.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery' },
  { key: 'wmi-summary', title: 'WMI', permission: 'wmi.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery' },
  { key: 'zeroconf-summary', title: 'mDNS / SSDP', permission: 'zeroconf.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery' },
  { key: 'banner-summary', title: 'Banner', permission: 'banner.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery' },
  { key: 'correlation-summary', title: 'Correlation', permission: 'correlation.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'deep-discovery' },
  { key: 'ioc-summary', title: 'Threat feeds', permission: 'findings.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'all' },
  { key: 'topology-summary', title: 'Network map', permission: 'inventory.view', kind: 'current-state', sizes: [[2, 2], [3, 2], [3, 3]], default_size: [3, 2], scope: 'all' },
]

/**
 * The dashboard tabs (1.17.7, multi-dashboard-tabs-brief.md §2):
 * Global first, then one tab per engine in this fixed order (the v1
 * set; ZAP and Metasploit have no tab). Field order here is load-
 * bearing for the backend parity test (tests/test_global_search_
 * 1_17_0.py parses slug, label, perm, hideWhenOff in that order).
 * `hideWhenOff` is the engine slug whose off-switch hides the tab
 * (the 1.14.0 engines); the 1.10.0 engines hide when off too, via
 * the nav — only the three listed carry the flag in the registry.
 * 1.30.1 D2: one "Deep Discovery" group tab, last — not an engine
 * tab (no hideWhenOff; the backend /dashboard/tabs endpoint decides
 * its visibility from the three widgets' permissions and engines).
 * Its perm is dashboard.view; the three scoped widgets carry their
 * own permissions.
 */
export const DASHBOARD_TABS: { slug: string; label: string; perm: string; hideWhenOff?: string }[] = [
  { slug: 'nmap', label: 'Nmap', perm: 'scans.create' },
  { slug: 'masscan', label: 'Masscan', perm: 'masscan.view' },
  { slug: 'zmap', label: 'ZMap', perm: 'zmap.view' },
  { slug: 'amass', label: 'Amass', perm: 'amass.view' },
  { slug: 'subfinder', label: 'subfinder', perm: 'subfinder.view', hideWhenOff: 'subfinder' },
  { slug: 'massdns', label: 'massdns', perm: 'massdns.view', hideWhenOff: 'massdns' },
  { slug: 'harvester', label: 'theHarvester', perm: 'harvester.view' },
  { slug: 'whatweb', label: 'WhatWeb', perm: 'whatweb.view' },
  { slug: 'nikto', label: 'Nikto', perm: 'nikto.view' },
  { slug: 'gobuster', label: 'Gobuster', perm: 'gobuster.view' },
  { slug: 'ffuf', label: 'ffuf', perm: 'ffuf.view' },
  { slug: 'snmp', label: 'SNMP', perm: 'snmp.view' },
  { slug: 'prowler', label: 'Prowler', perm: 'prowler.view', hideWhenOff: 'prowler' },
  { slug: 'netexec', label: 'NetExec', perm: 'netexec.view', hideWhenOff: 'netexec' },
  { slug: 'bloodhound', label: 'BloodHound', perm: 'bloodhound.view', hideWhenOff: 'bloodhound' },
  { slug: 'traceroute', label: 'Traceroute', perm: 'traceroute.view', hideWhenOff: 'traceroute' },
  { slug: 'deep-discovery', label: 'Deep Discovery', perm: 'dashboard.view' },
]

export const TAB_SLUGS: Set<string> = new Set(DASHBOARD_TABS.map((t) => t.slug))

export function tabLabel(slug: string): string {
  if (slug === 'global') return 'Global'
  return DASHBOARD_TABS.find((t) => t.slug === slug)?.label ?? slug
}

export function tabPermission(slug: string): string {
  return DASHBOARD_TABS.find((t) => t.slug === slug)?.perm ?? 'dashboard.view'
}

/** One engine tab's own layout + range (1.17.7). */
export interface DashboardTabState {
  layout: DashboardLayout
  range: DashboardRange
}

/** The per-user dashboard_tabs envelope: which tab is active, each
 *  engine tab's own layout + range, and the last-seen timestamp per
 *  tab (for the unread-critical badge). */
export interface DashboardTabs {
  active: string
  tabs: Record<string, DashboardTabState>
  seen: Record<string, string>
}

export const DEFAULT_TABS_STATE: DashboardTabs = { active: 'global', tabs: {}, seen: {} }

/** Tolerant parse of a stored dashboard_tabs value: unknown tabs
 *  dropped, a corrupt tab entry falls back to that tab's empty
 *  default, a bad `active` falls back to Global. */
export function parseDashboardTabs(raw: unknown): DashboardTabs {
  const v = parseSettingValue<Partial<DashboardTabs>>(raw, {})
  const active =
    typeof v.active === 'string' && (v.active === 'global' || TAB_SLUGS.has(v.active)) ? v.active : 'global'
  const tabs: Record<string, DashboardTabState> = {}
  if (v.tabs && typeof v.tabs === 'object') {
    for (const [slug, entry] of Object.entries(v.tabs as Record<string, unknown>)) {
      if (!TAB_SLUGS.has(slug) || !entry || typeof entry !== 'object') continue
      const e = entry as Record<string, unknown>
      tabs[slug] = { layout: parseLayout(e.layout), range: parseRange(e.range) }
    }
  }
  const seen: Record<string, string> = {}
  if (v.seen && typeof v.seen === 'object') {
    for (const [slug, ts] of Object.entries(v.seen as Record<string, unknown>)) {
      if ((slug === 'global' || TAB_SLUGS.has(slug)) && typeof ts === 'string' && ts) seen[slug] = ts
    }
  }
  return { active, tabs, seen }
}

/** One row of GET /dashboard/tabs: the tab strip's badge data. */
export interface DashboardTabBadge {
  slug: string
  label: string
  running: boolean
  /** Critical findings since the caller last opened the tab; null
   *  for the eight engines that produce no findings. */
  critical_since_seen: number | null
}

/** GET /dashboard/engine/{slug}/summary (§3.3): one engine's summary
 *  card. Sections an engine has no data for are null, never invented. */
export interface EngineSummaryRun {
  id: string
  target?: string
  scan_type?: string
  status: string
  stage?: string | null
  results_count?: number
  hosts_discovered?: number | null
  ports_found?: number | null
  targets?: string[]
  started_at?: string | null
  ended_at?: string | null
  created_at?: string | null
}

export interface EngineSummary {
  slug: string
  label: string
  range: { from: string | null; to: string | null }
  runs: { completed: number; running: number; failed: number; total: number }
  latest: EngineSummaryRun[]
  findings: { critical: number; high: number; medium: number; low: number; total: number } | null
  scan_totals: { hosts_discovered: number; ports_found: number } | null
  found: { emails: number; hosts: number; ips: number } | null
  results_by_kind: Record<string, number> | null
  provider_checks: Record<string, { failed: number; accounts: string[] }> | null
  latest_results: { kind: string; value: string; source?: string | null; created_at?: string | null }[] | null
}

/**
 * The empty default (§2.6, 1.15.0): every registered widget hidden.
 * Computed from the FALLBACK_REGISTRY keys at runtime, never a
 * literal list — a 35th widget stays hidden for no-row users too.
 * Must stay after FALLBACK_REGISTRY (it is derived from it).
 */
export const DEFAULT_LAYOUT: DashboardLayout = {
  hidden: FALLBACK_REGISTRY.map((w) => w.key).sort(),
  sizes: {},
  labels: {},
  order: [],
  display: {},
  text_size: {},
  chart_type: {},
}

// Display modes + chart types: entries that declare them above
// keep them (explicit registry values are never overwritten); the
// rest are stats-only with no chart choice. Chart widgets default
// to graphical and posture to both, mirroring the server registry.
for (const w of FALLBACK_REGISTRY) {
  if (!w.modes) {
    if (w.key === 'posture' || w.key.startsWith('chart-')) w.modes = ['stats', 'graphical', 'both']
    else w.modes = ['stats']
  }
  if (!w.default_display) {
    w.default_display = w.key === 'posture' ? 'both' : w.modes.includes('graphical') ? 'graphical' : 'stats'
  }
}

export const CUSTOM_WIDGET_SIZES: Record<CustomWidgetType, [number, number][]> = {
  note: [[1, 1], [2, 1], [1, 2], [2, 2], [3, 2], [3, 3], [6, 1], [6, 2]],
  rss: [[2, 1], [3, 1], [3, 2], [3, 3], [6, 1]],
  links: [[1, 1], [2, 1], [1, 2], [2, 2], [3, 2]],
}
export const CUSTOM_WIDGET_DEFAULT_SIZE: Record<CustomWidgetType, [number, number]> = {
  note: [3, 2],
  rss: [3, 2],
  links: [2, 1],
}
export const CUSTOM_WIDGET_DESCRIPTIONS: Record<CustomWidgetType, string> = {
  note: 'Note — a free-text note for reminders',
  rss: 'RSS feed — latest items from a website feed',
  links: 'Links — quick links to pages you open often',
}

/** Parse a /my-settings value that may be a JSON object or a JSON string. */
export function parseSettingValue<T>(raw: unknown, fallback: T): T {
  if (raw === undefined || raw === null || raw === '') return fallback
  if (typeof raw === 'object') return raw as T
  if (typeof raw === 'string') {
    try {
      return JSON.parse(raw) as T
    } catch {
      return fallback
    }
  }
  return fallback
}

export function parseLayout(raw: unknown): DashboardLayout {
  // No saved value at all → the empty default (§2.6): every widget
  // hidden. A stored value is parsed as before — a stored row with
  // hidden: [] is a user who chose to show everything, not a default.
  if (raw === undefined || raw === null || raw === '') {
    return { hidden: [...DEFAULT_LAYOUT.hidden], sizes: {}, labels: {}, order: [], display: {}, text_size: {}, chart_type: {} }
  }
  const v = parseSettingValue<Partial<DashboardLayout>>(raw, {})
  const registryKeys = new Set(FALLBACK_REGISTRY.map((w) => w.key))
  const display: Record<string, DisplayMode> = {}
  if (v.display && typeof v.display === 'object') {
    for (const [k, m] of Object.entries(v.display as Record<string, unknown>)) {
      if (registryKeys.has(k) && (m === 'stats' || m === 'graphical' || m === 'both')) display[k] = m
    }
  }
  const text_size: Record<string, TextSize> = {}
  if (v.text_size && typeof v.text_size === 'object') {
    for (const [k, s] of Object.entries(v.text_size as Record<string, unknown>)) {
      // 1.26.0: a legacy S/M/L string maps to its number; the
      // default (14) is not stored.
      const size = normaliseTextSize(s)
      if (registryKeys.has(k) && size !== null && size !== DEFAULT_TEXT_SIZE) text_size[k] = size
    }
  }
  // Chart type (1.30.20): silent-drop, exactly like the backend —
  // unknown widget, unknown value, a form the widget does not
  // offer, or the widget's default (implicit) never survives a
  // parse, and never fails the whole layout.
  const chart_type: Record<string, ChartType> = {}
  if (v.chart_type && typeof v.chart_type === 'object') {
    for (const [k, c] of Object.entries(v.chart_type as Record<string, unknown>)) {
      const def = FALLBACK_REGISTRY.find((w) => w.key === k)
      if (!def || typeof c !== 'string' || !CHART_TYPES.includes(c as ChartType)) continue
      const offered = def.chart_types ?? []
      if (!offered.includes(c as ChartType)) continue
      if (c === def.default_chart_type) continue
      chart_type[k] = c as ChartType
    }
  }
  return {
    hidden: Array.isArray(v.hidden) ? v.hidden.map(String) : [],
    sizes: v.sizes && typeof v.sizes === 'object' ? (v.sizes as Record<string, [number, number]>) : {},
    labels: v.labels && typeof v.labels === 'object' ? (v.labels as Record<string, string>) : {},
    order: normaliseOrder(v.order),
    display,
    text_size,
    chart_type,
  }
}

/** Normalise a stored widget order (1.17.4, brief §3.1): unknown
 *  keys dropped, duplicates dropped (first wins), any key not
 *  listed appended in registry order — so the result always covers
 *  every widget exactly once. `registryKeys` is the live registry
 *  when known, else the fallback registry. */
export function normaliseOrder(order: unknown, registryKeys?: string[]): string[] {
  const keys = registryKeys ?? FALLBACK_REGISTRY.map((w) => w.key)
  const seen = new Set<string>()
  const out: string[] = []
  if (Array.isArray(order)) {
    for (const k of order) {
      if (typeof k === 'string' && keys.includes(k) && !seen.has(k)) {
        seen.add(k)
        out.push(k)
      }
    }
  }
  for (const k of keys) {
    if (!seen.has(k)) out.push(k)
  }
  return out
}

export function parseRange(raw: unknown): DashboardRange {
  const v = parseSettingValue<Partial<DashboardRange>>(raw, {})
  const preset = v.preset === '7d' || v.preset === '30d' || v.preset === 'custom' ? v.preset : '24h'
  return {
    preset,
    from: typeof v.from === 'string' ? v.from : null,
    to: typeof v.to === 'string' ? v.to : null,
  }
}

export function parseCustomWidgets(raw: unknown): CustomWidget[] {
  const v = parseSettingValue<unknown>(raw, [])
  if (!Array.isArray(v)) return []
  return (v as CustomWidget[])
    .filter((c) => c && typeof c === 'object' && typeof c.id === 'string' && typeof c.type === 'string')
    .map((c) => {
      // 1.26.0: a legacy S/M/L text size maps to its number; a bad
      // value falls back to the default (14) rather than breaking
      // the widget.
      const size = normaliseTextSize((c as CustomWidget).text_size)
      return { ...c, text_size: size ?? DEFAULT_TEXT_SIZE } as CustomWidget
    })
}

/**
 * Normalise GET /dashboard/widgets, whose exact envelope is the
 * backend's to choose (brief §7.2 describes the contents, not the
 * envelope): an array, {widgets, custom_widgets}, or {widgets,
 * customWidgets}. Unknown/missing entries fall back to the local
 * registry so the dashboard still renders.
 */
export function normaliseWidgetsResponse(data: unknown, layout: DashboardLayout): DashboardWidgetsResponse {
  let rawWidgets: unknown[] = []
  let rawCustom: unknown[] = []
  if (Array.isArray(data)) rawWidgets = data
  else if (data && typeof data === 'object') {
    const d = data as Record<string, unknown>
    if (Array.isArray(d.widgets)) rawWidgets = d.widgets as unknown[]
    if (Array.isArray(d.custom_widgets)) rawCustom = d.custom_widgets as unknown[]
    else if (Array.isArray(d.customWidgets)) rawCustom = d.customWidgets as unknown[]
    // A bare registry array nested under another key is not expected;
    // anything else falls through to the fallback registry below.
  }
  const byKey = new Map<string, Record<string, unknown>>()
  for (const w of rawWidgets) {
    if (w && typeof w === 'object' && typeof (w as Record<string, unknown>).key === 'string') {
      byKey.set((w as Record<string, unknown>).key as string, w as Record<string, unknown>)
    }
  }
  const widgets: WidgetEntry[] = FALLBACK_REGISTRY.map((def) => {
    const w = byKey.get(def.key)
    const size = (w?.size ?? layout.sizes[def.key] ?? def.default_size) as [number, number]
    const label = typeof w?.label === 'string' && w.label ? (w.label as string) : layout.labels[def.key] || def.title
    const visible =
      typeof w?.visible === 'boolean' ? (w.visible as boolean) : !layout.hidden.includes(def.key)
    const sizes = Array.isArray(w?.sizes) && (w.sizes as unknown[]).length > 0 ? (w.sizes as [number, number][]) : def.sizes
    const available =
      typeof w?.available === 'boolean' ? (w.available as boolean) : (def.available ?? true)
    const enginePermissions = Array.isArray(w?.engine_permissions)
      ? (w.engine_permissions as string[])
      : def.engine_permissions
    const scope = typeof w?.scope === 'string' ? (w.scope as string) : (def.scope ?? 'all')
    const modes = Array.isArray(w?.modes)
      ? (w.modes as DisplayMode[]).filter((m) => DISPLAY_MODES.includes(m))
      : def.modes
    const defaultDisplay =
      typeof w?.default_display === 'string' && DISPLAY_MODES.includes(w.default_display as DisplayMode)
        ? (w.default_display as DisplayMode)
        : def.default_display
    const chartTypes = Array.isArray(w?.chart_types)
      ? (w.chart_types as ChartType[]).filter((c) => CHART_TYPES.includes(c))
      : def.chart_types
    const defaultChartType =
      typeof w?.default_chart_type === 'string' && CHART_TYPES.includes(w.default_chart_type as ChartType)
        ? (w.default_chart_type as ChartType)
        : def.default_chart_type
    return {
      key: def.key,
      title: typeof w?.title === 'string' && w.title ? (w.title as string) : def.title,
      permission: typeof w?.permission === 'string' ? (w.permission as string) : def.permission,
      kind: w?.kind === 'range-aware' || w?.kind === 'current-state' || w?.kind === 'tool' ? (w.kind as WidgetKind) : def.kind,
      sizes,
      default_size: def.default_size,
      visible,
      size: Array.isArray(size) && size.length === 2 ? size : def.default_size,
      label,
      available,
      engine_permissions: enginePermissions,
      scope,
      modes: modes && modes.length > 0 ? modes : def.modes,
      default_display: defaultDisplay,
      chart_types: chartTypes,
      default_chart_type: defaultChartType,
    }
  })
  const custom: CustomWidget[] = (rawCustom as CustomWidget[]).filter(
    (c) => c && typeof c === 'object' && typeof c.id === 'string' && typeof c.type === 'string',
  )
  return { widgets, custom_widgets: custom }
}

/**
 * Mirrors the backend's `widget_permitted` (services/dashboard_widgets.py)
 * exactly: a not-yet-deployed widget (available === false) is never
 * permission-gated; a widget with engine_permissions is permitted when
 * the caller holds ANY of them; otherwise its single permission must
 * be held. The render filter AND the save path must both use this —
 * `hasPermission(w.permission)` alone is wrong for engine-status
 * (permission is dashboard.view, gating is per engine) and for
 * master-scan-progress: available since 1.30.20 (the component
 * handles the engine-off 403 and the empty state), so it is gated
 * on masterscan.view like any other widget.
 */
export function widgetPermitted(
  entry: WidgetEntry,
  hasPermission: (perm: string) => boolean,
): boolean {
  if (entry.available === false) return true
  if (entry.engine_permissions && entry.engine_permissions.length > 0)
    return entry.engine_permissions.some((p) => hasPermission(p))
  return hasPermission(entry.permission)
}

/**
 * The backend's save-time gate (§7.1) rejects a layout whose visible
 * set (registry minus hidden) contains a widget the caller may not
 * see — so every layout PUT must include the widgets the caller
 * lacks permission for in `hidden` (the backend explicitly allows
 * hiding a widget you lack: it is already invisible to you). Without
 * this, a user lacking one widget's permission — a junior without
 * schedules.manage, say — could never save ANY layout change: the
 * first toggle/resize would 400. The hidden entries added here are
 * invisible to the user (their toggle list never shows forbidden
 * widgets) and a reset clears them.
 */
export function withForbiddenHidden(
  layout: DashboardLayout,
  widgets: WidgetEntry[],
  hasPermission: (perm: string) => boolean,
): DashboardLayout {
  const forbidden = widgets.filter((w) => !widgetPermitted(w, hasPermission)).map((w) => w.key)
  if (forbidden.length === 0) return layout
  return { ...layout, hidden: Array.from(new Set([...layout.hidden, ...forbidden])) }
}

/** Effective [from, to] for a range, as UTC ISO strings. Presets are computed from now. */
export function effectiveRange(range: DashboardRange, now = new Date()): { from: string; to: string } {
  const to = range.preset === 'custom' && range.to ? range.to : now.toISOString()
  if (range.preset === 'custom' && range.from) return { from: range.from, to }
  const spanMs = range.preset === '7d' ? 7 * 24 * 60 * 60 * 1000 : range.preset === '30d' ? 30 * 24 * 60 * 60 * 1000 : 24 * 60 * 60 * 1000
  return { from: new Date(new Date(to).getTime() - spanMs).toISOString(), to }
}

export function rangePresetLabel(range: DashboardRange): string {
  if (range.preset === '24h') return 'Last 24 hours'
  if (range.preset === '7d') return 'Last 7 days'
  if (range.preset === '30d') return 'Last 30 days'
  return 'Custom'
}

/** "12 Nov 00:00 – 19 Nov 00:00" in the browser's local timezone — never raw UTC (brief §6.4). */
export function formatRangeLocal(fromIso: string, toIso: string): string {
  const fmt = (iso: string) => {
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return d.toLocaleString(undefined, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })
  }
  return `${fmt(fromIso)} – ${fmt(toIso)}`
}

/** Client-side Custom validation, same messages as the server 400s (brief §6.4). */
export function validateCustomRange(fromLocal: string, toLocal: string): string | null {
  if (!fromLocal || !toLocal) return 'Pick both a start and an end date and time.'
  const from = new Date(fromLocal).getTime()
  const to = new Date(toLocal).getTime()
  if (Number.isNaN(from) || Number.isNaN(to)) return 'That date and time could not be understood — pick them from the calendar.'
  if (from >= to) return 'The start must be before the end.'
  if (to - from > 365 * 24 * 60 * 60 * 1000) return 'The range must be 365 days or less.'
  return null
}

/** Convert a datetime-local input value to a UTC ISO string. */
export function localInputToIso(local: string): string {
  return new Date(local).toISOString()
}

/** Convert a UTC ISO string to a datetime-local input value (local timezone). */
export function isoToLocalInput(iso: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** Date (yyyy-mm-dd) in local time, for the Reports date inputs (§8). */
export function isoToLocalDate(iso: string | null): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

/* ---------- Avatar ---------- */

// Blob-URL cache for the signed-in user's avatar: <img> cannot send
// the Bearer token, so the avatar is fetched with auth and served as
// a blob URL (same pattern as the branding logo, client.ts).
let avatarBlobUrl: string | null = null
let avatarBlobFor: string | null = null

export async function fetchMyAvatarUrl(): Promise<string | null> {
  if (avatarBlobUrl && avatarBlobFor === 'me') return avatarBlobUrl
  try {
    const { blob } = await api.download('/my-profile/avatar')
    if (avatarBlobUrl) URL.revokeObjectURL(avatarBlobUrl)
    avatarBlobUrl = URL.createObjectURL(blob)
    avatarBlobFor = 'me'
    return avatarBlobUrl
  } catch {
    return null
  }
}

export function bustAvatarCache() {
  if (avatarBlobUrl) URL.revokeObjectURL(avatarBlobUrl)
  avatarBlobUrl = null
  avatarBlobFor = null
}

/* ---------- Profile ---------- */

export interface MyProfile {
  username: string
  email?: string | null
  display_name?: string | null
  role?: string | { id?: string | number; name?: string; description?: string | null } | null
  avatar_url?: string | null
  totp_enabled?: boolean
  /** RADIUS-provisioned flag, if the backend exposes it (brief §5.3).
   *  Read tolerantly — several key spellings are accepted; the note
   *  is shown only when the backend flags the user, never guessed.
   *  The 1.13.0 backend returns `is_radius_user` (+ `radius_enabled`). */
  radius_provisioned?: boolean
  is_radius?: boolean
  radius?: boolean
  is_radius_user?: boolean
  radius_enabled?: boolean
}

export function profileIsRadius(p: MyProfile | null | undefined): boolean {
  if (!p) return false
  return p.radius_provisioned === true || p.is_radius === true || p.radius === true || p.is_radius_user === true
}

export const LOGIN_NOTICE_KEY = 'mosnic_login_notice'

export function setLoginNotice(message: string) {
  try {
    sessionStorage.setItem(LOGIN_NOTICE_KEY, message)
  } catch {
    // Storage unavailable: the notice is simply not shown.
  }
}

export function takeLoginNotice(): string | null {
  try {
    const v = sessionStorage.getItem(LOGIN_NOTICE_KEY)
    if (v) sessionStorage.removeItem(LOGIN_NOTICE_KEY)
    return v
  } catch {
    return null
  }
}

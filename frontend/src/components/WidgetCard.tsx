import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Card } from './ui'
import {
  DEFAULT_COLUMNS,
  ROW_SPAN_CLASS,
  TEXT_SIZES,
  TEXT_SIZE_SCALE,
  clampedSpanClasses,
  normaliseTextSize,
  sizeKey,
  sizeLabel,
  type ChartType,
  type DashboardColumns,
  type DisplayMode,
  type TextSize,
} from '../api/dashboard'

/**
 * Widget card chrome (brief §2.5): visible label (wraps to two lines,
 * never truncated away), range badge, and the labelled "Widget size" menu
 * listing the widget's allowed sizes with the current one ticked,
 * plus "Rename widget". Custom widgets also get Edit + Delete.
 * The body scrolls internally (overflow-y auto) so tall content never
 * stretches the 140px grid rows.
 * The size menu is rendered in a portal to document.body with fixed
 * positioning from the button's rect, so it escapes the card's
 * overflow-hidden (the card is ~200px wide, the menu 256px).
 *
 * Drag-and-drop (1.24.0, dashboard-ux-brief.md §2 D1): pointer-driven,
 * not native HTML5 DnD. A grip handle in the header (visible on
 * hover/focus, always on touch) starts the drag on pointer down —
 * the card is draggable only from the grip, so text selection and
 * buttons inside the card still work. The page owns the drag state
 * machine (ghost, insertion line, drop target); this card only reports
 * the grip pointer down and renders the dragging / drop-target states.
 * KPIs (1.24.0, brief §4 D4) now join the size menu with Compact
 * [1,1] and Wide [2,1]; a pencil button still renames them.
 *
 * Display mode + text size (1.24.0, §3/§4 D2/D3; 1.26.0 numeric):
 *  when the widget offers more than one display mode, a segmented
 *  control in the header offers Numbers / Picture / Both; the
 *  text-size control is a select offering 10–20 px (six choices do
 *  not fit a segmented row). Both are hidden when they cannot change
 *  anything, and both are gated on canCustomise like the size menu.
 *
 * Freeform mouse resize (1.26.0): a corner handle in the card's
 *  bottom-right corner, drag to size, pointer-driven like the 1.24.0
 *  drag. The size snaps to the grid columns (nearest column, never
 *  the exact pixel) and to the widget's allowed sizes — a widget's
 *  smallest allowed size is its minimum, and the page's column count
 *  is its maximum. The live preview is applied imperatively to the
 *  card's grid spans (no re-render per pointermove, so the charts
 *  never re-render mid-drag); the size is committed through
 *  onSizeChange on pointer up, and Escape cancels. Zone rules are
 *  unchanged: a resize never moves a widget between zones, and a
 *  KPI only ever resizes between Compact and Wide (rows stay 1).
 */

/** Display-mode labels: plain words for the user, not the internal
 *  stats/graphical/both names. Shared with the My Settings Dashboard
 *  card (1.25.0), which offers the same choice per widget. */
export const DISPLAY_MODE_LABELS: Record<DisplayMode, string> = {
  stats: 'Numbers',
  graphical: 'Picture',
  both: 'Both',
}

/** Chart-type labels (1.30.20): plain words, shared with the My
 *  Settings Dashboard card's chart select. */
export const CHART_TYPE_LABELS: Record<ChartType, string> = {
  pie: 'Pie',
  bar: 'Bar',
  line: 'Line',
  trend: 'Trend',
}

function Segmented<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
}: {
  options: { value: T; label: string; title: string }[]
  value: T
  onChange: (v: T) => void
  ariaLabel: string
}) {
  return (
    <div
      className="flex max-w-full flex-wrap items-center rounded-md border border-slate-200 bg-slate-50 p-0.5 dark:border-slate-700 dark:bg-slate-800"
      role="group"
      aria-label={ariaLabel}
    >
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          onClick={() => onChange(o.value)}
          aria-pressed={value === o.value}
          title={o.title}
          className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
            value === o.value
              ? 'bg-teal-600 text-white'
              : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white'
          }`}
        >
          {o.label}
        </button>
      ))}
    </div>
  )
}

export interface WidgetCardProps {
  label: string
  badge?: string | null
  /** Second badge (posture: score "Live now" + history "In range"). */
  secondBadge?: string | null
  /** Muted note shown under the badge when the range ends in the past. */
  pastRangeNote?: boolean
  size: [number, number]
  allowedSizes: [number, number][]
  canCustomise: boolean
  /** True for the seven KPI widgets: a pencil renames instead of a
   *  size menu — unless the KPI offers more than one size (1.24.0:
   *  Compact + Wide), when the size menu appears too. Defaults to
   *  the old detection (exactly one allowed size, [1, 1]) when omitted. */
  isKpi?: boolean
  /** The user's column counts, for span clamping + size labels
   *  (1.17.4, brief §3.3). Defaults to 6/3/1. */
  columns?: DashboardColumns
  /** Show the grip handle: the drag itself is pointer-driven
   *  (1.24.0) and starts from onGripPointerDown. */
  draggable?: boolean
  dragging?: boolean
  dropTarget?: boolean
  /** The drag state machine lives in the page: pointer down on the
   *  grip starts it (the page records the pointer offset + key). */
  onGripPointerDown?: (e: ReactPointerEvent) => void
  /** Key + zone for the page's drop-target geometry
   *  (data-widget-key / data-zone on the card root). */
  dataKey?: string
  dataZone?: 'kpi' | 'cards' | 'custom'
  /** Text size (1.24.0): Small / Medium / Large, Medium = today's sizes. */
  textSize?: TextSize
  onTextSizeChange?: (size: TextSize) => void
  /** Display mode (1.24.0): the offered modes and the current one.
   *  The control renders only when more than one mode is offered. */
  displayMode?: DisplayMode
  displayModes?: DisplayMode[]
  onDisplayModeChange?: (mode: DisplayMode) => void
  /** Chart type (1.30.20): the offered forms and the current one.
   *  The control renders only when more than one form is offered
   *  AND a picture is showing (graphical/both) — in Numbers mode
   *  there is no picture to choose. */
  chartType?: ChartType | null
  chartTypes?: ChartType[]
  onChartTypeChange?: (chart: ChartType) => void
  onSizeChange?: (size: [number, number]) => void
  onRename?: (label: string) => void
  /** Custom-widget controls (only rendered for custom widgets). */
  onEdit?: () => void
  onDelete?: () => void
  children: ReactNode
}

export function WidgetCard({
  label,
  badge,
  secondBadge,
  pastRangeNote,
  size,
  allowedSizes,
  canCustomise,
  isKpi: isKpiProp,
  columns,
  draggable,
  dragging,
  dropTarget,
  onGripPointerDown,
  dataKey,
  dataZone,
  textSize,
  onTextSizeChange,
  displayMode,
  displayModes,
  onDisplayModeChange,
  chartType,
  chartTypes,
  onChartTypeChange,
  onSizeChange,
  onRename,
  onEdit,
  onDelete,
  children,
}: WidgetCardProps) {
  const [menuOpen, setMenuOpen] = useState(false)
  const [renaming, setRenaming] = useState(false)
  const [draft, setDraft] = useState(label)
  const menuRef = useRef<HTMLDivElement>(null)
  const buttonRef = useRef<HTMLButtonElement>(null)
  const menuElRef = useRef<HTMLDivElement>(null)
  const [menuPos, setMenuPos] = useState<{ top: number; left: number } | null>(null)

  /** Position the portalled menu under the button, clamped to the viewport. */
  function updateMenuPos() {
    const b = buttonRef.current
    if (!b) return
    const r = b.getBoundingClientRect()
    const w = 256
    const left = Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8))
    let top = r.bottom + 4
    const el = menuElRef.current
    if (el) {
      const h = el.getBoundingClientRect().height
      if (top + h > window.innerHeight - 8) top = Math.max(8, window.innerHeight - 8 - h)
    } else if (top + 360 > window.innerHeight - 8) {
      // Menu not measured yet (first open): guess upward if it would not fit.
      top = Math.max(8, r.top - 360 - 4)
    }
    setMenuPos({ top, left })
  }

  useEffect(() => {
    if (!menuOpen) return
    updateMenuPos()
    const onDocClick = (e: MouseEvent) => {
      const t = e.target as Node
      if (menuRef.current?.contains(t)) return
      if (menuElRef.current?.contains(t)) return
      setMenuOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false)
    }
    document.addEventListener('mousedown', onDocClick)
    document.addEventListener('keydown', onKey)
    window.addEventListener('resize', updateMenuPos)
    window.addEventListener('scroll', updateMenuPos, true)
    return () => {
      document.removeEventListener('mousedown', onDocClick)
      document.removeEventListener('keydown', onKey)
      window.removeEventListener('resize', updateMenuPos)
      window.removeEventListener('scroll', updateMenuPos, true)
    }
  }, [menuOpen])

  // Once the portalled menu exists, correct its vertical position against
  // its real height so it never runs off the bottom of the viewport.
  useEffect(() => {
    if (!menuOpen || !menuPos) return
    const el = menuElRef.current
    if (!el) return
    const h = el.getBoundingClientRect().height
    if (menuPos.top + h > window.innerHeight - 8) {
      setMenuPos((p) => (p ? { ...p, top: Math.max(8, window.innerHeight - 8 - h) } : p))
    }
  }, [menuOpen, menuPos])

  function commitRename() {
    setRenaming(false)
    const next = draft.trim()
    if (next !== label && onRename) onRename(next)
  }

  // ---- Freeform mouse resize (1.26.0) ---------------------------------
  // Pointer-driven, owned by the card: the page only learns the new
  // size through onSizeChange on pointer up. The geometry comes from
  // the live grid (getComputedStyle on the card's parent): the column
  // count and width are read, never assumed, so the handle works on
  // the card grid (6/4/8/12 columns) and the KPI strip (2/3/7 by
  // breakpoint) alike, and at every viewport width. The preview is
  // applied imperatively to the card's grid spans; React state only
  // carries the size label chip, and only when the snapped size
  // changes, so a pointermove never re-renders the charts.
  const rootRef = useRef<HTMLDivElement>(null)
  const resizeRef = useRef<{
    cardLeft: number
    cardTop: number
    colWidth: number
    gap: number
    minCols: number
    maxCols: number
    maxRows: number
    snapped: [number, number]
    handle: HTMLElement
  } | null>(null)
  const [resizeLabel, setResizeLabel] = useState<string | null>(null)

  /** The allowed size nearest the pointer's desired columns/rows:
   *  Manhattan distance, ties broken by the closer column count,
   *  then the smaller size — so a drag towards Wide never lands on
   *  Tall. */
  function snapSize(desiredCols: number, desiredRows: number): [number, number] {
    let best: [number, number] = allowedSizes[0]
    let bestScore = Infinity
    for (const s of allowedSizes) {
      const score = Math.abs(s[0] - desiredCols) * 2 + Math.abs(s[1] - desiredRows)
      const bestColDiff = Math.abs(best[0] - desiredCols)
      if (
        score < bestScore ||
        (score === bestScore && Math.abs(s[0] - desiredCols) < bestColDiff)
      ) {
        best = s
        bestScore = score
      }
    }
    return best
  }

  function clearResizePreview() {
    const root = rootRef.current
    if (root) {
      root.style.gridColumn = ''
      root.style.gridRow = ''
    }
    setResizeLabel(null)
  }

  function startResize(e: ReactPointerEvent) {
    if (!canCustomise || !onSizeChange || renaming || allowedSizes.length <= 1) return
    e.preventDefault()
    const root = rootRef.current
    const grid = root?.parentElement
    if (!root || !grid) return
    const computed = getComputedStyle(grid)
    const tracks = computed.gridTemplateColumns.split(' ').filter(Boolean)
    const colCount = tracks.length || (columns?.desktop ?? 6)
    const colWidth = parseFloat(tracks[0]) || 0
    const gap = parseFloat(computed.columnGap) || 16
    if (colWidth <= 0) return
    const rect = root.getBoundingClientRect()
    const cols = allowedSizes.map((s) => s[0])
    const rows = allowedSizes.map((s) => s[1])
    const kpi = isKpi
    resizeRef.current = {
      cardLeft: rect.left,
      cardTop: rect.top,
      colWidth,
      gap,
      minCols: Math.min(...cols),
      maxCols: Math.min(Math.max(...cols), colCount),
      // KPIs never grow taller: Compact [1,1] ↔ Wide [2,1] only.
      maxRows: kpi ? 1 : Math.max(...rows),
      snapped: size,
      handle: e.currentTarget as HTMLElement,
    }
    ;(e.currentTarget as HTMLElement).setPointerCapture(e.pointerId)
  }

  function moveResize(e: ReactPointerEvent) {
    const r = resizeRef.current
    const root = rootRef.current
    if (!r || !root) return
    const pitch = r.colWidth + r.gap
    const desiredCols = Math.min(
      r.maxCols,
      Math.max(r.minCols, Math.round((e.clientX - r.cardLeft + r.gap) / pitch)),
    )
    // Card grid rows are 140px + 16px gap; the KPI strip has no
    // fixed rows, so KPIs never resize vertically (maxRows is 1).
    const rowPitch = 140 + r.gap
    const desiredRows = Math.min(
      r.maxRows,
      Math.max(1, Math.round((e.clientY - r.cardTop + r.gap) / rowPitch)),
    )
    const snapped = snapSize(desiredCols, desiredRows)
    if (snapped[0] === r.snapped[0] && snapped[1] === r.snapped[1]) return
    r.snapped = snapped
    root.style.gridColumn = `span ${snapped[0]} / span ${snapped[0]}`
    root.style.gridRow = `span ${snapped[1]} / span ${snapped[1]}`
    setResizeLabel(`${snapped[0]} × ${snapped[1]}`)
  }

  function endResize(commit: boolean) {
    const r = resizeRef.current
    resizeRef.current = null
    if (!r) return
    const snapped = r.snapped
    clearResizePreview()
    if (commit && (snapped[0] !== size[0] || snapped[1] !== size[1])) {
      onSizeChange?.(snapped)
    }
  }

  // Escape cancels a resize in progress (no save); the key handler
  // is attached while a resize is active.
  useEffect(() => {
    if (!resizeLabel) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') endResize(false)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resizeLabel])

  const spanCls = `${clampedSpanClasses(size[0], columns ?? DEFAULT_COLUMNS)} ${ROW_SPAN_CLASS[size[1]] ?? 'row-span-1'}`.trim()
  const isKpi = isKpiProp ?? (allowedSizes.length === 1 && allowedSizes[0][0] === 1 && allowedSizes[0][1] === 1)
  const desktopColumns = columns?.desktop ?? 6
  // A legacy S/M/L value from a pre-1.26.0 save maps to its number.
  const effectiveTextSize = normaliseTextSize(textSize) ?? 14
  const scale = TEXT_SIZE_SCALE[effectiveTextSize]
  const showModeControl =
    canCustomise && displayModes !== undefined && displayModes.length > 1 && displayMode !== undefined && onDisplayModeChange !== undefined
  const showChartControl =
    canCustomise &&
    chartTypes !== undefined &&
    chartTypes.length > 1 &&
    chartType !== undefined &&
    chartType !== null &&
    onChartTypeChange !== undefined &&
    (displayMode === 'graphical' || displayMode === 'both')
  const showTextControl = canCustomise && onTextSizeChange !== undefined
  // The size menu is offered on every widget (1.24.0): KPIs join it
  // once they offer more than one size (Compact + Wide).
  const showSizeMenu = canCustomise && (!isKpi || allowedSizes.length > 1)
  // The resize handle needs somewhere to go: a widget with a single
  // allowed size cannot change size by dragging.
  const showResizeHandle = canCustomise && onSizeChange !== undefined && allowedSizes.length > 1

  return (
    <div
      ref={rootRef}
      data-widget-key={dataKey}
      data-zone={dataZone}
      className={`group relative flex min-h-0 flex-col ${spanCls} ${dragging ? 'opacity-40' : ''} ${dropTarget ? 'rounded-lg outline outline-2 outline-teal-500' : ''}`}
    >
      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden">
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          {draggable && (
            <span
              className="mr-1 mt-0.5 shrink-0 cursor-grab touch-none select-none text-slate-400 opacity-0 transition-opacity hover:text-slate-600 group-hover:opacity-100 group-focus-within:opacity-100 active:cursor-grabbing [@media(hover:none)]:opacity-100"
              onPointerDown={(e) => {
                if (renaming) return
                setMenuOpen(false)
                onGripPointerDown?.(e)
              }}
              role="img"
              aria-label={`Drag to reorder ${label}`}
              title="Drag to reorder"
            >
              <svg className="h-4 w-4" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                <circle cx="9" cy="6" r="1.5" />
                <circle cx="15" cy="6" r="1.5" />
                <circle cx="9" cy="12" r="1.5" />
                <circle cx="15" cy="12" r="1.5" />
                <circle cx="9" cy="18" r="1.5" />
                <circle cx="15" cy="18" r="1.5" />
              </svg>
            </span>
          )}
          <div className="min-w-0 flex-1 basis-32">
            {renaming ? (
              <input
                autoFocus
                className="w-full rounded border border-teal-500 px-2 py-1 text-sm font-semibold focus:outline-none focus:ring-2 focus:ring-teal-500/30 dark:bg-slate-800"
                value={draft}
                maxLength={60}
                onChange={(e) => setDraft(e.target.value)}
                onBlur={commitRename}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') commitRename()
                  if (e.key === 'Escape') {
                    setDraft(label)
                    setRenaming(false)
                  }
                }}
                aria-label="Widget name"
              />
            ) : (
              <h3 className={`line-clamp-2 ${scale.title} font-semibold`} title={label}>
                {label}
              </h3>
            )}
            <div className="mt-0.5 flex flex-wrap gap-1">
              {badge && (
                <span className="inline-flex items-center whitespace-nowrap rounded-full bg-teal-100 px-2 py-0.5 text-[11px] font-medium text-teal-800 dark:bg-teal-900/50 dark:text-teal-300">
                  {badge}
                </span>
              )}
              {secondBadge && (
                <span className="inline-flex items-center whitespace-nowrap rounded-full bg-slate-200 px-2 py-0.5 text-[11px] font-medium text-slate-700 dark:bg-slate-700 dark:text-slate-200">
                  {secondBadge}
                </span>
              )}
              {pastRangeNote && (
                <span className="text-[11px] text-slate-500 dark:text-slate-400">Current state — not in the selected range</span>
              )}
            </div>
          </div>
          <div className="ml-auto flex min-w-0 max-w-full flex-wrap items-center justify-end gap-1">
            {showModeControl && (
              <Segmented<DisplayMode>
                ariaLabel={`Display for ${label}`}
                value={displayMode!}
                onChange={(m) => onDisplayModeChange!(m)}
                options={(displayModes as DisplayMode[]).map((m) => ({
                  value: m,
                  label: DISPLAY_MODE_LABELS[m],
                  title: `Show ${DISPLAY_MODE_LABELS[m].toLowerCase()}${m === 'both' ? ' (numbers and picture)' : ''}`,
                }))}
              />
            )}
            {showChartControl && (
              <Segmented<ChartType>
                ariaLabel={`Chart type for ${label}`}
                value={chartType!}
                onChange={(c) => onChartTypeChange!(c)}
                options={(chartTypes as ChartType[]).map((c) => ({
                  value: c,
                  label: CHART_TYPE_LABELS[c],
                  title: `Draw as ${CHART_TYPE_LABELS[c].toLowerCase()} chart`,
                }))}
              />
            )}
            {showTextControl && (
              <select
                className="rounded-md border border-slate-200 bg-slate-50 px-1 py-0.5 text-[11px] font-medium text-slate-500 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400 dark:hover:text-white"
                value={effectiveTextSize}
                aria-label={`Text size for ${label}`}
                title="Text size"
                onChange={(e) => onTextSizeChange!(Number(e.target.value) as TextSize)}
              >
                {TEXT_SIZES.map((s) => (
                  <option key={s} value={s}>
                    {s} px
                  </option>
                ))}
              </select>
            )}
            {onEdit && (
              <button
                type="button"
                onClick={onEdit}
                aria-label={`Edit ${label}`}
                title="Edit widget"
                className="rounded p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.5-9.5L19 3.5a2.12 2.12 0 013 3L8 20l-4 1 1-4L16.5 4.5z" />
                </svg>
              </button>
            )}
            {onDelete && (
              <button
                type="button"
                onClick={onDelete}
                aria-label={`Delete ${label}`}
                title="Delete widget"
                className="rounded p-1.5 text-slate-500 hover:bg-slate-100 hover:text-red-600 dark:hover:bg-slate-800"
              >
                <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                  <path strokeLinecap="round" d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>
            )}
            {/* KPIs (1.17.4, brief §3.4): a pencil renames. They keep
                it in 1.24.0 even though they also gain the size menu. */}
            {canCustomise && isKpi && onRename && (
              <button
                type="button"
                onClick={() => {
                  setDraft(label)
                  setRenaming(true)
                }}
                aria-label={`Rename ${label}`}
                title="Rename widget"
                className="rounded p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-white"
              >
                <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.5-9.5L19 3.5a2.12 2.12 0 013 3L8 20l-4 1 1-4L16.5 4.5z" />
                </svg>
              </button>
            )}
            {showSizeMenu && (
              <div ref={menuRef}>
                <button
                  type="button"
                  ref={buttonRef}
                  onClick={() => {
                    if (!menuOpen) updateMenuPos()
                    setMenuOpen((o) => !o)
                  }}
                  aria-label={`Widget size for ${label}`}
                  aria-expanded={menuOpen}
                  title="Widget size"
                  className="flex items-center gap-1 rounded p-1.5 text-xs font-medium text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:hover:bg-slate-800 dark:hover:text-white"
                >
                  <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
                    <path strokeLinecap="round" strokeLinejoin="round" d="M8 3H5a2 2 0 00-2 2v3m18 0V5a2 2 0 00-2-2h-3m0 18h3a2 2 0 002-2v-3M3 16v3a2 2 0 002 2h3" />
                  </svg>
                  <span className="hidden sm:inline">Widget size</span>
                </button>
                {menuOpen &&
                  menuPos &&
                  createPortal(
                    <div
                      ref={menuElRef}
                      className="fixed z-[100] w-64 rounded-lg border border-slate-200 bg-white py-1 shadow-lg dark:border-slate-700 dark:bg-slate-900"
                      style={{ top: menuPos.top, left: menuPos.left }}
                    >
                    <p className="px-3 pb-1 pt-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Widget size</p>
                    {allowedSizes.map((s) => {
                      const current = sizeKey(s) === sizeKey(size)
                      return (
                        <button
                          key={sizeKey(s)}
                          type="button"
                          onClick={() => {
                            onSizeChange?.(s)
                            setMenuOpen(false)
                          }}
                          className="flex w-full items-center justify-between px-3 py-1.5 text-left text-sm hover:bg-slate-100 dark:hover:bg-slate-800"
                          aria-current={current}
                        >
                          <span>{sizeLabel(s, desktopColumns)}</span>
                          {current && <span aria-label="Current size">✓</span>}
                        </button>
                      )
                    })}
                    <p className="px-3 py-1.5 text-xs text-slate-500 dark:text-slate-400">
                      On a small screen every widget is full width — this changes its height.
                    </p>
                    {onRename && (
                      <button
                        type="button"
                        onClick={() => {
                          setDraft(label)
                          setRenaming(true)
                          setMenuOpen(false)
                        }}
                        className="w-full border-t border-slate-200 px-3 py-1.5 text-left text-sm hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
                      >
                        Rename widget
                      </button>
                    )}
                    </div>,
                    document.body
                  )}
              </div>
            )}
          </div>
        </div>
        <div className={`min-h-0 flex-1 overflow-y-auto widget-text-${effectiveTextSize}`}>
          {children}
        </div>
      </Card>
      {/* Freeform resize handle (1.26.0): bottom-right corner, drag
          to size. Visible on hover/focus, always on touch — the same
          pattern as the drag grip. The size menu stays the keyboard
          route to the same sizes. */}
      {showResizeHandle && (
        <span
          className="absolute bottom-0 right-0 z-10 cursor-nwse-resize touch-none select-none p-1.5 text-slate-400 opacity-0 transition-opacity hover:text-slate-600 group-hover:opacity-100 group-focus-within:opacity-100 [@media(hover:none)]:opacity-100"
          onPointerDown={startResize}
          onPointerMove={moveResize}
          onPointerUp={() => endResize(true)}
          onPointerCancel={() => endResize(false)}
          role="button"
          aria-label={`Drag to resize ${label}`}
          title="Drag to resize"
        >
          <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round" aria-hidden="true">
            <path d="M9 21h6M15 21v-6M21 15h-6M21 9V3h-6" />
          </svg>
        </span>
      )}
      {resizeLabel && (
        <span className="pointer-events-none absolute bottom-2 right-8 z-20 rounded bg-slate-900 px-2 py-0.5 text-xs font-medium text-white">
          {resizeLabel}
        </span>
      )}
    </div>
  )
}

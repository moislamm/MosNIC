import { useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { Card } from './ui'
import { DEFAULT_COLUMNS, ROW_SPAN_CLASS, clampedSpanClasses, sizeKey, sizeLabel, type DashboardColumns } from '../api/dashboard'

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
 * Drag-and-drop (1.17.4, brief §3.2): a grip handle in the header
 * (visible on hover/focus, always on touch) arms the drag on hover —
 * the card is draggable only while the pointer is over the grip, so
 * text selection and buttons inside the card still work. (Arming on
 * mousedown does not work: Chrome picks the drag source when the
 * button goes down, before the state lands.) KPIs (brief §3.4) have
 * no size menu: a pencil button renames instead, and they are always
 * compact.
 */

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
  /** True for the seven KPI widgets: no size menu, pencil rename
   *  instead (1.17.4, brief §3.4). Defaults to the old detection
   *  (exactly one allowed size, [1, 1]) when omitted. */
  isKpi?: boolean
  /** The user's column counts, for span clamping + size labels
   *  (1.17.4, brief §3.3). Defaults to 6/3/1. */
  columns?: DashboardColumns
  /** Drag-and-drop reorder (1.17.4, brief §3.2). `draggable` arms
   *  the grip; `dragging`/`dropTarget` are the visual states. */
  draggable?: boolean
  dragging?: boolean
  dropTarget?: boolean
  onDragStart?: () => void
  onDragEnd?: () => void
  onDragOver?: () => void
  onDrop?: () => void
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
  onDragStart,
  onDragEnd,
  onDragOver,
  onDrop,
  onSizeChange,
  onRename,
  onEdit,
  onDelete,
  children,
}: WidgetCardProps) {
  const [menuOpen, setMenuOpen] = useState(false)
  const [renaming, setRenaming] = useState(false)
  const [draft, setDraft] = useState(label)
  const [gripArmed, setGripArmed] = useState(false)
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

  const spanCls = `${clampedSpanClasses(size[0], columns ?? DEFAULT_COLUMNS)} ${ROW_SPAN_CLASS[size[1]] ?? 'row-span-1'}`.trim()
  const isKpi = isKpiProp ?? (allowedSizes.length === 1 && allowedSizes[0][0] === 1 && allowedSizes[0][1] === 1)
  const desktopColumns = columns?.desktop ?? 6

  return (
    <div
      className={`group flex min-h-0 flex-col ${spanCls} ${dragging ? 'opacity-50' : ''} ${dropTarget ? 'rounded-lg outline outline-2 outline-teal-500' : ''}`}
      draggable={!!draggable && gripArmed && !renaming}
      onDragStart={(e) => {
        if (!draggable) {
          e.preventDefault()
          return
        }
        setMenuOpen(false)
        onDragStart?.()
      }}
      onDragEnd={() => {
        setGripArmed(false)
        onDragEnd?.()
      }}
      onDragOver={(e) => {
        // Allow the drop (and the drop-target highlight).
        e.preventDefault()
        onDragOver?.()
      }}
      onDrop={(e) => {
        e.preventDefault()
        onDrop?.()
      }}
    >
      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden">
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          {draggable && (
            <span
              className="mr-1 mt-0.5 shrink-0 cursor-grab touch-none select-none text-slate-400 opacity-0 transition-opacity hover:text-slate-600 group-hover:opacity-100 group-focus-within:opacity-100 active:cursor-grabbing [@media(hover:none)]:opacity-100"
              // Arm on HOVER, not on mousedown: Chrome picks the drag
              // source when the button goes down, so the card must
              // already be draggable at mousedown time — arming in
              // onMouseDown lands one render too late and no drag
              // ever starts (found live 2026-12-01).
              onMouseEnter={() => setGripArmed(true)}
              onMouseLeave={() => setGripArmed(false)}
              onMouseDown={() => setGripArmed(true)}
              onMouseUp={() => setGripArmed(false)}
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
              <h3 className="line-clamp-2 text-sm font-semibold" title={label}>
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
          <div className="ml-auto flex shrink-0 items-center gap-1">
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
            {/* KPIs (1.17.4, brief §3.4): no size menu — a pencil
                renames instead. KPIs are always compact. */}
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
            {canCustomise && !isKpi && (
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
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      </Card>
    </div>
  )
}

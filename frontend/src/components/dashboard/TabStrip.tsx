import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import type { DashboardTabBadge } from '../../api/dashboard'

interface TabStripProps {
  tabs: DashboardTabBadge[]
  active: string
  onSelect: (slug: string) => void
}

/** Badge text with the 99+ cap (§2.6): null when there is nothing to show. */
function badgeLabel(n: number | null): string | null {
  if (n === null || n === 0) return null
  return n > 99 ? '99+' : String(n)
}

/**
 * The dashboard tab strip (1.17.7, multi-dashboard-tabs-brief.md §2):
 * Global first, then one tab per engine the caller may open. The
 * active tab gets a teal underline; a green dot marks a tab with a
 * run in flight; a red pill counts critical findings since the caller
 * last opened that tab (capped at 99+). Tabs the caller may not open
 * — or whose engine is off — are absent, never disabled.
 *
 * Overflow: when the strip does not fit, the tabs scroll sideways
 * and a "»" button opens a menu with every tab. Arrow keys move
 * between tabs; Home/End jump to the ends. Below the md breakpoint
 * the strip is a plain <select> instead.
 */
export function TabStrip({ tabs, active, onSelect }: TabStripProps) {
  const listRef = useRef<HTMLDivElement>(null)
  const buttonRefs = useRef<Record<string, HTMLButtonElement | null>>({})
  const overflowBtnRef = useRef<HTMLButtonElement>(null)
  const [overflowing, setOverflowing] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  const [menuRect, setMenuRect] = useState<{ top: number; right: number } | null>(null)

  useEffect(() => {
    const el = listRef.current
    if (!el) return
    const measure = () => setOverflowing(el.scrollWidth > el.clientWidth + 1)
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    window.addEventListener('resize', measure)
    return () => {
      ro.disconnect()
      window.removeEventListener('resize', measure)
    }
  }, [tabs])

  // Keep the active tab in view when it changes (or the strip first renders).
  useEffect(() => {
    buttonRefs.current[active]?.scrollIntoView({ behavior: 'smooth', inline: 'nearest', block: 'nearest' })
  }, [active])

  function select(slug: string) {
    setMenuOpen(false)
    if (slug !== active) onSelect(slug)
  }

  function onKeyDown(e: React.KeyboardEvent) {
    const idx = tabs.findIndex((t) => t.slug === active)
    if (idx < 0) return
    let next: number | null = null
    if (e.key === 'ArrowRight') next = (idx + 1) % tabs.length
    else if (e.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = tabs.length - 1
    if (next === null) return
    e.preventDefault()
    const slug = tabs[next].slug
    select(slug)
    buttonRefs.current[slug]?.focus()
  }

  function openMenu() {
    const rect = overflowBtnRef.current?.getBoundingClientRect()
    if (rect) setMenuRect({ top: rect.bottom + 4, right: window.innerWidth - rect.right })
    setMenuOpen(true)
  }

  return (
    <div className="mb-4">
      {/* Narrow screens: a plain select instead of the strip. */}
      <label className="block md:hidden">
        <span className="sr-only">Dashboard</span>
        <select
          aria-label="Dashboard"
          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          value={active}
          onChange={(e) => select(e.target.value)}
        >
          {tabs.map((t) => (
            <option key={t.slug} value={t.slug}>
              {t.label}
              {t.running ? ' • running' : ''}
              {t.critical_since_seen ? ` (${t.critical_since_seen} new critical)` : ''}
            </option>
          ))}
        </select>
      </label>

      {/* Wide screens: the tab strip. */}
      <div className="relative hidden md:block">
        <div
          ref={listRef}
          role="tablist"
          aria-label="Dashboards"
          onKeyDown={onKeyDown}
          className={`flex overflow-x-auto border-b border-slate-200 dark:border-slate-800 ${
            overflowing ? 'pr-10' : ''
          }`}
        >
          {tabs.map((t) => {
            const isActive = t.slug === active
            const badge = badgeLabel(t.critical_since_seen)
            return (
              <button
                key={t.slug}
                ref={(el) => {
                  buttonRefs.current[t.slug] = el
                }}
                role="tab"
                aria-selected={isActive}
                tabIndex={isActive ? 0 : -1}
                onClick={() => select(t.slug)}
                className={`flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2 text-sm whitespace-nowrap ${
                  isActive
                    ? 'border-teal-600 font-semibold text-slate-900 dark:text-white'
                    : 'border-transparent text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                {t.label}
                {t.running && (
                  <span
                    className="h-2 w-2 animate-pulse rounded-full bg-emerald-500"
                    title="A run is in progress"
                    aria-label="A run is in progress"
                  />
                )}
                {badge && (
                  <span className="rounded-full bg-red-600 px-1.5 py-0.5 text-[11px] leading-none font-semibold text-white" title={`${t.critical_since_seen} new critical findings since you last opened this tab`}>
                    {badge}
                  </span>
                )}
              </button>
            )
          })}
        </div>
        {overflowing && (
          <button
            ref={overflowBtnRef}
            type="button"
            aria-label="More dashboards"
            aria-expanded={menuOpen}
            onClick={() => (menuOpen ? setMenuOpen(false) : openMenu())}
            className="absolute top-0 right-0 border-b-2 border-transparent bg-white px-2 py-2 text-sm text-slate-500 hover:text-slate-700 dark:bg-slate-950 dark:text-slate-400 dark:hover:text-slate-200"
          >
            »
          </button>
        )}
      </div>

      {menuOpen &&
        menuRect &&
        createPortal(
          <>
            <button
              aria-label="Close dashboard menu"
              className="fixed inset-0 z-40 cursor-default bg-transparent"
              onClick={() => setMenuOpen(false)}
            />
            <div
              role="menu"
              className="fixed z-50 max-h-80 w-56 overflow-y-auto rounded-xl border border-slate-200 bg-white py-1 shadow-lg dark:border-slate-700 dark:bg-slate-900"
              style={{ top: menuRect.top, right: menuRect.right }}
            >
              {tabs.map((t) => {
                const badge = badgeLabel(t.critical_since_seen)
                return (
                  <button
                    key={t.slug}
                    role="menuitem"
                    onClick={() => select(t.slug)}
                    className={`flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-slate-100 dark:hover:bg-slate-800 ${
                      t.slug === active ? 'font-semibold text-slate-900 dark:text-white' : 'text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    <span className="flex-1">{t.label}</span>
                    {t.running && (
                      <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-500" title="A run is in progress" />
                    )}
                    {badge && (
                      <span className="rounded-full bg-red-600 px-1.5 py-0.5 text-[11px] leading-none font-semibold text-white">
                        {badge}
                      </span>
                    )}
                  </button>
                )
              })}
            </div>
          </>,
          document.body,
        )}
    </div>
  )
}

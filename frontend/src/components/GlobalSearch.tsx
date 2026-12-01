import { useCallback, useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { useLocation, useNavigate } from 'react-router-dom'
import { searchGlobal } from '../api/client'
import type { SearchGroup, SearchResponse } from '../api/types'

/** Global search (1.17.0, global-search-brief.md §3): one field in
 *  the header on every page, searching pages, settings, devices,
 *  scans, findings and reports through GET /api/v1/search?q=.
 *
 *  Desktop (lg+): an inline input that widens on focus. Below lg the
 *  field becomes a magnifier button opening a full-width overlay row.
 *  The dropdown is a React portal to document.body with fixed
 *  positioning — the 1.14.1 WidgetCard lesson (a menu rendered inside
 *  the sticky header clips and sits under later content).
 *
 *  Behaviour: 200 ms debounce, in-flight request aborted on the next
 *  keystroke, 2-character minimum, Ctrl+K/Cmd+K focuses from anywhere
 *  (never while typing in another field), arrows wrap, Enter opens,
 *  Esc closes. Recent searches live in localStorage only
 *  (`mosnic_recent_searches`, cap 8), recorded when a result is
 *  opened — never on keystrokes. */

const RECENT_KEY = 'mosnic_recent_searches'
const RECENT_CAP = 8
const RECENT_SHOWN = 5
const MAX_QUERY = 100
const MIN_QUERY = 2
const DEBOUNCE_MS = 200

function readRecent(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY)
    if (!raw) return []
    const parsed: unknown = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((s): s is string => typeof s === 'string').slice(0, RECENT_CAP) : []
  } catch {
    return []
  }
}

function recordRecent(query: string) {
  const q = query.trim()
  if (!q) return
  try {
    const next = [q, ...readRecent().filter((s) => s !== q)].slice(0, RECENT_CAP)
    localStorage.setItem(RECENT_KEY, JSON.stringify(next))
  } catch {
    // Storage unavailable (private mode): recents simply are not kept.
  }
}

type FlatRow =
  | { key: string; kind: 'result'; groupIndex: number; resultIndex: number; to: string; anchor?: string }
  | { key: string; kind: 'show_all'; to: string }

export default function GlobalSearch() {
  const navigate = useNavigate()
  const location = useLocation()
  const [query, setQuery] = useState('')
  const [open, setOpen] = useState(false)
  const [loading, setLoading] = useState(false)
  const [results, setResults] = useState<SearchResponse | null>(null)
  const [highlight, setHighlight] = useState(-1)
  const [recent, setRecent] = useState<string[]>(() => readRecent())
  const [mobileOpen, setMobileOpen] = useState(false)
  // Fixed position of the portal dropdown, measured from the active
  // input (desktop field or mobile overlay row).
  const [dropdownRect, setDropdownRect] = useState<{ top: number; left: number; width: number } | null>(null)

  const desktopWrapRef = useRef<HTMLDivElement | null>(null)
  const desktopInputRef = useRef<HTMLInputElement | null>(null)
  const mobileInputRef = useRef<HTMLInputElement | null>(null)
  const dropdownRef = useRef<HTMLDivElement | null>(null)
  const abortRef = useRef<AbortController | null>(null)
  const debounceRef = useRef<number | undefined>(undefined)

  const trimmed = query.trim()
  const isSearching = trimmed.length >= MIN_QUERY

  // Flat, keyboard-navigable rows: every result, then each group's
  // "Show all" link, in display order.
  const flatRows: FlatRow[] = []
  ;(results?.groups ?? []).forEach((g: SearchGroup, gi: number) => {
    g.results.forEach((r, ri: number) => {
      flatRows.push({ key: `r-${gi}-${ri}`, kind: 'result', groupIndex: gi, resultIndex: ri, to: r.to, anchor: r.anchor })
    })
    if (g.show_all) flatRows.push({ key: `s-${gi}`, kind: 'show_all', to: g.show_all.to })
  })

  const measureDropdown = useCallback(() => {
    const el = mobileOpen ? mobileInputRef.current : desktopInputRef.current
    if (!el) return
    const rect = el.getBoundingClientRect()
    if (mobileOpen) {
      setDropdownRect({ top: rect.bottom + 6, left: 8, width: Math.max(window.innerWidth - 16, 200) })
    } else {
      setDropdownRect({ top: rect.bottom + 6, left: rect.left, width: rect.width })
    }
  }, [mobileOpen])

  useEffect(() => {
    if (!open) return
    measureDropdown()
    const onResize = () => measureDropdown()
    window.addEventListener('resize', onResize)
    window.addEventListener('scroll', onResize, true)
    return () => {
      window.removeEventListener('resize', onResize)
      window.removeEventListener('scroll', onResize, true)
    }
  }, [open, measureDropdown])

  // Debounced search. The in-flight request is aborted when a new
  // keystroke fires; a stale response never overwrites a newer one.
  useEffect(() => {
    if (!isSearching) {
      setResults(null)
      setLoading(false)
      setHighlight(-1)
      return
    }
    setLoading(true)
    const q = trimmed
    debounceRef.current = window.setTimeout(() => {
      abortRef.current?.abort()
      const controller = new AbortController()
      abortRef.current = controller
      searchGlobal(q, controller.signal)
        .then((res) => {
          setResults(res)
          setHighlight(-1)
        })
        .catch((err: unknown) => {
          // An aborted request is not an error — a newer one is coming.
          if (err instanceof DOMException && err.name === 'AbortError') return
          if (err instanceof Error && err.name === 'AbortError') return
          setResults(null)
        })
        .finally(() => setLoading(false))
    }, DEBOUNCE_MS)
    return () => {
      window.clearTimeout(debounceRef.current)
      abortRef.current?.abort()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trimmed])

  // Ctrl+K / Cmd+K focuses the field from anywhere — except while
  // the user is already typing in an input, textarea or select.
  // No other shortcut exists in the app, so Ctrl+K is free.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.key.toLowerCase() !== 'k') return
      const target = e.target as HTMLElement | null
      const tag = target?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target?.isContentEditable) return
      e.preventDefault()
      if (window.innerWidth < 1024) {
        setMobileOpen(true)
        setOpen(true)
        setTimeout(() => mobileInputRef.current?.focus(), 0)
      } else {
        desktopInputRef.current?.focus()
        setOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // Outside click closes the dropdown (the input and the portal
  // dropdown are both "inside"). Navigation closes it too.
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      const t = e.target as Node | null
      if (!t) return
      if (desktopWrapRef.current?.contains(t)) return
      if (mobileInputRef.current?.contains(t)) return
      if (dropdownRef.current?.contains(t)) return
      setOpen(false)
      setMobileOpen(false)
    }
    document.addEventListener('mousedown', onDown)
    return () => document.removeEventListener('mousedown', onDown)
  }, [open])

  useEffect(() => {
    setOpen(false)
    setMobileOpen(false)
    setQuery('')
    setResults(null)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.pathname, location.search, location.hash])

  const closeAndClear = useCallback(() => {
    setOpen(false)
    setMobileOpen(false)
    setQuery('')
    setResults(null)
    setHighlight(-1)
    desktopInputRef.current?.blur()
    mobileInputRef.current?.blur()
  }, [])

  const openResult = useCallback(
    (row: FlatRow) => {
      recordRecent(trimmed)
      setRecent(readRecent())
      const to = row.kind === 'result' && row.anchor ? `${row.to}#section-${row.anchor}` : row.to
      closeAndClear()
      navigate(to)
    },
    [trimmed, closeAndClear, navigate],
  )

  const onInputKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      if (flatRows.length === 0) return
      e.preventDefault()
      setOpen(true)
      setHighlight((h) => {
        const next = e.key === 'ArrowDown' ? (h + 1) % flatRows.length : (h - 1 + flatRows.length) % flatRows.length
        setTimeout(() => {
          document.getElementById(`gs-option-${next}`)?.scrollIntoView({ block: 'nearest' })
        }, 0)
        return next
      })
      return
    }
    if (e.key === 'Enter') {
      if (flatRows.length === 0) return
      e.preventDefault()
      const row = flatRows[highlight >= 0 ? highlight : 0]
      if (row) openResult(row)
      return
    }
    if (e.key === 'Escape') {
      e.preventDefault()
      setOpen(false)
      setMobileOpen(false)
      desktopInputRef.current?.blur()
      mobileInputRef.current?.blur()
    }
  }

  const onChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    setQuery(e.target.value.slice(0, MAX_QUERY))
    setOpen(true)
    measureDropdown()
  }

  const runRecent = (q: string) => {
    setQuery(q)
    setOpen(true)
    desktopInputRef.current?.focus()
    mobileInputRef.current?.focus()
  }

  const clearRecent = () => {
    try {
      localStorage.removeItem(RECENT_KEY)
    } catch {
      // Ignore storage failures.
    }
    setRecent([])
  }

  const activeId = highlight >= 0 ? `gs-option-${highlight}` : undefined
  const hasResults = (results?.groups.length ?? 0) > 0

  const dropdown = open && dropdownRect && (
    <div
      ref={dropdownRef}
      id="mosnic-global-search-listbox"
      role="listbox"
      aria-label="Search results"
      className="fixed z-50 max-h-[60vh] overflow-y-auto rounded-xl border border-slate-200 bg-white shadow-lg dark:border-slate-700 dark:bg-slate-900"
      style={{ top: dropdownRect.top, left: dropdownRect.left, width: dropdownRect.width }}
    >
      {loading ? (
        <p className="px-4 py-3 text-sm text-slate-500 dark:text-slate-400">Searching…</p>
      ) : !isSearching ? (
        <div className="px-4 py-3">
          <p className="text-sm font-medium">Search pages, settings, devices, scans, findings and reports</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Try a device name, IP address, MAC, CVE or page name. Ctrl+K focuses this field.
          </p>
          {recent.length > 0 && (
            <div className="mt-3">
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">Recent searches</p>
              <ul className="mt-1">
                {recent.slice(0, RECENT_SHOWN).map((r) => (
                  <li key={r}>
                    <button
                      type="button"
                      onClick={() => runRecent(r)}
                      className="w-full rounded-lg px-2 py-2 text-left text-sm hover:bg-slate-100 dark:hover:bg-slate-800"
                    >
                      {r}
                    </button>
                  </li>
                ))}
              </ul>
              <button
                type="button"
                onClick={clearRecent}
                className="mt-1 rounded-lg px-2 py-1 text-xs text-slate-500 hover:bg-slate-100 hover:text-slate-700 dark:text-slate-400 dark:hover:bg-slate-800"
              >
                Clear recent searches
              </button>
            </div>
          )}
        </div>
      ) : !hasResults ? (
        <div className="px-4 py-3">
          <p className="text-sm font-medium">No results for &ldquo;{trimmed}&rdquo;</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Try a device name, IP address, MAC, CVE or page name.
          </p>
        </div>
      ) : (
        <div className="py-1">
          {results!.groups.map((g, gi) => (
            <div key={g.kind}>
              <p className="px-4 pb-1 pt-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                {g.label} ({g.total})
              </p>
              {g.results.map((r, ri) => {
                const flatIndex = flatRows.findIndex((f) => f.kind === 'result' && f.groupIndex === gi && f.resultIndex === ri)
                const active = flatIndex === highlight
                return (
                  <button
                    key={`${g.kind}-${ri}`}
                    type="button"
                    role="option"
                    id={`gs-option-${flatIndex}`}
                    aria-selected={active}
                    onMouseEnter={() => setHighlight(flatIndex)}
                    onClick={() =>
                      openResult({ key: `r-${gi}-${ri}`, kind: 'result', groupIndex: gi, resultIndex: ri, to: r.to, anchor: r.anchor })
                    }
                    className={`flex w-full flex-col px-4 py-2 text-left ${active ? 'bg-teal-600/10 dark:bg-teal-500/10' : ''}`}
                  >
                    <span className="truncate text-sm font-medium">{r.title}</span>
                    {r.subtitle && <span className="truncate text-xs text-slate-500 dark:text-slate-400">{r.subtitle}</span>}
                  </button>
                )
              })}
              {g.show_all && (
                <button
                  type="button"
                  role="option"
                  id={`gs-option-${flatRows.findIndex((f) => f.kind === 'show_all' && f.to === g.show_all!.to)}`}
                  aria-selected={flatRows.findIndex((f) => f.kind === 'show_all' && f.to === g.show_all!.to) === highlight}
                  onMouseEnter={() => setHighlight(flatRows.findIndex((f) => f.kind === 'show_all' && f.to === g.show_all!.to))}
                  onClick={() => openResult({ key: `s-${gi}`, kind: 'show_all', to: g.show_all!.to })}
                  className={`w-full px-4 py-2 text-left text-sm font-medium text-teal-700 hover:bg-teal-600/10 dark:text-teal-300 ${
                    flatRows.findIndex((f) => f.kind === 'show_all' && f.to === g.show_all!.to) === highlight
                      ? 'bg-teal-600/10 dark:bg-teal-500/10'
                      : ''
                  }`}
                >
                  {g.show_all.label}
                </button>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )

  return (
    <>
      {/* Desktop: inline field between the title and the dark-mode toggle. */}
      <div ref={desktopWrapRef} className="relative hidden lg:block">
        <div className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3" aria-hidden="true">
          <svg className="h-4 w-4 text-slate-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
            <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z" />
          </svg>
        </div>
        <input
          ref={desktopInputRef}
          type="text"
          value={query}
          onChange={onChange}
          onFocus={() => {
            setOpen(true)
            measureDropdown()
          }}
          onKeyDown={onInputKeyDown}
          role="combobox"
          aria-expanded={open}
          aria-controls="mosnic-global-search-listbox"
          aria-activedescendant={activeId}
          aria-label="Search MosNIC"
          autoComplete="off"
          spellCheck={false}
          placeholder="Search…"
          className="w-64 rounded-lg border border-slate-200 bg-white py-2 pl-9 pr-14 text-sm transition-[width] focus:w-80 focus:outline-none focus:ring-2 focus:ring-teal-500/50 dark:border-slate-700 dark:bg-slate-800"
        />
        <kbd className="pointer-events-none absolute inset-y-0 right-0 hidden items-center pr-3 text-xs text-slate-400 lg:flex" aria-hidden="true">
          Ctrl K
        </kbd>
      </div>

      {/* Mobile: a magnifier button in the same place; it opens a
          full-width overlay row directly under the header. */}
      <button
        type="button"
        onClick={() => {
          setMobileOpen((v) => {
            const next = !v
            if (next) {
              setOpen(true)
              setTimeout(() => mobileInputRef.current?.focus(), 0)
            } else {
              setOpen(false)
            }
            return next
          })
        }}
        className="rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800 lg:hidden"
        aria-label={mobileOpen ? 'Close search' : 'Open search'}
        aria-expanded={mobileOpen}
      >
        <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
          <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z" />
        </svg>
      </button>
      {mobileOpen && (
        <div className="fixed inset-x-2 top-16 z-50 lg:hidden">
          <div className="pointer-events-none absolute inset-y-0 left-0 flex items-center pl-3" aria-hidden="true">
            <svg className="h-4 w-4 text-slate-400" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z" />
            </svg>
          </div>
          <input
            ref={mobileInputRef}
            type="text"
            value={query}
            onChange={onChange}
            onFocus={() => {
              setOpen(true)
              measureDropdown()
            }}
            onKeyDown={onInputKeyDown}
            role="combobox"
            aria-expanded={open}
            aria-controls="mosnic-global-search-listbox"
            aria-activedescendant={activeId}
            aria-label="Search MosNIC"
            autoComplete="off"
            spellCheck={false}
            placeholder="Search pages, settings, devices, scans, findings and reports…"
            className="w-full rounded-lg border border-slate-200 bg-white py-2.5 pl-9 pr-3 text-sm shadow-lg focus:outline-none focus:ring-2 focus:ring-teal-500/50 dark:border-slate-700 dark:bg-slate-800"
          />
        </div>
      )}

      {typeof document !== 'undefined' && createPortal(dropdown, document.body)}
    </>
  )
}

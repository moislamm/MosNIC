/**
 * CVE watch header feed (MosNIC 1.30.13, cve-watch brief §2.2/§2.3).
 *
 * An RSS-style button immediately right of "Network Operations
 * Centre" in the header, shown only to `findings.view` users. It
 * fetches the newest 10 on mount (for the unread badge; the list
 * honours saved default filters from 1.35.6, the badge count never
 * does) and again
 * when opened — no polling, the data only changes on the nightly
 * run. Opening the panel marks everything read (POST
 * /ioc/cve-watch/read) and clears the badge; there is no per-item
 * dismiss in v1.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { getCveWatchFeed, markCveWatchRead, type CveWatchFeed as CveWatchFeedData, type CveWatchItem } from '../api/cveWatch'
import { getErrorMessage } from '../api/client'
import { usePermissions } from '../context/AuthContext'
import { cveLookupSources } from './cveSources'
import { Badge } from './ui'

type BadgeColor = 'green' | 'red' | 'amber' | 'blue' | 'teal' | 'slate' | 'purple' | 'orange'

export function cveSeverityColor(severity: string | null | undefined): BadgeColor {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
    case 'high':
      return 'red'
    case 'medium':
      return 'amber'
    case 'low':
      return 'blue'
    default:
      return 'slate'
  }
}

export function cveSeverityLabel(item: Pick<CveWatchItem, 'severity' | 'score'>): string {
  const sev = (item.severity || '').trim()
  const label = sev ? sev.charAt(0).toUpperCase() + sev.slice(1).toLowerCase() : 'Unknown severity'
  return typeof item.score === 'number' && Number.isFinite(item.score) ? `${label} · ${item.score.toFixed(1)}` : label
}

export function formatCveDate(v: string | null | undefined): string {
  if (!v) return 'date unknown'
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return v
  return d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
}

export function formatCveDateTime(v: string | null | undefined): string | null {
  if (!v) return null
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return v
  return d.toLocaleString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** When the watch last checked NVD, from whichever field the backend
 *  populated (last_checked_at, else the cache updated_at, else the
 *  last-run blob's timestamps). */
export function cveWatchLastChecked(feed: CveWatchFeedData | null): string | null {
  if (!feed) return null
  if (feed.last_checked_at) return feed.last_checked_at
  const run = feed.last_run
  if (run && typeof run === 'object') {
    for (const key of ['finished_at', 'checked_at', 'completed_at', 'started_at', 'at']) {
      const v = run[key]
      if (typeof v === 'string' && v) return v
    }
  }
  return feed.updated_at ?? null
}

/** One CVE row — shared by the header dropdown and the /cve-watch
 *  page so the two can never drift apart. The CVE itself links to
 *  NVD in a new tab; labelled lookup sources (NVD, CVE.org, CISA
 *  KEV lookup, OSV, GitHub Advisory, sanitised references) sit
 *  under it. Viewing/scrolling never marks anything read. */
export function CveWatchRow({ item }: { item: CveWatchItem }) {
  const sources = cveLookupSources(item)
  const nvd = sources.find((x) => x.kind === 'nvd')
  return (
    <div className="min-w-0 px-4 py-3 transition-colors hover:bg-slate-100 focus-within:bg-slate-100 dark:hover:bg-slate-800 dark:focus-within:bg-slate-800">
      <a
        href={nvd?.href ?? item.nvd_url}
        target="_blank"
        rel="noopener noreferrer"
        className="block min-w-0 focus:outline-none focus:ring-2 focus:ring-teal-500/40"
        aria-label={`${item.cve} on NVD (opens in a new tab)`}
      >
        <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
          {item.unread && <span className="h-2 w-2 shrink-0 rounded-full bg-teal-500" aria-label="Unread" role="img" />}
          <span className="font-mono text-sm font-semibold">{item.cve}</span>
          <Badge color={cveSeverityColor(item.severity)}>{cveSeverityLabel(item)}</Badge>
          <span className="text-xs text-slate-500 dark:text-slate-400">{formatCveDate(item.published)}</span>
        </span>
        {item.terms.length > 0 && (
          <span className="mt-0.5 block truncate text-xs text-slate-500 dark:text-slate-400">
            Matched: {item.terms.join(', ')}
          </span>
        )}
        {item.summary && (
          <span className="mt-0.5 block truncate text-sm text-slate-600 dark:text-slate-300" title={item.summary}>
            {item.summary}
          </span>
        )}
      </a>
      {sources.length > 0 && (
        <span className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
          <span className="text-slate-500 dark:text-slate-400">Look up:</span>
          {sources.map((src) => (
            <a
              key={`${src.kind}-${src.href}`}
              href={src.href}
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium text-teal-700 hover:underline focus:outline-none focus:ring-2 focus:ring-teal-500/40 dark:text-teal-300"
              aria-label={`${item.cve} — ${src.label} (opens in a new tab)`}
            >
              {src.label}
            </a>
          ))}
        </span>
      )}
    </div>
  )
}

/** Header ticker (1.35.10): continuously scrolling newest CVEs
 *  (the same defaults-filtered list as the dropdown), pausing on
 *  hover/focus and static under prefers-reduced-motion (CSS).
 *  Scrolling/display never marks read; clicking an item opens NVD
 *  like a row click. The loop duplicate is aria-hidden and not
 *  focusable; the first copy is the screen-reader/keyboard list.
 *  Empty feed renders nothing. */
export function CveWatchTicker({ items }: { items: CveWatchItem[] }) {
  if (items.length === 0) return null
  const duration = Math.max(30, items.length * 9)
  const renderItems = (duplicate: boolean) => (
    <span className="flex shrink-0 items-center" aria-hidden={duplicate || undefined}>
      {items.map((item) => {
        const nvd = cveLookupSources(item).find((x) => x.kind === 'nvd')
        return (
          <a
            key={`${duplicate ? 'dup-' : ''}${item.cve}`}
            href={nvd?.href ?? item.nvd_url}
            target="_blank"
            rel="noopener noreferrer"
            tabIndex={duplicate ? -1 : undefined}
            className="mx-4 flex shrink-0 items-center gap-2 whitespace-nowrap text-xs text-slate-600 hover:text-teal-700 focus:outline-none focus:ring-2 focus:ring-teal-500/40 dark:text-slate-300 dark:hover:text-teal-300"
            aria-label={`${item.cve}, ${cveSeverityLabel(item)}${item.terms.length ? `, matched ${item.terms.join(', ')}` : ''}, ${formatCveDate(item.published)}${item.unread ? ', unread' : ''} — NVD (opens in a new tab)`}
          >
            {item.unread && <span className="h-2 w-2 shrink-0 rounded-full bg-teal-500" aria-hidden="true" />}
            <span className="font-mono font-semibold">{item.cve}</span>
            <Badge color={cveSeverityColor(item.severity)}>{cveSeverityLabel(item)}</Badge>
            {item.terms.length > 0 && <span>{item.terms.join(', ')}</span>}
            <span className="text-slate-500 dark:text-slate-400">{formatCveDate(item.published)}</span>
          </a>
        )
      })}
    </span>
  )
  return (
    <div
      className="cve-ticker relative hidden min-w-0 flex-1 overflow-hidden md:block"
      role="region"
      aria-label="CVE watch ticker — newest watched CVEs"
      data-testid="cve-watch-ticker"
    >
      <div
        className="cve-ticker-track flex w-max items-center"
        style={{ animationDuration: `${duration}s` }}
      >
        {renderItems(false)}
        {renderItems(true)}
      </div>
    </div>
  )
}

/** Honest empty-state copy shared by the dropdown and the page.
 *  Returns null when there are rows to show. `filtered` is the page's
 *  term/severity filters being active. */
export function cveWatchEmptyState(
  feed: CveWatchFeedData,
  filtered: boolean,
): { title: string; sub: string; settingsLink: boolean } | null {
  if (feed.items.length > 0) return null
  if (filtered) {
    return {
      title: 'No CVEs match these filters',
      sub: 'Try widening the filters — the feed itself may still hold CVEs.',
      settingsLink: false,
    }
  }
  if (!feed.cache_available) {
    return {
      title: 'Watch data unavailable',
      sub: 'The nightly update will fill it in once it has checked NVD for your watched vendors.',
      settingsLink: false,
    }
  }
  if (feed.selection?.configured &&
      feed.selection.catalogue.length === 0 &&
      feed.selection.custom.length === 0) {
    return {
      title: 'No vendors or technologies selected',
      sub: 'Choose vendors or technologies on the CVE watch page and only related CVEs will appear here.',
      settingsLink: false,
    }
  }
  if (feed.terms_watched === 0 && feed.terms.length === 0 &&
      !feed.selection?.configured) {
    return {
      title: 'Nothing watched yet',
      sub: 'Choose vendors or technologies on the CVE watch page and new CVEs for them will appear here.',
      settingsLink: false,
    }
  }
  const checked = formatCveDateTime(cveWatchLastChecked(feed))
  return {
    title: 'No new CVEs for your watched vendors',
    sub: checked ? `Last checked ${checked}.` : 'The nightly update has not checked yet.',
    settingsLink: false,
  }
}

export default function CveWatchFeed() {
  const { hasPermission, meLoaded } = usePermissions()
  const canView = meLoaded && hasPermission('findings.view')
  const canViewSettings = hasPermission('settings.view')
  const [open, setOpen] = useState(false)
  const [feed, setFeed] = useState<CveWatchFeedData | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const wrapRef = useRef<HTMLDivElement | null>(null)
  const buttonRef = useRef<HTMLButtonElement | null>(null)
  // Guards against a slow mount fetch resolving after the user has
  // opened (and marked read) and resurrecting the badge.
  const seqRef = useRef(0)

  const load = useCallback(async () => {
    const seq = ++seqRef.current
    setLoading(true)
    try {
      const data = await getCveWatchFeed({
        limit: 10, apply_defaults: true,
        tz_offset_minutes: -new Date().getTimezoneOffset(),
      })
      if (seq !== seqRef.current) return null
      setFeed(data)
      setError('')
      return data
    } catch (err) {
      if (seq !== seqRef.current) return null
      setError(getErrorMessage(err))
      return null
    } finally {
      if (seq === seqRef.current) setLoading(false)
    }
  }, [])

  // Fetch on mount for the badge. No polling.
  useEffect(() => {
    if (canView) void load()
  }, [canView, load])

  // Escape / outside-click close, only while open.
  useEffect(() => {
    if (!open) return
    function onDown(e: MouseEvent) {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false)
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setOpen(false)
        buttonRef.current?.focus()
      }
    }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [open ])

  if (!canView) return null

  const unread = feed?.unread_count ?? 0
  const defaultsFiltered = Boolean(feed?.defaults_applied)
  const empty = feed ? cveWatchEmptyState(feed, defaultsFiltered) : null
  const lastChecked = formatCveDateTime(cveWatchLastChecked(feed))

  async function toggleOpen() {
    if (open) {
      setOpen(false)
      return
    }
    setOpen(true)
    // Fetch fresh on open, then mark all read and clear the badge.
    // The fetch is awaited first so the rows shown are the newest;
    // the badge clears from the read response, not optimistically,
    // so a failed mark-read leaves the badge honest.
    const data = await load()
    if (!data) return
    try {
      const res = await markCveWatchRead()
      setFeed((prev) =>
        prev
          ? {
              ...prev,
              unread_count: res.unread_count ?? 0,
              last_read_at: res.last_read_at ?? prev.last_read_at,
              items: prev.items.map((i) => ({ ...i, unread: false })),
            }
          : prev,
      )
    } catch {
      // Marking read failed — leave the badge as the feed reported it.
    }
  }

  return (
    <div className="flex min-w-0 flex-1 items-center gap-2">
    <div ref={wrapRef} className="relative shrink-0">
      <button
        ref={buttonRef}
        type="button"
        onClick={() => void toggleOpen()}
        aria-haspopup="true"
        aria-expanded={open}
        aria-controls="cve-watch-panel"
        aria-label={unread > 0 ? `CVE watch feed, ${unread} unread` : 'CVE watch feed'}
        title="CVE watch feed"
        className="relative rounded-lg p-2 text-slate-600 hover:bg-slate-100 focus:outline-none focus:ring-2 focus:ring-teal-500/40 dark:text-slate-300 dark:hover:bg-slate-800"
      >
        {/* RSS-style arcs. */}
        <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} strokeLinecap="round" aria-hidden="true">
          <path d="M4 11a9 9 0 019 9M4 4a16 16 0 0116 16" />
          <circle cx="5" cy="19" r="1" fill="currentColor" stroke="none" />
        </svg>
        {unread > 0 && (
          <span
            data-testid="cve-watch-unread-badge"
            className="absolute -right-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full bg-red-600 px-1 text-[10px] font-bold leading-none text-white"
          >
            {unread > 99 ? '99+' : unread}
          </span>
        )}
      </button>
      {open && (
        <div
          id="cve-watch-panel"
          role="dialog"
          aria-label="CVE watch feed"
          // Fixed inset-x-4 below lg so the panel can never overflow
          // a 390px (or tablet) viewport; anchored under the button
          // only once the sidebar layout gives it room.
          className="fixed inset-x-4 top-16 z-50 max-h-[calc(100vh-6rem)] overflow-y-auto rounded-xl border border-slate-200 bg-white shadow-xl dark:border-slate-700 dark:bg-slate-900 lg:absolute lg:inset-x-auto lg:left-0 lg:top-full lg:mt-2 lg:w-96 lg:max-w-[calc(100vw-2rem)]"
        >
          <div className="flex items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-700">
            <p className="text-sm font-semibold">CVE watch</p>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {feed?.defaults_applied ? 'Your default filters' : 'Newest first'}
            </span>
          </div>
          {error && !feed ? (
            <p className="px-4 py-6 text-sm text-red-700 dark:text-red-300" role="alert">
              Could not load the CVE watch feed: {error}
            </p>
          ) : !feed ? (
            <p className="px-4 py-6 text-sm text-slate-500 dark:text-slate-400">{loading ? 'Loading…' : 'No feed data yet.'}</p>
          ) : empty ? (
            <div className="px-4 py-6">
              <p className="text-sm font-medium">{empty.title}</p>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{empty.sub}</p>
              {empty.settingsLink &&
                (canViewSettings ? (
                  <Link
                    to="/settings"
                    onClick={() => setOpen(false)}
                    className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline dark:text-teal-400"
                  >
                    Settings → Threat intel
                  </Link>
                ) : (
                  <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
                    Ask someone who can open Settings to add vendors under Threat intel.
                  </p>
                ))}
            </div>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {feed.items.map((item) => (
                <CveWatchRow key={item.cve} item={item} />
              ))}
            </div>
          )}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 px-4 py-3 dark:border-slate-700">
            <Link
              to="/cve-watch"
              onClick={() => setOpen(false)}
              className="text-sm font-medium text-teal-600 hover:underline dark:text-teal-400"
            >
              View all
            </Link>
            <Link
              to="/cve-watch"
              onClick={() => setOpen(false)}
              className="text-sm font-medium text-teal-600 hover:underline dark:text-teal-400"
            >
              Choose vendors
            </Link>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {lastChecked ? `Last checked ${lastChecked}` : 'Last checked: not checked yet'}
            </span>
          </div>
        </div>
      )}
    </div>
    <CveWatchTicker items={feed?.items ?? []} />
    </div>
  )
}

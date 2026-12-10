import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, asArray, getErrorMessage, listEngineRuns } from '../../api/client'
import type { EngineRun, FindingsSummary, Scan, Schedule } from '../../api/types'
import { Badge, EmptyState, formatDateTime, statusColor } from '../ui'
import { usePermissions } from '../../context/AuthContext'
import { usePoll } from '../usePoll'

/**
 * The four new dashboard widgets (brief §4.1–§4.4).
 *
 * Feature states (D10) look different on purpose:
 * - not deployed (endpoint 404) -> "isn't available yet"
 * - deployed but off -> muted off-state with a Settings link
 * - no permission -> the row/widget is never rendered, never fetched
 */

function OffState({ what, settingsLink }: { what: string; settingsLink?: string }) {
  const { hasPermission } = usePermissions()
  return (
    <p className="text-sm text-slate-500 dark:text-slate-400">
      {what} is off — enable it in{' '}
      {settingsLink && hasPermission('settings.edit') ? (
        <Link to={settingsLink} className="font-medium text-teal-600 hover:underline">
          Settings
        </Link>
      ) : (
        'Settings'
      )}
      .
    </p>
  )
}

/* ---------------- engine-status (§4.1) ---------------- */

interface EngineRowDef {
  slug: string
  name: string
  viewPerm: string
  runPerm?: string
  page: string
  runLabel: string
}

const ENGINE_ROWS: EngineRowDef[] = [
  { slug: 'whatweb', name: 'WhatWeb', viewPerm: 'whatweb.view', runPerm: 'whatweb.run', page: '/whatweb', runLabel: 'WhatWeb run' },
  { slug: 'nikto', name: 'Nikto', viewPerm: 'nikto.view', runPerm: 'nikto.run', page: '/nikto', runLabel: 'Nikto run' },
  { slug: 'zap', name: 'ZAP', viewPerm: 'findings.view', runPerm: 'scans.create', page: '/vulnerabilities?source=zap', runLabel: 'ZAP scan' },
  { slug: 'metasploit', name: 'Metasploit', viewPerm: 'findings.view', runPerm: 'scans.create', page: '/vulnerabilities?source=metasploit', runLabel: 'Metasploit check' },
]

function worstOf(summary: FindingsSummary | null): string {
  if (!summary) return '—'
  if (summary.critical > 0) return `${summary.critical} critical`
  if (summary.high > 0) return `${summary.high} high`
  if (summary.medium > 0) return `${summary.medium} medium`
  if (summary.low > 0) return `${summary.low} low`
  if (summary.total > 0) return `${summary.total} info`
  return 'No findings'
}

export function EngineStatusWidget({ from, to }: { from: string; to: string }) {
  const { hasPermission } = usePermissions()
  const [rows, setRows] = useState<Record<string, { lastRun: EngineRun | Scan | null; summary: FindingsSummary | null; state: 'ok' | 'off' | 'unavailable' | 'error' }>>({})
  const [loading, setLoading] = useState(true)

  const visibleEngines = ENGINE_ROWS.filter((e) => hasPermission(e.viewPerm))
  // A row for an engine the user may not see is omitted entirely.
  // ZAP/Metasploit share findings.view, so they appear together or not at all.

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    const jobs = visibleEngines.map(async (e) => {
      try {
        if (e.slug === 'whatweb' || e.slug === 'nikto') {
          const runs = await listEngineRuns(e.slug, { limit: 1 })
          const lastRun = asArray<EngineRun>(runs)[0] ?? null
          const summary = await api
            .get<FindingsSummary>(`/findings/summary?source=${e.slug}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)
            .catch(() => null)
          return [e.slug, { lastRun, summary, state: 'ok' as const }] as const
        }
        // ZAP / Metasploit: no run tables — latest scan row with the flag set.
        const scans = await api.get<Scan[]>(`/scans?skip=0&limit=50&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`).catch(() => [] as Scan[])
        const flag = e.slug === 'zap' ? 'zap_scan' : 'metasploit_checks'
        const lastRun = asArray<Scan>(scans).find((s) => (s as unknown as Record<string, unknown>)[flag] === true) ?? null
        const summary = await api
          .get<FindingsSummary>(`/findings/summary?source=${e.slug}&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`)
          .catch(() => null)
        return [e.slug, { lastRun, summary, state: 'ok' as const }] as const
      } catch (err) {
        const status = err instanceof Error && 'status' in err ? (err as { status: number }).status : 0
        const state = status === 404 ? 'unavailable' : status === 403 ? 'off' : 'error'
        return [e.slug, { lastRun: null, summary: null, state }] as const
      }
    })
    Promise.all(jobs).then((entries) => {
      if (cancelled) return
      setRows(Object.fromEntries(entries))
      setLoading(false)
    })
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [from, to])

  if (visibleEngines.length === 0) return null
  if (loading) return <p className="p-4 text-sm text-slate-500">Loading engine status…</p>

  return (
    <ul className="divide-y divide-slate-100 p-2 dark:divide-slate-800">
      {visibleEngines.map((e) => {
        const row = rows[e.slug]
        const lastRun = row?.lastRun
        const status = (lastRun?.status || '').toLowerCase()
        const started = (lastRun as EngineRun)?.started_at || lastRun?.created_at || null
        return (
          <li key={e.slug} className="flex items-start justify-between gap-3 px-3 py-3 text-sm">
            <div className="min-w-0">
              <p className="font-medium">{e.name}</p>
              {row?.state === 'unavailable' ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">{e.name} isn't available yet.</p>
              ) : row?.state === 'off' ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">{e.name} is off — enable it in Settings.</p>
              ) : !lastRun ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  No runs yet
                  {e.runPerm && hasPermission(e.runPerm) ? (
                    <>
                      {' — '}
                      <Link to="/scans/new" className="font-medium text-teal-600 hover:underline">
                        start one
                      </Link>
                    </>
                  ) : (
                    '.'
                  )}
                </p>
              ) : (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {status === 'running' || status === 'in_progress' ? `Running — started ${formatDateTime(started)}` : `Last run ${formatDateTime(started)}`}
                  {' · '}
                  {worstOf(row?.summary ?? null)} in range
                </p>
              )}
            </div>
            <span className="flex shrink-0 items-center gap-2">
              {lastRun && <Badge color={statusColor(status || 'unknown')}>{status || 'unknown'}</Badge>}
              <Link to={e.page} className="text-xs font-medium text-teal-600 hover:underline">
                View →
              </Link>
            </span>
          </li>
        )
      })}
    </ul>
  )
}

/* ---------------- netbox-lookup (§4.2) ---------------- */

interface LookupItem {
  address?: string
  prefix?: string
  name?: string
  display?: string
  status?: string
  dns_name?: string
}

function lookupLine(item: LookupItem): string {
  return item.address || item.prefix || item.name || item.display || 'Result'
}

export function NetBoxLookupWidget() {
  const navigate = useNavigate()
  const [query, setQuery] = useState('')
  const [configured, setConfigured] = useState<boolean | null>(null)
  const [available, setAvailable] = useState(true)
  const [results, setResults] = useState<LookupItem[]>([])
  const [searched, setSearched] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    api
      .get<{ source?: string; lookup_enabled?: boolean }>('/netbox/status')
      .then((s) => {
        setConfigured(s.source !== 'none')
        if (s.lookup_enabled === false) setAvailable(false)
      })
      .catch((e) => {
        const status = e instanceof Error && 'status' in e ? (e as { status: number }).status : 0
        if (status === 404) setAvailable(false)
        setConfigured(false)
      })
  }, [])

  async function search(e: React.FormEvent) {
    e.preventDefault()
    const q = query.trim()
    if (!q) return
    setBusy(true)
    setError('')
    try {
      const r = await api.post<{ results?: LookupItem[]; total?: number }>('/netbox/lookup', { query: q })
      setResults(asArray<LookupItem>(r.results).slice(0, 5))
      setSearched(q)
    } catch (err) {
      const status = err instanceof Error && 'status' in err ? (err as { status: number }).status : 0
      if (status === 404) {
        setAvailable(false)
      } else {
        setError(getErrorMessage(err))
      }
    } finally {
      setBusy(false)
    }
  }

  if (!available) {
    return (
      <div className="p-4">
        <EmptyState title="NetBox lookup isn't available yet" sub="The NetBox lookup feature has not been deployed yet." />
      </div>
    )
  }
  if (configured === false) {
    return (
      <div className="p-4">
        <EmptyState
          title="NetBox isn't connected yet"
          sub="Connect it in My settings → Integrations — NetBox, then look up IPs, prefixes and names from here."
          action={
            <Link to="/my-settings">
              <span className="text-sm font-medium text-teal-600 hover:underline">Open My settings →</span>
            </Link>
          }
        />
      </div>
    )
  }

  return (
    <div className="p-4">
      <form onSubmit={search} className="flex gap-2">
        <input
          className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-teal-500 focus:outline-none focus:ring-2 focus:ring-teal-500/30 dark:border-slate-600 dark:bg-slate-800"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="IP, CIDR, range or name"
          aria-label="NetBox lookup query"
        />
        <button
          type="submit"
          disabled={busy || !query.trim()}
          className="shrink-0 rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white hover:bg-teal-700 disabled:bg-teal-600/50"
        >
          {busy ? 'Searching…' : 'Search'}
        </button>
      </form>
      {error && <p className="mt-2 text-sm text-red-600 dark:text-red-400">{error}</p>}
      {searched && !error && (
        <div className="mt-3">
          {results.length ? (
            <ul className="space-y-1 text-sm">
              {results.map((r, i) => (
                <li key={i} className="flex items-center justify-between gap-2">
                  <span className="min-w-0 truncate font-mono">{lookupLine(r)}</span>
                  {r.status && <Badge color={statusColor(r.status)}>{r.status}</Badge>}
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-sm text-slate-500 dark:text-slate-400">No matches for “{searched}”.</p>
          )}
          <button
            type="button"
            onClick={() => navigate(`/netbox?tab=lookup&q=${encodeURIComponent(searched)}`)}
            className="mt-2 text-sm font-medium text-teal-600 hover:underline"
          >
            View all in NetBox →
          </button>
        </div>
      )}
      {!searched && (
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
          Looks up an IP, CIDR, range or name in NetBox. The full lookup runs on the NetBox page.
        </p>
      )}
    </div>
  )
}

/* ---------------- netbox-writeback (1.35.0) ---------------- */

export function NetBoxWritebackWidget() {
  const [status, setStatus] = useState<{
    enabled?: boolean
    mode?: string
    configured?: boolean
    unresolved_open?: number
    object_links?: number
    effective_object_types?: string[]
    scope_presets?: number
    default_site_name?: string
    use_default_site?: boolean
    latest_scope?: { site_label?: string; slugs_label?: string }
    schedule?: { enabled?: boolean; auto_apply?: boolean; next_run_local?: string | null }
    latest_run?: { status: string } | null
  } | null>(null)
  useEffect(() => {
    api
      .get('/netbox/writeback/status')
      .then((s) => setStatus(s as typeof status))
      .catch(() => setStatus({ configured: false }))
  }, [])
  if (!status) return <div className="p-4 text-sm text-slate-500">Loading…</div>
  return (
    <div className="p-4 text-sm">
      <p>
        {status.enabled ? <Badge color="green">On</Badge> : <Badge color="amber">Off</Badge>}{' '}
        Mode {status.mode ?? 'review'}
        {status.configured ? '' : ' · not configured'}
      </p>
      <p className="mt-2 text-slate-500 dark:text-slate-400">
        Writing back {(status.effective_object_types ?? []).join(', ') || 'nothing'} ·{' '}
        {status.object_links ?? 0} stored NetBox link(s) · {status.unresolved_open ?? 0} unresolved · {status.scope_presets ?? 0} scan-IP scope preset(s)
        {status.default_site_name
          ? ` · default site ${status.default_site_name}${status.use_default_site ? '' : ' (not used for unmapped)'}`
          : ' · no default site'}
        {status.latest_scope?.site_label
          ? ` · last run site: ${status.latest_scope.site_label}`
          : ''}
        {status.latest_scope?.slugs_label
          ? ` · slugs: ${status.latest_scope.slugs_label}`
          : ''}
        {status.schedule
          ? ` · schedule ${status.schedule.enabled ? `on, next ${status.schedule.next_run_local ?? '—'}` : 'off'}${status.schedule.auto_apply ? ', auto-apply on' : ', dry-run only'}`
          : ''}
        {status.latest_run ? ` · last run ${status.latest_run.status}` : ' · no runs yet'}
      </p>
      <Link to="/netbox?tab=writeback" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline">
        Open write-back →
      </Link>
    </div>
  )
}

/* ---------------- radius-server (1.37.0) ---------------- */

export function RadiusServerWidget() {
  const [status, setStatus] = useState<any>(null)
  useEffect(() => {
    api.get('/radius-server/status')
      .then((s) => setStatus(s as any))
      .catch(() => setStatus({ enabled: false, counts: {} }))
  }, [])
  if (!status) return <div className="p-4 text-sm text-slate-500">Loading…</div>
  const c = status.counts ?? {}
  return (
    <div className="p-4 text-sm">
      <p>{status.enabled ? <Badge color="green">On (desired)</Badge>
        : <Badge color="amber">Off</Badge>}{' '}
        {c.clients ?? 0} NAS client(s) · {c.active_sessions ?? 0} active session(s)</p>
      <p className="mt-2 text-slate-500 dark:text-slate-400">
        Recent accepts {c.recent_accepts ?? 0} / rejects {c.recent_rejects ?? 0}
        {(status.certificates_expiring_30d?.length ?? 0) > 0
          ? ` · certificates expiring soon: ${status.certificates_expiring_30d.join(', ')}` : ''}
      </p>
      <Link to="/radius-server" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline">
        Open RADIUS server →
      </Link>
    </div>
  )
}


/* ---------------- tacacs-server (1.38.0) ---------------- */

export function TacacsServerWidget() {
  const [status, setStatus] = useState<any>(null)
  useEffect(() => {
    api.get('/tacacs-server/status')
      .then((s) => setStatus(s as any))
      .catch(() => setStatus({ enabled: false, counts: {} }))
  }, [])
  if (!status) return <div className="p-4 text-sm text-slate-500">Loading…</div>
  const c = status.counts ?? {}
  return (
    <div className="p-4 text-sm">
      <p>{status.enabled ? <Badge color="green">On (desired)</Badge>
        : <Badge color="amber">Off</Badge>}{' '}
        {c.enabled_clients ?? 0} device client(s) · {c.enabled_users ?? 0} user(s)</p>
      <p className="mt-2 text-slate-500 dark:text-slate-400">
        Auth failures (24h) {c.recent_auth_failures_24h ?? 0} ·
        accounting events {c.events ?? 0}
      </p>
      <Link to="/tacacs-server" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline">
        Open TACACS+ server →
      </Link>
    </div>
  )
}

/* ---------------- master-scan-progress (§4.3) ---------------- */

interface MasterStage {
  name?: string
  stage?: string
  status?: string
  state?: string
}

interface MasterRun {
  id: string | number
  status?: string
  state?: string
  created_at?: string
  started_at?: string
  finished_at?: string
  elapsed_seconds?: number | null
  stages?: MasterStage[]
}

function runIsActive(r: MasterRun | null): boolean {
  if (!r) return false
  const s = (r.status || r.state || '').toLowerCase()
  return ['running', 'pending', 'in_progress', 'queued'].includes(s)
}

function stageState(s: MasterStage): string {
  return (s.status || s.state || 'pending').toLowerCase()
}

export function MasterScanProgressWidget({ from, to }: { from: string; to: string }) {
  const { hasPermission } = usePermissions()
  const [run, setRun] = useState<MasterRun | null>(null)
  const [detail, setDetail] = useState<MasterRun | null>(null)
  const [outsideRange, setOutsideRange] = useState(false)
  const [state, setState] = useState<'loading' | 'unavailable' | 'off' | 'empty' | 'ok'>('loading')

  useEffect(() => {
    let cancelled = false
    api
      .get<MasterRun[]>('/master-scans?limit=10')
      .then((list) => {
        if (cancelled) return
        const rows = asArray<MasterRun>(list)
        if (rows.length === 0) {
          setState('empty')
          return
        }
        const fromMs = new Date(from).getTime()
        const toMs = new Date(to).getTime()
        const inRange = rows.find((r) => {
          const t = new Date(r.started_at || r.created_at || 0).getTime()
          return t >= fromMs && t < toMs
        })
        const chosen = inRange ?? rows[0]
        setRun(chosen)
        setOutsideRange(!inRange)
        setState('ok')
      })
      .catch((e) => {
        if (cancelled) return
        const status = e instanceof Error && 'status' in e ? (e as { status: number }).status : 0
        setState(status === 404 ? 'unavailable' : status === 403 ? 'off' : 'unavailable')
      })
    return () => {
      cancelled = true
    }
  }, [from, to])

  // 5-second polling ONLY while the run is active; usePoll adds
  // in-flight + hidden-tab guards, and polling stops once the
  // detail says the run is terminal (1.35.3).
  const fetchDetail = useCallback(async () => {
    if (!run) return
    try {
      setDetail(await api.get<MasterRun>(`/master-scans/${run.id}`))
    } catch {
      // A failed poll leaves the last known state in place.
    }
  }, [run])
  useEffect(() => {
    if (run && state === 'ok') void fetchDetail()
  }, [run, state, fetchDetail])
  usePoll(
    fetchDetail,
    5000,
    !!run && state === 'ok' && runIsActive(run) && !(detail && !runIsActive(detail)),
  )

  if (state === 'loading') return <p className="p-4 text-sm text-slate-500">Loading Master Scan…</p>
  if (state === 'unavailable') {
    return (
      <div className="p-4">
        <EmptyState title="Master Scan isn't available yet" sub="Master Scan has not been deployed yet." />
      </div>
    )
  }
  if (state === 'off') {
    return (
      <div className="p-4">
        <OffState what="Master Scan" settingsLink="/settings" />
      </div>
    )
  }
  if (state === 'empty') {
    return (
      <div className="p-4">
        <EmptyState
          title="No master scans yet"
          sub="A master scan runs every tool in turn and reports on the whole run."
          action={
            hasPermission('masterscan.run') ? (
              <Link to="/master-scans" className="text-sm font-medium text-teal-600 hover:underline">
                Start one →
              </Link>
            ) : undefined
          }
        />
      </div>
    )
  }

  const shown = detail ?? run
  const stages = asArray<MasterStage>(shown?.stages)
  const status = (shown?.status || shown?.state || '').toLowerCase()
  return (
    <div className="p-4">
      <div className="flex items-center justify-between gap-2 text-sm">
        <p>
          <span className="font-medium">Latest run</span>
          {outsideRange && <span className="text-slate-500 dark:text-slate-400"> (outside the selected range)</span>}
        </p>
        <Badge color={statusColor(status || 'unknown')}>{status || 'unknown'}</Badge>
      </div>
      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
        Started {formatDateTime(shown?.started_at || shown?.created_at)}
        {shown?.elapsed_seconds !== undefined && shown.elapsed_seconds !== null ? ` · ${Math.round(shown.elapsed_seconds)}s elapsed` : ''}
      </p>
      {stages.length > 0 ? (
        <ul className="mt-3 space-y-1.5 text-sm">
          {stages.map((s, i) => {
            const st = stageState(s)
            return (
              <li key={i} className="flex items-center gap-2">
                <span
                  className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                    st === 'done' || st === 'completed' ? 'bg-emerald-500' : st === 'failed' ? 'bg-red-500' : st === 'current' || st === 'running' ? 'bg-amber-500' : 'bg-slate-300 dark:bg-slate-600'
                  }`}
                  aria-hidden="true"
                />
                <span className="min-w-0 flex-1 truncate">{s.name || s.stage || `Stage ${i + 1}`}</span>
                <span className="text-xs capitalize text-slate-500 dark:text-slate-400">{st}</span>
              </li>
            )
          })}
        </ul>
      ) : (
        <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">No stage detail for this run yet.</p>
      )}
      <Link to={`/master-scans/${shown?.id}`} className="mt-3 inline-block text-sm font-medium text-teal-600 hover:underline">
        View run →
      </Link>
    </div>
  )
}

/* ---------------- upcoming-scans (§4.4) ---------------- */

export function UpcomingScansWidget() {
  const { hasPermission } = usePermissions()
  const [schedules, setSchedules] = useState<Schedule[]>([])
  const [loading, setLoading] = useState(true)
  const [denied, setDenied] = useState(false)

  useEffect(() => {
    api
      .get<Schedule[]>('/schedules')
      .then((d) => {
        const rows = asArray<Schedule>(d)
          .filter((s) => s.enabled !== false && s.next_run)
          .sort((a, b) => new Date(a.next_run || 0).getTime() - new Date(b.next_run || 0).getTime())
          .slice(0, 5)
        setSchedules(rows)
      })
      .catch((e) => {
        const status = e instanceof Error && 'status' in e ? (e as { status: number }).status : 0
        if (status === 403) setDenied(true)
      })
      .finally(() => setLoading(false))
  }, [])

  if (loading) return <p className="p-4 text-sm text-slate-500">Loading scheduled scans…</p>
  if (denied) return <p className="p-4 text-sm text-slate-500">Scheduled scans are not available to your role.</p>
  if (schedules.length === 0) {
    return (
      <div className="p-4">
        <EmptyState
          title="No scheduled scans"
          sub="Set one up and its next run will appear here."
          action={
            hasPermission('schedules.manage') ? (
              <Link to="/schedules" className="text-sm font-medium text-teal-600 hover:underline">
                Set one up →
              </Link>
            ) : undefined
          }
        />
      </div>
    )
  }
  return (
    <ul className="divide-y divide-slate-100 dark:divide-slate-800">
      {schedules.map((s) => (
        <li key={String(s.id)} className="flex items-center justify-between gap-3 px-4 py-3 text-sm">
          <div className="min-w-0">
            <Link to="/schedules" className="block truncate font-medium hover:text-teal-600">
              {s.name}
            </Link>
            <p className="truncate text-xs text-slate-500 dark:text-slate-400">
              {s.schedule_type}
              {typeof s.targets === 'string' ? ` · ${s.targets}` : ''}
            </p>
          </div>
          <span className="shrink-0 text-xs text-slate-500 dark:text-slate-400">{formatDateTime(s.next_run)}</span>
        </li>
      ))}
    </ul>
  )
}

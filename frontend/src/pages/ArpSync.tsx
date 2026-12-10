import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import {
  asArray,
  getArpRetention,
  getErrorMessage,
  listArpConflicts,
  listArpEntries,
  listArpInterfaces,
  listArpRunsPage,
  listArpSources,
  purgeArpEntries,
  purgeArpRuns,
  resolveArpConflict,
  syncAllArpSources,
  syncArpSourceNow,
} from '../api/client'
import type { ArpConflict, ArpEntry, ArpPurgeIn, ArpSource, ArpSyncRun } from '../api/types'
import { ARP_KIND_LABELS, ARP_METHOD_LABELS } from '../api/types'
import { Badge, Button, Card, CollapseToggle, EmptyState, ErrorBox, Modal, Skeleton, formatDateTime, useToast } from '../components/ui'
import { useCollapsedCards } from '../components/collapsibleCards'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { PermissionNote } from '../components/Access'
import { useAuth } from '../context/AuthContext'

/**
 * ARP sync (1.10.7, mac-arp-sync-brief.md §6; 1.17.11
 * arp-sync-controls-brief.md): the sources whose ARP tables MosNIC
 * reads so devices gain a MAC (and vendor) without a scan ever
 * seeing Layer 2, the recent sync runs, the entries those runs
 * brought in, and the conflict review list. A MAC disagreement is
 * never resolved by the system — the user accepts the new MAC or
 * keeps the stored one, per row.
 *
 * Verification status, stated plainly so nobody mistakes a stub for
 * proof: OPNsense is the live-verified path (one call covers every
 * VLAN); every Cisco kind is stub-verified only — no live Cisco
 * device exists on this network, so the Cisco parsers were proven
 * against canned outputs, not a real box.
 *
 * ARP sync never creates or deletes devices, and never overwrites a
 * MAC without the user accepting the conflict. A device with no MAC
 * after syncs has "no MAC seen yet", not "has no MAC".
 *
 * Retention (1.17.11, brief §3): after each completed sync, only
 * the newest N run rows are kept per source (default 5, System
 * settings → Data retention; 0 keeps every run). Entries are live
 * state and are NEVER removed by retention — only a deliberate,
 * scoped purge (Data retention card, purge.run only) removes rows,
 * and an unscoped purge is refused by the API.
 */

const PAGE_SIZE = 50

function statusBadge(status: string | null | undefined): { color: 'green' | 'red' | 'slate' | 'amber'; label: string } {
  switch ((status || 'never').toLowerCase()) {
    case 'ok':
    case 'completed':
      return { color: 'green', label: status === 'ok' ? 'OK' : 'Completed' }
    case 'failed':
      return { color: 'red', label: 'Failed' }
    case 'running':
      return { color: 'amber', label: 'Running' }
    default:
      return { color: 'slate', label: 'Never synced' }
  }
}

function conflictBadge(status: string | null | undefined): { color: 'amber' | 'green' | 'slate'; label: string } | null {
  switch ((status || '').toLowerCase()) {
    case 'pending':
      return { color: 'amber', label: 'Conflict pending' }
    case 'accepted':
      return { color: 'green', label: 'Conflict accepted' }
    case 'kept':
      return { color: 'slate', label: 'Conflict kept' }
    default:
      return null
  }
}

function sourceName(sources: ArpSource[], sourceId: string): string {
  return sources.find((s) => String(s.id) === String(sourceId))?.name ?? 'Unknown source'
}

const selectCls =
  'rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800'
const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800'

/** A date the user picked (YYYY-MM-DD) as an ISO datetime for the
 *  API: the start of the day for a "from", the end of the day for a
 *  "to" — so a date range covers the whole days the user picked
 *  (brief §5: the range is inclusive). */
function dateParam(date: string, endOfDay: boolean): string | undefined {
  if (!date) return undefined
  return endOfDay ? `${date}T23:59:59` : `${date}T00:00:00`
}

/** The runs filter, in words, above the table (brief §5.2). */
function describeRunFilter(parts: string[]): string {
  return parts.length === 0 ? 'All runs' : `Runs: ${parts.join(' · ')}`
}

/** The entries filter, in words, above the table (brief §5.1). */
function describeEntryFilter(parts: string[]): string {
  return parts.length === 0 ? 'All entries' : `Entries: ${parts.join(' · ')}`
}

/* ------------------------------------------------------------------ */
/* Purge dialog (1.17.11, brief §4.5)                                 */
/*                                                                     */
/* One dialog for both purge endpoints. The scope controls pick what  */
/* goes; the count line is a pre-flight (limit=1 + X-Total-Count for  */
/* runs, a 500-row page for entries, minus the pending conflicts the  */
/* purge skips) — never a guess. Typed PURGE is required for a broad  */
/* scope (whole source, all sources, or no age limit); a purge of    */
/* ticked rows, or a stale-with-age purge, uses a plain confirm.      */
/* ------------------------------------------------------------------ */

function ArpPurgeModal({
  mode,
  sources,
  tickedEntryIds,
  tickedEntryPending,
  tickedRunIds,
  entryFilter,
  runFilter,
  onClose,
  onDone,
}: {
  mode: 'entries' | 'runs'
  sources: ArpSource[]
  tickedEntryIds: string[]
  tickedEntryPending: number
  tickedRunIds: string[]
  /** The entries list's current filter, for "match the current
   *  filter" — only the set fields are sent. */
  entryFilter: Record<string, string | undefined>
  runFilter: { source_id?: string; started_from?: string; started_to?: string }
  onClose: () => void
  onDone: () => void
}) {
  const { push } = useToast()
  const ticked = mode === 'entries' ? tickedEntryIds : tickedRunIds
  const [scopeSource, setScopeSource] = useState('')
  const [age, setAge] = useState('')
  const [staleOnly, setStaleOnly] = useState(false)
  const [useFilter, setUseFilter] = useState(
    mode === 'entries' && Object.values(entryFilter).some((v) => v !== undefined && v !== ''),
  )
  const [count, setCount] = useState<number | null>(null)
  const [countApproximate, setCountApproximate] = useState(false)
  const [counting, setCounting] = useState(false)
  const [typed, setTyped] = useState('')
  const [busy, setBusy] = useState(false)

  const ageNum = age.trim() === '' ? undefined : Number(age)
  const needsTyping =
    ticked.length === 0 && !(mode === 'entries' && staleOnly && ageNum !== undefined)
  const typeMatches = !needsTyping || typed === 'PURGE'

  // Pre-flight count for the scope as it stands now.
  useEffect(() => {
    if (ticked.length > 0) {
      setCount(mode === 'entries' ? tickedEntryIds.length - tickedEntryPending : tickedRunIds.length)
      setCountApproximate(false)
      setCounting(false)
      return
    }
    let cancelled = false
    setCounting(true)
    setCount(null)
    const run = async () => {
      try {
        if (mode === 'entries') {
          const params: Parameters<typeof listArpEntries>[0] = {
            limit: 500,
            source_id: scopeSource || undefined,
          }
          if (ageNum !== undefined) params.date_to = new Date(Date.now() - ageNum * 86400000).toISOString()
          if (useFilter) {
            for (const [k, v] of Object.entries(entryFilter)) {
              if (v !== undefined && v !== '') (params as Record<string, unknown>)[k] = v
            }
          }
          const { items, total } = await listArpEntries(params)
          if (cancelled) return
          if ((total ?? 0) <= 500) {
            setCount(items.filter((e) => e.conflict_status !== 'pending').length)
            setCountApproximate(false)
          } else {
            setCount(total ?? 0)
            setCountApproximate(true)
          }
        } else {
          const base = {
            source_id: scopeSource || undefined,
            started_to:
              ageNum !== undefined ? new Date(Date.now() - ageNum * 86400000).toISOString() : undefined,
          }
          // Running runs are skipped by the purge, so the count
          // sums completed + failed only — the number the API will
          // actually delete.
          const [done, failed] = await Promise.all([
            listArpRunsPage({ ...base, status: 'completed', limit: 1 }),
            listArpRunsPage({ ...base, status: 'failed', limit: 1 }),
          ])
          if (cancelled) return
          setCount((done.total ?? 0) + (failed.total ?? 0))
          setCountApproximate(false)
        }
      } catch {
        if (!cancelled) setCount(null)
      } finally {
        if (!cancelled) setCounting(false)
      }
    }
    void run()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, scopeSource, ageNum, staleOnly, useFilter, ticked.length])

  function buildPayload(): ArpPurgeIn {
    if (ticked.length > 0) {
      return mode === 'entries' ? { entry_ids: tickedEntryIds } : { run_ids: tickedRunIds }
    }
    const payload: ArpPurgeIn = {
      source_id: scopeSource || undefined,
      older_than_days: ageNum,
      stale_only: mode === 'entries' ? staleOnly || undefined : undefined,
    }
    if (mode === 'entries' && useFilter) {
      const filter: Record<string, unknown> = {}
      for (const [k, v] of Object.entries(entryFilter)) {
        if (v !== undefined && v !== '') filter[k] = v
      }
      if (Object.keys(filter).length > 0) payload.filter = filter
    }
    return payload
  }

  async function confirm() {
    const payload = buildPayload()
    setBusy(true)
    try {
      const res = mode === 'entries' ? await purgeArpEntries(payload) : await purgeArpRuns(payload)
      if (res.deleted === 0) {
        push('info', 'Nothing to purge — nothing matched that scope.')
      } else if (mode === 'entries') {
        push(
          'success',
          `Purged ${res.deleted} ${res.deleted === 1 ? 'entry' : 'entries'}` +
            (res.skipped_conflicts ? ` — ${res.skipped_conflicts} pending conflict${res.skipped_conflicts === 1 ? '' : 's'} kept` : ''),
        )
      } else {
        push(
          'success',
          `Purged ${res.deleted} sync ${res.deleted === 1 ? 'run' : 'runs'}` +
            (res.skipped ? ` — ${res.skipped} running ${res.skipped === 1 ? 'run' : 'runs'} kept` : ''),
        )
      }
      onDone()
      onClose()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const scopeSummary =
    ticked.length > 0
      ? `${ticked.length} selected ${mode === 'entries' ? 'entries' : 'runs'}`
      : [
          scopeSource ? `source “${sourceName(sources, scopeSource)}”` : 'all sources',
          ageNum !== undefined ? `not seen for at least ${ageNum} days` : null,
          mode === 'entries' && staleOnly ? 'stale only' : null,
          mode === 'entries' && useFilter ? 'matching the current filter' : null,
        ]
          .filter(Boolean)
          .join(', ')

  return (
    <Modal open onClose={onClose} title={mode === 'entries' ? 'Purge ARP entries' : 'Purge sync runs'} wide>
      <p className="text-sm text-slate-600 dark:text-slate-300">
        Permanently delete {mode === 'entries' ? 'ARP entries' : 'sync runs'} in this scope: {scopeSummary}. Purging
        cannot be undone. Devices keep the MAC addresses and vendors they already have — entries are a record of what
        was seen, not the devices themselves. Pending conflicts are never deleted; running runs are never deleted.
      </p>
      {ticked.length === 0 && (
        <div className="mt-4 space-y-3">
          <div>
            <label className="mb-1 block text-sm font-medium text-slate-700 dark:text-slate-300" htmlFor="purge-scope-source">
              Source
            </label>
            <select id="purge-scope-source" className={inputCls} value={scopeSource} onChange={(e) => setScopeSource(e.target.value)}>
              <option value="">All sources</option>
              {sources.map((s) => (
                <option key={s.id} value={String(s.id)}>
                  {s.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1 block text-sm font-medium text-slate-700 dark:text-slate-300" htmlFor="purge-age">
              {mode === 'entries' ? 'Not seen for at least (days)' : 'Started more than (days) ago'}
            </label>
            <input
              id="purge-age"
              type="number"
              min={0}
              className={inputCls}
              value={age}
              onChange={(e) => setAge(e.target.value)}
              placeholder="Leave blank for no age limit"
            />
          </div>
          {mode === 'entries' && (
            <>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={staleOnly} onChange={(e) => setStaleOnly(e.target.checked)} />
                Stale only — only entries not seen for the age above
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={useFilter} onChange={(e) => setUseFilter(e.target.checked)} />
                Only entries matching the current filter
              </label>
            </>
          )}
          <p className="text-xs text-slate-500 dark:text-slate-400">
            A purge with no scope at all is refused — pick a source, an age, a filter, or specific rows.
          </p>
        </div>
      )}
      <p className="mt-4 text-sm font-medium" role="status">
        {counting
          ? 'Counting…'
          : count === null
            ? 'Could not count the scope — the purge will still only delete rows in this scope.'
            : count === 0
              ? 'Nothing matches this scope — nothing will be deleted.'
              : `This will delete ${countApproximate ? 'up to ' : ''}${count} ${mode === 'entries' ? (count === 1 ? 'entry' : 'entries') : count === 1 ? 'sync run' : 'sync runs'}.`}
      </p>
      {needsTyping && (
        <div className="mt-4">
          <label className="mb-1 block text-sm font-medium text-slate-700 dark:text-slate-300" htmlFor="purge-type">
            This is a broad scope. Type PURGE to confirm.
          </label>
          <input
            id="purge-type"
            className={inputCls}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            placeholder="PURGE"
            autoComplete="off"
          />
        </div>
      )}
      <div className="mt-6 flex justify-end gap-2">
        <Button type="button" variant="secondary" onClick={onClose}>
          Cancel
        </Button>
        <Button type="button" variant="danger" disabled={busy || !typeMatches || count === 0} onClick={() => void confirm()}>
          {busy ? 'Purging…' : 'Purge'}
        </Button>
      </div>
    </Modal>
  )
}

type ArpCardId = 'verification' | 'sources' | 'runs' | 'entries' | 'conflicts' | 'retention'

const ARP_CARD_DEFAULTS: Record<ArpCardId, boolean> = {
  // Primary status/tables visible; explanatory + retention folded.
  verification: true, sources: false, runs: false, entries: false,
  conflicts: false, retention: true,
}

/** Collapsible ARP section header (1.35.9): accessible toggle,
 *  title + key summary/count/status always visible (errors and
 *  conflicts are never hidden by collapsing), filters stay in the
 *  header so collapsing never loses them. */
function ArpSectionHeader({ id, title, summary, collapsed, onToggle, children }: {
  id: string
  title: string
  summary?: ReactNode
  collapsed: boolean
  onToggle: () => void
  children?: ReactNode
}) {
  return (
    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <CollapseToggle collapsed={collapsed} label={title} onToggle={onToggle} />
        <h2 className="text-base font-semibold">{title}</h2>
        {summary}
      </div>
      {children}
    </div>
  )
}

export default function ArpSync() {
  const { hasPermission } = useAuth()
  const { push } = useToast()
  const navigate = useNavigate()
  const location = useLocation()
  const [searchParams] = useSearchParams()
  const canSync = hasPermission('arpsync.sync')
  const canManage = hasPermission('arpsync.manage')
  const canPurge = hasPermission('purge.run')
  // Generate report (1.16.0, arp-reports-brief.md §4.6): the same dual
  // gate as the backend — reports.generate AND arpsync.view. It opens
  // the one report form (Reports page) with the type in location
  // state; the Reports page reads it once on mount.
  const { isCollapsed, toggleCard, setAllCollapsed } = useCollapsedCards(
    'mosnic.arpSyncCollapsed', ARP_CARD_DEFAULTS)
  const [sources, setSources] = useState<ArpSource[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [syncingId, setSyncingId] = useState<string | null>(null)
  const [syncingAll, setSyncingAll] = useState(false)
  const [resolvingId, setResolvingId] = useState<string | number | null>(null)

  // Retention (1.17.11): the live arp_runs_keep_last value, for the
  // runs-table note and the Data retention card.
  const [keepLast, setKeepLast] = useState<number | null>(null)

  // --- Runs (server-side filters + pagination, brief §5.2) ---
  const [runs, setRuns] = useState<ArpSyncRun[]>([])
  const [runsTotal, setRunsTotal] = useState(0)
  const [runsPage, setRunsPage] = useState(0)
  const [runsError, setRunsError] = useState('')
  const [runSourceFilter, setRunSourceFilter] = useState('')
  const [runStatusFilter, setRunStatusFilter] = useState('')
  const [runFrom, setRunFrom] = useState('')
  const [runTo, setRunTo] = useState('')
  const [tickedRuns, setTickedRuns] = useState<Set<string>>(new Set())

  // --- Entries (server-side filters + pagination, brief §5.1) ---
  const [entries, setEntries] = useState<ArpEntry[]>([])
  const [entriesTotal, setEntriesTotal] = useState(0)
  const [entriesPage, setEntriesPage] = useState(0)
  const [entriesError, setEntriesError] = useState('')
  const [entrySourceFilter, setEntrySourceFilter] = useState('')
  const [entryQInput, setEntryQInput] = useState('')
  const [entryQ, setEntryQ] = useState('')
  const [entryInterface, setEntryInterface] = useState('')
  const [entryConflict, setEntryConflict] = useState('')
  const [entryFrom, setEntryFrom] = useState('')
  const [entryTo, setEntryTo] = useState('')
  // Deep link (brief §5.1): ?device_id= or location state from a
  // device page — the entries list opens filtered to that device.
  const [entryDeviceId, setEntryDeviceId] = useState('')
  const [interfaces, setInterfaces] = useState<string[]>([])
  const [tickedEntries, setTickedEntries] = useState<Set<string>>(new Set())

  // --- Conflicts (source dropdown, brief §5.3) ---
  const [conflicts, setConflicts] = useState<ArpConflict[]>([])
  const [conflictSourceFilter, setConflictSourceFilter] = useState('')

  // --- Purge dialog ---
  const [purgeMode, setPurgeMode] = useState<'entries' | 'runs' | null>(null)

  // Text search is debounced 300 ms (brief §5.1); selects and dates
  // apply immediately.
  useEffect(() => {
    const t = setTimeout(() => setEntryQ(entryQInput), 300)
    return () => clearTimeout(t)
  }, [entryQInput])

  // Deep link, read once on mount.
  useEffect(() => {
    const fromQuery = searchParams.get('device_id') || ''
    const fromState = (location.state as { device_id?: string } | null)?.device_id || ''
    if (fromQuery || fromState) setEntryDeviceId(fromQuery || fromState)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    Promise.all([
      listArpSources().then((d) => setSources(asArray<ArpSource>(d))),
      getArpRetention().then((r) => setKeepLast(r.arp_runs_keep_last)),
      listArpInterfaces().then((d) => setInterfaces(asArray<string>(d))),
    ])
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(load, [])

  const loadRuns = useCallback(() => {
    setRunsError('')
    listArpRunsPage({
      source_id: runSourceFilter || undefined,
      status: runStatusFilter || undefined,
      started_from: dateParam(runFrom, false),
      started_to: dateParam(runTo, true),
      limit: PAGE_SIZE,
      skip: runsPage * PAGE_SIZE,
    })
      .then(({ items, total }) => {
        setRuns(items)
        setRunsTotal(total ?? 0)
      })
      .catch((e) => setRunsError(getErrorMessage(e)))
  }, [runSourceFilter, runStatusFilter, runFrom, runTo, runsPage])

  useEffect(loadRuns, [loadRuns])

  const loadEntries = useCallback(() => {
    setEntriesError('')
    listArpEntries({
      source_id: entrySourceFilter || undefined,
      q: entryQ || undefined,
      device_id: entryDeviceId || undefined,
      interface: entryInterface || undefined,
      conflict_status: entryConflict || undefined,
      date_from: dateParam(entryFrom, false),
      date_to: dateParam(entryTo, true),
      limit: PAGE_SIZE,
      skip: entriesPage * PAGE_SIZE,
    })
      .then(({ items, total }) => {
        setEntries(items)
        setEntriesTotal(total ?? 0)
      })
      .catch((e) => setEntriesError(getErrorMessage(e)))
  }, [entrySourceFilter, entryQ, entryDeviceId, entryInterface, entryConflict, entryFrom, entryTo, entriesPage])

  useEffect(loadEntries, [loadEntries])

  const loadConflicts = useCallback(() => {
    listArpConflicts(conflictSourceFilter || undefined)
      .then((d) => setConflicts(asArray<ArpConflict>(d)))
      .catch((e) => push('error', getErrorMessage(e)))
  }, [conflictSourceFilter, push])

  useEffect(loadConflicts, [loadConflicts])

  // A filter change resets the page to the first one.
  useEffect(() => setRunsPage(0), [runSourceFilter, runStatusFilter, runFrom, runTo])
  useEffect(
    () => setEntriesPage(0),
    [entrySourceFilter, entryQ, entryDeviceId, entryInterface, entryConflict, entryFrom, entryTo],
  )

  async function syncNow(source: ArpSource) {
    setSyncingId(String(source.id))
    try {
      const run = await syncArpSourceNow(source.id)
      setRuns((prev) => [run, ...prev])
      setSources((prev) =>
        prev.map((s) =>
          s.id === source.id
            ? { ...s, last_sync_at: run.started_at ?? s.last_sync_at, last_sync_status: run.status, last_sync_rows: run.rows_seen }
            : s,
        ),
      )
      push('success', `Sync started for ${source.name}`)
      loadRuns()
      loadEntries()
      loadConflicts()
    } catch (e) {
      const msg = getErrorMessage(e)
      // 409 = a sync is already running for this source — say so
      // plainly instead of a bare error.
      push('error', msg.includes('409') || /already running/i.test(msg) ? `A sync is already running for ${source.name}` : msg)
    } finally {
      setSyncingId(null)
    }
  }

  async function syncAll() {
    setSyncingAll(true)
    try {
      const newRuns = await syncAllArpSources()
      setRuns((prev) => [...asArray<ArpSyncRun>(newRuns), ...prev])
      push('success', 'Sync started for all enabled sources')
      loadRuns()
      loadEntries()
      loadConflicts()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setSyncingAll(false)
    }
  }

  async function resolveConflict(conflict: ArpConflict, action: 'accept' | 'keep') {
    setResolvingId(conflict.entry_id)
    try {
      await resolveArpConflict(conflict.entry_id, action)
      setConflicts((prev) => prev.filter((c) => String(c.entry_id) !== String(conflict.entry_id)))
      push(
        'success',
        action === 'accept'
          ? `Accepted the new MAC for ${conflict.ip} — the device now shows ${conflict.new_mac}`
          : `Kept the stored MAC for ${conflict.ip} — ${conflict.new_mac} was discarded`,
      )
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setResolvingId(null)
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="ARP sync" sub="MAC addresses from your router and firewall ARP tables."
          actions={<HelpGuideLink guideId="arp-sync" />}
        />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={load} />

  const runFilterWords = describeRunFilter([
    runSourceFilter ? `source “${sourceName(sources, runSourceFilter)}”` : '',
    runStatusFilter ? `status ${runStatusFilter}` : '',
    runFrom ? `from ${runFrom}` : '',
    runTo ? `to ${runTo}` : '',
  ].filter(Boolean))

  const entryFilterActive =
    entrySourceFilter !== '' || entryQ !== '' || entryInterface !== '' || entryConflict !== '' ||
    entryFrom !== '' || entryTo !== '' || entryDeviceId !== ''
  const entryFilterWords = describeEntryFilter([
    entrySourceFilter ? `source “${sourceName(sources, entrySourceFilter)}”` : '',
    entryQ ? `matching “${entryQ}”` : '',
    entryDeviceId ? 'for one device' : '',
    entryInterface ? `interface ${entryInterface}` : '',
    entryConflict ? `conflict ${entryConflict}` : '',
    entryFrom ? `seen from ${entryFrom}` : '',
    entryTo ? `seen to ${entryTo}` : '',
  ].filter(Boolean))

  const tickedEntryRows = entries.filter((e) => tickedEntries.has(String(e.id)))
  const tickedEntryPending = tickedEntryRows.filter((e) => e.conflict_status === 'pending').length

  const entryFilterForPurge: Record<string, string | undefined> = {
    source_id: entrySourceFilter || undefined,
    q: entryQ || undefined,
    device_id: entryDeviceId || undefined,
    interface: entryInterface || undefined,
    conflict_status: entryConflict || undefined,
    date_from: dateParam(entryFrom, false),
    date_to: dateParam(entryTo, true),
  }

  function clearEntryFilters() {
    setEntrySourceFilter('')
    setEntryQInput('')
    setEntryQ('')
    setEntryInterface('')
    setEntryConflict('')
    setEntryFrom('')
    setEntryTo('')
    setEntryDeviceId('')
  }

  function clearRunFilters() {
    setRunSourceFilter('')
    setRunStatusFilter('')
    setRunFrom('')
    setRunTo('')
  }

  return (
    <div>
      <PageHeader
        title="ARP sync"
        sub="MAC addresses from your router and firewall ARP tables."
        actions={<><HelpGuideLink guideId="arp-sync" />{
          <div className="flex items-center gap-3">
            {canSync && (
              <Button type="button" disabled={syncingAll || sources.length === 0} onClick={syncAll}>
                {syncingAll ? 'Syncing…' : 'Sync all'}
              </Button>
            )}
            {hasPermission('reports.generate') && hasPermission('arpsync.view') && (
              <Button
                type="button"
                variant="secondary"
                onClick={() => navigate('/reports', { state: { report_type: 'arp-inventory' } })}
              >
                Generate report
              </Button>
            )}
            <Badge color="slate">Sources: {sources.filter((s) => s.enabled).length} enabled / {sources.length} total</Badge>
          </div>
        }</>}
      />
      {!canSync && (
        <div className="mb-4 max-w-3xl">
          <PermissionNote permission="arpsync.sync" action="running a sync or resolving a conflict" />
        </div>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Button type="button" variant="secondary"
          onClick={() => setAllCollapsed(false,
            [...Object.keys(ARP_CARD_DEFAULTS),
             ...sources.map((src) => `source:${src.id}`)])}>
          Expand all
        </Button>
        <Button type="button" variant="secondary"
          onClick={() => setAllCollapsed(true,
            [...Object.keys(ARP_CARD_DEFAULTS),
             ...sources.map((src) => `source:${src.id}`)])}>
          Collapse all
        </Button>
        <span className="text-sm text-slate-500 dark:text-slate-400">
          Cards collapse/expand individually and are remembered in this browser.
        </span>
      </div>

      {/* Verification status + the two guarantees, in plain words. */}
      <ArpSectionHeader
        id="verification" title="Verification status"
        summary={<span className="text-sm text-slate-500 dark:text-slate-400">OPNsense live-verified · Cisco stub-verified only</span>}
        collapsed={isCollapsed('verification')}
        onToggle={() => toggleCard('verification')}
      />
      {!isCollapsed('verification') && (
      <Card className="mb-4 p-4">
        <p className="text-sm">
          <strong>Live-verified:</strong> OPNsense — one API call covers every VLAN on this network.
          {' '}
          <strong>Stub-verified only:</strong> every Cisco source (IOS, ASA, Catalyst, NX-OS) — there is no live Cisco
          device on this network, so the Cisco paths were proven against canned outputs, not a real box. Live
          verification is due the day a Cisco box is added.
        </p>
        <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
          ARP sync never creates or deletes devices, and never overwrites a MAC without you accepting the conflict
          below. A device with no MAC after syncs has “no MAC seen yet”, not “has no MAC” — a host that has not spoken
          recently simply ages out of the ARP table.
        </p>
      </Card>
      )}

      <div className="grid gap-4">
        <section aria-label="ARP sources">
          <ArpSectionHeader
            id="sources" title="Sources"
            summary={<span className="text-sm text-slate-500 dark:text-slate-400">
              {sources.filter((src) => src.enabled).length} enabled / {sources.length} total
              {sources.some((src) => src.last_error)
                ? <span className="text-red-600 dark:text-red-400"> · {sources.filter((src) => src.last_error).length} with errors</span>
                : ''}
            </span>}
            collapsed={isCollapsed('sources')}
            onToggle={() => toggleCard('sources')}
          />
          {!isCollapsed('sources') && (<>
          {sources.length === 0 ? (
            <EmptyState
              title="No ARP sources yet"
              sub="Add one in System settings → ARP sources (superadmin only): an OPNsense API key, or a Cisco box over SNMP or SSH."
              action={
                canManage ? (
                  <Link to="/settings" className="font-medium text-teal-600 hover:underline">
                    Open System settings
                  </Link>
                ) : undefined
              }
            />
          ) : (
            <div className="grid gap-3">
              {sources.map((s) => {
                const badge = statusBadge(s.last_sync_status)
                return (
                  <Card key={s.id} className="p-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <CollapseToggle
                        collapsed={isCollapsed(`source:${s.id}`)}
                        label={`source ${s.name}`}
                        onToggle={() => toggleCard(`source:${s.id}`)}
                      />
                      <div className="min-w-0 flex-1">
                        <p className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                          <span>{s.name}</span>
                          <Badge color={s.enabled ? 'green' : 'slate'}>{s.enabled ? 'Enabled' : 'Disabled'}</Badge>
                          <Badge color={badge.color}>{badge.label}</Badge>
                          <span className="font-normal text-slate-500 dark:text-slate-400">
                            {ARP_KIND_LABELS[s.kind] ?? s.kind} · {ARP_METHOD_LABELS[s.method] ?? s.method} · {s.host}
                            {s.port ? `:${s.port}` : ''}
                          </span>
                        </p>
                        {!isCollapsed(`source:${s.id}`) && (<>
                        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                          {s.last_sync_at
                            ? `Last sync ${formatDateTime(s.last_sync_at)}`
                            : 'Never synced'}
                          {s.last_sync_rows != null ? ` · ${s.last_sync_rows} rows seen` : ''}
                          {s.interval_minutes ? ` · every ${s.interval_minutes} min` : ' · every 15 min (default)'}
                        </p>
                        </>)}
                        {s.last_error && (
                          <p className="mt-1 text-sm text-red-600 dark:text-red-400" role="alert">
                            Last error: {s.last_error}
                          </p>
                        )}
                      </div>
                      {canSync && (
                        <Button
                          type="button"
                          variant="secondary"
                          disabled={!s.enabled || syncingId === String(s.id)}
                          onClick={() => void syncNow(s)}
                        >
                          {syncingId === String(s.id) ? 'Syncing…' : 'Sync now'}
                        </Button>
                      )}
                    </div>
                  </Card>
                )
              })}
            </div>
          )}
          </>)}
        </section>

        <section aria-label="Recent sync runs">
          <ArpSectionHeader
            id="runs" title="Recent sync runs"
            summary={<span className="text-sm text-slate-500 dark:text-slate-400">
              {runsTotal} run(s){runsError ? <span className="text-red-600 dark:text-red-400"> · error loading runs</span> : ''}
            </span>}
            collapsed={isCollapsed('runs')}
            onToggle={() => toggleCard('runs')}
          >
            <div className="flex flex-wrap items-center gap-2">
              <select
                className={selectCls}
                value={runSourceFilter}
                onChange={(e) => setRunSourceFilter(e.target.value)}
                aria-label="Filter runs by source"
              >
                <option value="">All sources</option>
                {sources.map((s) => (
                  <option key={s.id} value={String(s.id)}>
                    {s.name}
                  </option>
                ))}
              </select>
              <select
                className={selectCls}
                value={runStatusFilter}
                onChange={(e) => setRunStatusFilter(e.target.value)}
                aria-label="Filter runs by status"
              >
                <option value="">Any status</option>
                <option value="completed">Completed</option>
                <option value="failed">Failed</option>
                <option value="running">Running</option>
              </select>
              <label className="flex items-center gap-1 text-sm text-slate-500 dark:text-slate-400">
                From
                <input type="date" className={selectCls} value={runFrom} onChange={(e) => setRunFrom(e.target.value)} aria-label="Runs started from" />
              </label>
              <label className="flex items-center gap-1 text-sm text-slate-500 dark:text-slate-400">
                To
                <input type="date" className={selectCls} value={runTo} onChange={(e) => setRunTo(e.target.value)} aria-label="Runs started to" />
              </label>
              {(runSourceFilter || runStatusFilter || runFrom || runTo) && (
                <Button type="button" variant="secondary" onClick={clearRunFilters}>
                  Clear filters
                </Button>
              )}
            </div>
          </ArpSectionHeader>
          {!isCollapsed('runs') && (<>
          <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">{runFilterWords}</p>
          {canPurge && tickedRuns.size > 0 && (
            <div className="mb-2">
              <Button type="button" variant="danger" onClick={() => setPurgeMode('runs')}>
                Purge selected ({tickedRuns.size})
              </Button>
            </div>
          )}
          {runsError ? (
            <ErrorBox message={runsError} onRetry={loadRuns} />
          ) : runs.length === 0 ? (
            <EmptyState
              title={runsTotal === 0 && runSourceFilter === '' && runStatusFilter === '' && runFrom === '' && runTo === '' ? 'No sync runs yet' : 'No runs match'}
              sub={runsTotal === 0 && runSourceFilter === '' && runStatusFilter === '' && runFrom === '' && runTo === '' ? 'Runs appear here after a scheduled sync or a manual “Sync now”.' : 'No sync runs match those filters. Try clearing a filter.'}
            />
          ) : (
            <Card className="overflow-x-auto p-0">
              <table className="w-full min-w-[720px] text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700 dark:text-slate-400">
                    {canPurge && <th className="px-4 py-2 font-medium"><span className="sr-only">Select</span></th>}
                    <th className="px-4 py-2 font-medium">Source</th>
                    <th className="px-4 py-2 font-medium">Started</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                    <th className="px-4 py-2 font-medium">Seen</th>
                    <th className="px-4 py-2 font-medium">New MACs</th>
                    <th className="px-4 py-2 font-medium">Updated</th>
                    <th className="px-4 py-2 font-medium">Conflicts</th>
                    <th className="px-4 py-2 font-medium">Skipped</th>
                    <th className="px-4 py-2 font-medium">Error</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((r) => {
                    const badge = statusBadge(r.status)
                    const id = String(r.id)
                    const ticked = tickedRuns.has(id)
                    return (
                      <tr key={r.id} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                        {canPurge && (
                          <td className="px-4 py-2">
                            <input
                              type="checkbox"
                              className="h-4 w-4 accent-teal-600"
                              checked={ticked}
                              disabled={r.status === 'running'}
                              title={r.status === 'running' ? 'A running run cannot be purged' : 'Select this run'}
                              onChange={(e) =>
                                setTickedRuns((prev) => {
                                  const next = new Set(prev)
                                  if (e.target.checked) next.add(id)
                                  else next.delete(id)
                                  return next
                                })
                              }
                            />
                          </td>
                        )}
                        <td className="px-4 py-2 font-medium">{r.source_name ?? sourceName(sources, r.source_id)}</td>
                        <td className="px-4 py-2 text-slate-500 dark:text-slate-400">{formatDateTime(r.started_at)}</td>
                        <td className="px-4 py-2">
                          <Badge color={badge.color}>{badge.label}</Badge>
                        </td>
                        <td className="px-4 py-2">{r.rows_seen}</td>
                        <td className="px-4 py-2">{r.rows_new_mac}</td>
                        <td className="px-4 py-2">{r.rows_updated}</td>
                        <td className="px-4 py-2">{r.rows_conflicted}</td>
                        <td className="px-4 py-2">{r.rows_skipped}</td>
                        <td className="max-w-56 px-4 py-2 text-red-600 dark:text-red-400">{r.error || '—'}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </Card>
          )}
          {runs.length > 0 && (
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-sm text-slate-500 dark:text-slate-400">
              <span>
                Showing {runsPage * PAGE_SIZE + 1}–{runsPage * PAGE_SIZE + runs.length} of {runsTotal} runs
              </span>
              <span className="flex gap-2">
                <Button type="button" variant="secondary" disabled={runsPage === 0} onClick={() => setRunsPage((p) => Math.max(0, p - 1))}>
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  disabled={(runsPage + 1) * PAGE_SIZE >= runsTotal}
                  onClick={() => setRunsPage((p) => p + 1)}
                >
                  Next
                </Button>
              </span>
            </div>
          )}
          {keepLast !== null && (
            <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
              {keepLast === 0
                ? 'Run history is kept without limit (System settings → Data retention).'
                : `Run history keeps the last ${keepLast} runs per source (System settings → Data retention).`}
            </p>
          )}
          </>)}
        </section>

        <section aria-label="ARP entries">
          <ArpSectionHeader
            id="entries" title="Entries"
            summary={<span className="text-sm text-slate-500 dark:text-slate-400">
              {entriesTotal} entr{entriesTotal === 1 ? 'y' : 'ies'}{entriesError ? <span className="text-red-600 dark:text-red-400"> · error loading entries</span> : ''}
            </span>}
            collapsed={isCollapsed('entries')}
            onToggle={() => toggleCard('entries')}
          >
            <div className="flex flex-wrap items-center gap-2">
              <input
                className={selectCls}
                type="search"
                placeholder="Search IP, hostname or MAC…"
                value={entryQInput}
                onChange={(e) => setEntryQInput(e.target.value)}
                aria-label="Search entries"
              />
              <select
                className={selectCls}
                value={entrySourceFilter}
                onChange={(e) => setEntrySourceFilter(e.target.value)}
                aria-label="Filter entries by source"
              >
                <option value="">All sources</option>
                {sources.map((s) => (
                  <option key={s.id} value={String(s.id)}>
                    {s.name}
                  </option>
                ))}
              </select>
              <select
                className={selectCls}
                value={entryInterface}
                onChange={(e) => setEntryInterface(e.target.value)}
                aria-label="Filter entries by interface"
              >
                <option value="">Any interface</option>
                {interfaces.map((i) => (
                  <option key={i} value={i}>
                    {i}
                  </option>
                ))}
              </select>
              <select
                className={selectCls}
                value={entryConflict}
                onChange={(e) => setEntryConflict(e.target.value)}
                aria-label="Filter entries by conflict status"
              >
                <option value="">Any conflict</option>
                <option value="pending">Conflict pending</option>
                <option value="accepted">Conflict accepted</option>
                <option value="kept">Conflict kept</option>
                <option value="none">No conflict</option>
              </select>
              <label className="flex items-center gap-1 text-sm text-slate-500 dark:text-slate-400">
                From
                <input type="date" className={selectCls} value={entryFrom} onChange={(e) => setEntryFrom(e.target.value)} aria-label="Entries last seen from" />
              </label>
              <label className="flex items-center gap-1 text-sm text-slate-500 dark:text-slate-400">
                To
                <input type="date" className={selectCls} value={entryTo} onChange={(e) => setEntryTo(e.target.value)} aria-label="Entries last seen to" />
              </label>
              {entryFilterActive && (
                <Button type="button" variant="secondary" onClick={clearEntryFilters}>
                  Clear filters
                </Button>
              )}
            </div>
          </ArpSectionHeader>
          {!isCollapsed('entries') && (<>
          <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">{entryFilterWords}</p>
          {canPurge && tickedEntries.size > 0 && (
            <div className="mb-2">
              <Button type="button" variant="danger" onClick={() => setPurgeMode('entries')}>
                Purge selected ({tickedEntries.size})
              </Button>
            </div>
          )}
          {entriesError ? (
            <ErrorBox message={entriesError} onRetry={loadEntries} />
          ) : entries.length === 0 ? (
            <EmptyState
              title={
                !entryFilterActive
                  ? 'No ARP entries yet'
                  : entrySourceFilter !== '' && entryQ === '' && entryInterface === '' && entryConflict === '' && entryFrom === '' && entryTo === '' && entryDeviceId === ''
                    ? 'No entries from this source'
                    : 'No entries match'
              }
              sub={
                !entryFilterActive
                  ? 'Entries appear here after a sync brings in a device — nothing has been seen yet, or the source has not synced.'
                  : entrySourceFilter !== '' && entryQ === '' && entryInterface === '' && entryConflict === '' && entryFrom === '' && entryTo === '' && entryDeviceId === ''
                    ? 'This source has not reported any devices yet — try “Sync now”, or check a different source.'
                    : 'No entries match those filters. Try clearing a filter — or check a different source.'
              }
            />
          ) : (
            <Card className="overflow-x-auto p-0">
              <table className="w-full min-w-[880px] text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700 dark:text-slate-400">
                    {canPurge && <th className="px-4 py-2 font-medium"><span className="sr-only">Select</span></th>}
                    <th className="px-4 py-2 font-medium">IP</th>
                    <th className="px-4 py-2 font-medium">MAC</th>
                    <th className="px-4 py-2 font-medium">Vendor</th>
                    <th className="px-4 py-2 font-medium">Source</th>
                    <th className="px-4 py-2 font-medium">Interface</th>
                    <th className="px-4 py-2 font-medium">Hostname</th>
                    <th className="px-4 py-2 font-medium">First seen</th>
                    <th className="px-4 py-2 font-medium">Last seen</th>
                    <th className="px-4 py-2 font-medium">Conflict</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map((e) => {
                    const badge = conflictBadge(e.conflict_status)
                    const id = String(e.id)
                    const ticked = tickedEntries.has(id)
                    return (
                      <tr key={e.id} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                        {canPurge && (
                          <td className="px-4 py-2">
                            <input
                              type="checkbox"
                              className="h-4 w-4 accent-teal-600"
                              checked={ticked}
                              onChange={(ev) =>
                                setTickedEntries((prev) => {
                                  const next = new Set(prev)
                                  if (ev.target.checked) next.add(id)
                                  else next.delete(id)
                                  return next
                                })
                              }
                            />
                          </td>
                        )}
                        <td className="px-4 py-2 font-medium">
                          {e.device_id ? (
                            <Link to={`/devices/${e.device_id}`} className="font-mono text-teal-700 hover:underline dark:text-teal-300">
                              {e.ip}
                            </Link>
                          ) : (
                            <span className="font-mono">{e.ip}</span>
                          )}
                        </td>
                        <td className="px-4 py-2 font-mono">{e.mac}</td>
                        <td className="px-4 py-2">{e.vendor}</td>
                        <td className="px-4 py-2">{sourceName(sources, e.source_id)}</td>
                        <td className="px-4 py-2">{e.interface || '—'}</td>
                        <td className="px-4 py-2">{e.hostname || '—'}</td>
                        <td className="px-4 py-2 text-slate-500 dark:text-slate-400">{formatDateTime(e.first_seen_at)}</td>
                        <td className="px-4 py-2 text-slate-500 dark:text-slate-400">{formatDateTime(e.last_seen_at)}</td>
                        <td className="px-4 py-2">
                          {badge ? <Badge color={badge.color}>{badge.label}</Badge> : '—'}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </Card>
          )}
          {entries.length > 0 && (
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-sm text-slate-500 dark:text-slate-400">
              <span>
                Showing {entriesPage * PAGE_SIZE + 1}–{entriesPage * PAGE_SIZE + entries.length} of {entriesTotal} entries
              </span>
              <span className="flex gap-2">
                <Button type="button" variant="secondary" disabled={entriesPage === 0} onClick={() => setEntriesPage((p) => Math.max(0, p - 1))}>
                  Previous
                </Button>
                <Button
                  type="button"
                  variant="secondary"
                  disabled={(entriesPage + 1) * PAGE_SIZE >= entriesTotal}
                  onClick={() => setEntriesPage((p) => p + 1)}
                >
                  Next
                </Button>
              </span>
            </div>
          )}
          </>)}
        </section>

        <section aria-label="MAC conflicts to review">
          <ArpSectionHeader
            id="conflicts"
            title={`Conflicts to review${conflicts.length > 0 ? ` (${conflicts.length})` : ''}`}
            summary={conflicts.length > 0
              ? <Badge color="amber">{conflicts.length} pending</Badge>
              : <span className="text-sm text-slate-500 dark:text-slate-400">none pending</span>}
            collapsed={isCollapsed('conflicts')}
            onToggle={() => toggleCard('conflicts')}
          >
            <select
              className={selectCls}
              value={conflictSourceFilter}
              onChange={(e) => setConflictSourceFilter(e.target.value)}
              aria-label="Filter conflicts by source"
            >
              <option value="">All sources</option>
              {sources.map((s) => (
                <option key={s.id} value={String(s.id)}>
                  {s.name}
                </option>
              ))}
            </select>
          </ArpSectionHeader>
          {!isCollapsed('conflicts') && (<>
          <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
            A source reported a different MAC for an IP that already has one. The stored MAC stays until you decide —
            a change can mean the IP was reassigned, a device was replaced, or something is pretending to be it.
            Nothing is applied until you press Accept or Keep.
          </p>
          {conflicts.length === 0 ? (
            <EmptyState title="No conflicts" sub="When a source disagrees with a stored MAC, it appears here for you to decide." />
          ) : (
            <ul className="space-y-2">
              {conflicts.map((c) => (
                <li
                  key={String(c.entry_id)}
                  className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm dark:border-amber-800 dark:bg-amber-900/20"
                >
                  <Link to={`/devices/${c.device_id}`} className="font-mono font-medium text-teal-700 hover:underline dark:text-teal-300">
                    {c.ip}
                  </Link>
                  <span>
                    Stored: <strong className="font-mono">{c.stored_mac}</strong>
                    {c.stored_mac_origin ? <span className="text-slate-500 dark:text-slate-400"> ({c.stored_mac_origin})</span> : null}
                  </span>
                  <span>
                    New: <strong className="font-mono">{c.new_mac}</strong>
                    <span className="text-slate-500 dark:text-slate-400"> from {c.source_name}</span>
                  </span>
                  <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-800 dark:bg-amber-900 dark:text-amber-200">
                    Conflicts with stored MAC
                  </span>
                  {c.first_seen && (
                    <span className="text-slate-500 dark:text-slate-400">First seen {formatDateTime(c.first_seen)}</span>
                  )}
                  {canSync && (
                    <span className="ml-auto flex gap-2">
                      <Button
                        type="button"
                        disabled={resolvingId === c.entry_id}
                        onClick={() => void resolveConflict(c, 'accept')}
                      >
                        {resolvingId === c.entry_id ? 'Saving…' : 'Accept new MAC'}
                      </Button>
                      <Button
                        type="button"
                        variant="secondary"
                        disabled={resolvingId === c.entry_id}
                        onClick={() => void resolveConflict(c, 'keep')}
                      >
                        Keep stored MAC
                      </Button>
                    </span>
                  )}
                </li>
              ))}
            </ul>
          )}
          </>)}
        </section>

        {canPurge && (
          <section aria-label="Data retention">
            <ArpSectionHeader
              id="retention" title="Data retention"
              summary={<span className="text-sm text-slate-500 dark:text-slate-400">
                {keepLast === null ? 'retention in System settings'
                  : keepLast === 0 ? 'run history kept without limit'
                  : `keeps last ${keepLast} runs per source`}
              </span>}
              collapsed={isCollapsed('retention')}
              onToggle={() => toggleCard('retention')}
            />
            {!isCollapsed('retention') && (
            <Card className="p-4">
              <p className="text-sm">
                {keepLast === null
                  ? 'Run history retention is set in System settings → Data retention.'
                  : keepLast === 0
                    ? 'Run history is kept without limit (System settings → Data retention).'
                    : `Run history keeps the last ${keepLast} runs per source (System settings → Data retention).`}
                {' '}
                <Link to="/settings" className="font-medium text-teal-600 hover:underline">
                  Change it in System settings
                </Link>
              </p>
              <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
                Purging permanently deletes ARP entries or sync runs in the scope you pick. A purge with no scope is
                refused, pending conflicts and running runs are always kept, and every purge is written to the audit
                log. Entries are live state — nothing removes them automatically.
              </p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button type="button" variant="danger" onClick={() => setPurgeMode('entries')}>
                  Purge entries…
                </Button>
                <Button type="button" variant="danger" onClick={() => setPurgeMode('runs')}>
                  Purge runs…
                </Button>
              </div>
            </Card>
            )}
          </section>
        )}
      </div>
      <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
        Sources are added and edited in{' '}
        <Link to="/settings" className="font-medium text-teal-600 hover:underline">
          System settings → ARP sources
        </Link>{' '}
        (superadmin only). Deleting a source never removes the MACs it already gave devices — they are inventory now,
        not the source&apos;s property.
      </p>
      {purgeMode && (
        <ArpPurgeModal
          mode={purgeMode}
          sources={sources}
          tickedEntryIds={[...tickedEntries]}
          tickedEntryPending={tickedEntryPending}
          tickedRunIds={[...tickedRuns]}
          entryFilter={entryFilterForPurge}
          runFilter={{
            source_id: runSourceFilter || undefined,
            started_from: dateParam(runFrom, false),
            started_to: dateParam(runTo, true),
          }}
          onClose={() => setPurgeMode(null)}
          onDone={() => {
            setTickedEntries(new Set())
            setTickedRuns(new Set())
            loadRuns()
            loadEntries()
            loadConflicts()
          }}
        />
      )}
    </div>
  )
}

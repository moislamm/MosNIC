import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, asArray, buildQuery, getErrorMessage } from '../api/client'
import { BULK_MAX, bulkDeleteByIds, fetchAllMatching, skippedCount } from '../api/bulk'
import type { AppUser, AssetClass, Scan, TagInfo } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, formatDateTime, formatDuration, statusColor, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import DateRangePicker from '../components/DateRangePicker'
import { LifecycleBar } from '../components/LifecycleBar'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

const PAGE_SIZE = 25
/** Server-side search + pagination: GET /scans?search=&status=&skip=&limit=.
 *  One extra row is fetched to detect a next page (the list endpoint has
 *  no total in its body; X-Total-Count is not exposed by the api client). */
const FETCH_LIMIT = PAGE_SIZE + 1

function targetsText(s: Scan): string {
  return Array.isArray(s.targets) ? s.targets.join(', ') : String(s.targets ?? '')
}

export default function ScanHistory() {
  const [scans, setScans] = useState<Scan[]>([])
  const [status, setStatus] = useState('')
  // 1.17.0 global search: /history?search=<q> (from a search result
  // or a "Show all" link) lands with the list pre-filtered.
  const [searchParams] = useSearchParams()
  const [search, setSearch] = useState(searchParams.get('search') || '')
  // A10: scans whose targets include a device in this class / tag.
  const [assetClass, setAssetClass] = useState('')
  const [tagFilter, setTagFilter] = useState('')
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  // 1.21.0 per-user visibility: superadmins can narrow the list to
  // one owner's scans ('' = all owners, 'mine' = my own scans).
  const [ownerFilter, setOwnerFilter] = useState('')
  // 1.22.0: date filter on Scan.created_at ("Scans started in this
  // range") — page state, not URL.
  const [dateFrom, setDateFrom] = useState<string | undefined>(undefined)
  const [dateTo, setDateTo] = useState<string | undefined>(undefined)
  const [ownerUsers, setOwnerUsers] = useState<AppUser[]>([])
  const [page, setPage] = useState(1)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const { push } = useToast()
  const { hasPermission, roleName } = usePermissions()
  const canCreateScan = hasPermission('scans.create')
  const canRestart = hasPermission('scans.restart')
  const canArchive = hasPermission('scans.archive')
  const canDelete = hasPermission('scans.delete')
  const canPurge = hasPermission('scans.purge')
  // Bulk delete is superadmin-only (Round 2, workstream A1) — a senior
  // holds scans.delete for per-row deletes but may not bulk-delete.
  const isSuperadmin = roleName === 'superadmin'
  // Selection checkboxes and the bulk bar only make sense when the user
  // can archive or delete.
  const canManage = canArchive || canDelete

  const [hasNext, setHasNext] = useState(false)
  // Active / Archived tab. `archived=true` lists archived rows only;
  // the default (no param) lists active rows only.
  const [tab, setTab] = useState<'active' | 'archived'>('active')
  const [counts, setCounts] = useState<{ active: number | null; archived: number | null }>({ active: null, archived: null })
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [deleting, setDeleting] = useState<Scan | null>(null)
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)
  // "Select all N matching" (Round 2, workstream A1): true when the
  // selection is every scan matching the current filters, fetched
  // across pages. A ref mirror lets the page-change effect keep a
  // matching selection while still clearing a page-scoped one.
  const [allMatchingSelected, setAllMatchingSelected] = useState(false)
  const [selectAllBusy, setSelectAllBusy] = useState(false)
  const allMatchingRef = useRef(false)
  useEffect(() => {
    allMatchingRef.current = allMatchingSelected
  }, [allMatchingSelected])
  // Purge (admin only): age in days + optional status; purging with no
  // filters at all deletes every scan and needs a typed PURGE confirm.
  const [purgeAge, setPurgeAge] = useState('')
  const [purgeStatus, setPurgeStatus] = useState('')
  const [purgeArchivedOnly, setPurgeArchivedOnly] = useState(false)
  const [purgeOpen, setPurgeOpen] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    api
      .get(`/scans${buildQuery({ search: search.trim() || undefined, status: status || undefined, asset_class: assetClass || undefined, tag: tagFilter || undefined, owner: ownerFilter || undefined, archived: tab === 'archived' ? true : undefined, from: dateFrom || undefined, to: dateTo || undefined, skip: (page - 1) * PAGE_SIZE, limit: FETCH_LIMIT })}`)
      .then((d) => {
        const rows = asArray<Scan>(d)
        setHasNext(rows.length > PAGE_SIZE)
        setScans(rows.slice(0, PAGE_SIZE))
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    // Tab counts (X-Total-Count via a 1-row fetch; null when the backend
    // does not send the header — the tabs then show without counts).
    for (const archived of [false, true]) {
      api
        .getPage<Scan>(`/scans${buildQuery({ search: search.trim() || undefined, status: status || undefined, asset_class: assetClass || undefined, tag: tagFilter || undefined, owner: ownerFilter || undefined, archived: archived ? true : undefined, from: dateFrom || undefined, to: dateTo || undefined, limit: 1 })}`)
        .then(({ total }) => setCounts((prev) => ({ ...prev, [archived ? 'archived' : 'active']: total })))
        .catch(() => undefined)
    }
  }, [status, search, page, tab, assetClass, tagFilter, ownerFilter, dateFrom, dateTo])

  useEffect(() => {
    load()
  }, [load])

  // A10 option lists for the class/tag filters.
  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
  }, [])

  // 1.21.0: the owner filter's user list (superadmins only — the
  // backend only honours `owner` for superadmins).
  useEffect(() => {
    if (roleName === 'superadmin') {
      api.get('/users?limit=500').then((d) => setOwnerUsers(asArray<AppUser>(d))).catch(() => undefined)
    }
  }, [roleName])

  // Reset to page 1 whenever the filter changes.
  useEffect(() => {
    setPage(1)
  }, [status, search, assetClass, tagFilter, ownerFilter, dateFrom, dateTo])

  // A new filter/tab invalidates the selection (the rows it referred
  // to may no longer match). A page change clears a page-scoped
  // selection but NOT a select-all-matching one (it spans pages).
  useEffect(() => {
    setSelectedIds(new Set())
    setAllMatchingSelected(false)
  }, [status, search, tab, assetClass, tagFilter, ownerFilter, dateFrom, dateTo])

  useEffect(() => {
    if (!allMatchingRef.current) setSelectedIds(new Set())
  }, [page])

  const pageRows = scans

  async function restart(id: string | number) {
    try {
      await api.post(`/scans/${id}/restart`)
      push('success', 'Scan restarted')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  /** Running/pending scans cannot be deleted — cancel first (server guard). */
  function isDeletable(s: Scan): boolean {
    const st = (s.status || '').toLowerCase()
    return st !== 'running' && st !== 'pending'
  }

  async function archiveOne(s: Scan) {
    try {
      if (tab === 'archived') {
        await api.restoreScan(s.id)
        push('success', `Scan #${String(s.id).slice(0, 8)} restored`)
      } else {
        await api.archiveScan(s.id)
        push('success', 'Scan archived')
      }
      setSelectedIds((prev) => {
        const next = new Set(prev)
        next.delete(String(s.id))
        return next
      })
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function removeOne() {
    if (!deleting) return
    try {
      await api.deleteScan(deleting.id)
      push('success', 'Scan deleted')
      setDeleting(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  function toggleSelect(id: string) {
    setAllMatchingSelected(false)
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function toggleSelectPage() {
    setAllMatchingSelected(false)
    setSelectedIds((prev) => {
      const pageIds = pageRows.map((s) => String(s.id))
      const allSelected = pageIds.length > 0 && pageIds.every((id) => prev.has(id))
      if (allSelected) {
        const next = new Set(prev)
        pageIds.forEach((id) => next.delete(id))
        return next
      }
      return new Set([...prev, ...pageIds])
    })
  }

  /** Select every scan matching the current filters, across pages
   *  (up to BULK_MAX — more than that, the user refines the filters
   *  instead of acting on a partial set). */
  async function selectAllMatching() {
    if (selectAllBusy) return
    setSelectAllBusy(true)
    try {
      const { items, total, truncated } = await fetchAllMatching<Scan>('/scans', {
        search: search.trim() || undefined,
        status: status || undefined,
        archived: tab === 'archived' ? true : undefined,
      })
      if (truncated || total > BULK_MAX) {
        push('error', `${total} scans match the current filters — refine the filters; bulk actions cover at most ${BULK_MAX} at a time`)
        return
      }
      if (items.length === 0) {
        push('error', 'No scans match the current filters')
        return
      }
      setSelectedIds(new Set(items.map((s) => String(s.id))))
      setAllMatchingSelected(true)
      push('success', `Selected all ${items.length} matching scan${items.length === 1 ? '' : 's'}`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setSelectAllBusy(false)
    }
  }

  async function bulkArchive() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      // No bulk-restore endpoint exists in the contract, so the bulk bar
      // only offers Archive on the Active tab; archived rows are
      // restored one at a time from their row button.
      const res = await api.bulkArchiveScans(ids)
      const done = res.archived ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Archived ${done} scan${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setAllMatchingSelected(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  async function bulkDelete() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      // Sends confirmation="DELETE" with the call (server-side gate);
      // the dialog already made the user type DELETE.
      const res = await bulkDeleteByIds('scans', ids)
      const done = res.deleted ?? ids.length
      const skipped = skippedCount(res)
      push('success', `Deleted ${done} scan${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped — running scans must be cancelled first)` : ''}`)
      setSelectedIds(new Set())
      setAllMatchingSelected(false)
      setBulkDeleting(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  /** Purge description in words (the dialog states exactly what goes). */
  function purgeDescription(): string {
    const age = purgeAge.trim() ? Number(purgeAge) : null
    const what = age !== null && Number.isFinite(age) ? `scans older than ${age} days` : 'ALL scans'
    const statusPart = purgeStatus ? ` with status “${purgeStatus}”` : ''
    const archivedPart = purgeArchivedOnly ? ' (archived only)' : ''
    return `Deletes ${what}${statusPart}${archivedPart}. This is permanent and cannot be undone.`
  }

  /** Purging everything (no filters) needs a typed PURGE confirmation. */
  function purgeNeedsTyping(): boolean {
    return !purgeAge.trim() && !purgeStatus && !purgeArchivedOnly
  }

  async function runPurge() {
    const age = purgeAge.trim() ? Number(purgeAge) : undefined
    if (age !== undefined && (!Number.isFinite(age) || age < 0)) {
      push('error', 'Age must be a number of days (0 or more)')
      return
    }
    try {
      const res = await api.purgeScans({
        older_than_days: age,
        status: purgeStatus || undefined,
        archived_only: purgeArchivedOnly || undefined,
      })
      push('success', `Purged ${res.deleted} scan${res.deleted === 1 ? '' : 's'}`)
      setPurgeOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  const pageIds = pageRows.map((s) => String(s.id))
  const allPageSelected = pageIds.length > 0 && pageIds.every((id) => selectedIds.has(id))
  const tabLabel = (t: 'active' | 'archived', label: string) => {
    const n = counts[t]
    return n === null ? label : `${label} (${n})`
  }

  return (
    <div>
      <PageHeader
        title="Scan History"
        sub="All scans, past and present"
        actions={<><HelpGuideLink guideId="scan-history" />{
          canCreateScan ? (
            <Link to="/scans/new">
              <Button>New Scan</Button>
            </Link>
          ) : undefined
        }</>}
      />
      {(!canRestart || !canArchive || !canDelete || !canPurge) && (
        <div className="mb-4 space-y-1">
          {!canRestart && <PermissionNote permission="scans.restart" action="restarting scans" />}
          {!canArchive && <PermissionNote permission="scans.archive" action="archiving scans" />}
          {!canDelete && <PermissionNote permission="scans.delete" action="deleting scans" />}
          {!canPurge && <PermissionNote permission="scans.purge" action="purging scans" />}
        </div>
      )}
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="flex rounded-lg border border-slate-300 dark:border-slate-600" role="tablist" aria-label="Active or archived scans">
          {(['active', 'archived'] as const).map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              aria-selected={tab === t}
              onClick={() => {
                setTab(t)
                setPage(1)
              }}
              className={`px-3 py-2 text-sm font-medium ${tab === t ? 'bg-teal-600 text-white' : 'bg-white text-slate-700 hover:bg-slate-100 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'} ${t === 'active' ? 'rounded-l-lg' : 'rounded-r-lg'}`}
            >
              {tabLabel(t, t === 'active' ? 'Active' : 'Archived')}
            </button>
          ))}
        </div>
        <input
          aria-label="Search scans"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          placeholder="Search targets, name or ID…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select aria-label="Filter by status" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All statuses</option>
          <option value="completed">Completed</option>
          <option value="running">Running</option>
          <option value="failed">Failed</option>
          <option value="cancelled">Cancelled</option>
        </select>
        {/* A10: scans whose targets include a device in this class / tag. */}
        <select aria-label="Filter by asset class" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={assetClass} onChange={(e) => setAssetClass(e.target.value)}>
          <option value="">All asset classes</option>
          {assetClasses.map((c) => (
            <option key={c.id} value={c.name}>{c.name}</option>
          ))}
        </select>
        <select aria-label="Filter by tag" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={tagFilter} onChange={(e) => setTagFilter(e.target.value)}>
          <option value="">All tags</option>
          {allTags.map((t) => (
            <option key={t.id} value={t.name}>{t.name} ({t.device_count})</option>
          ))}
        </select>
        {/* 1.21.0: superadmins can narrow to one owner's scans. */}
        {isSuperadmin && (
          <select aria-label="Filter by owner" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={ownerFilter} onChange={(e) => setOwnerFilter(e.target.value)}>
            <option value="">All owners</option>
            <option value="mine">Mine</option>
            {ownerUsers.map((u) => (
              <option key={String(u.id)} value={String(u.id)}>{u.username}</option>
            ))}
          </select>
        )}
        {/* 1.22.0: date filter — scans started in this range. */}
        <DateRangePicker
          label="Scans started in this range"
          from={dateFrom ?? null}
          to={dateTo ?? null}
          onChange={({ from: f, to: t }) => { setDateFrom(f); setDateTo(t) }}
        />
        <Button variant="secondary" onClick={load}>Refresh</Button>
      </div>
      {canPurge && (
        <div className="mb-4 flex flex-wrap items-end gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-sm font-semibold">Purge scans</span>
          <label className="text-sm">
            <span className="mr-2 text-slate-500">Older than</span>
            <input
              type="number"
              min={0}
              aria-label="Purge scans older than N days"
              className="w-20 rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={purgeAge}
              onChange={(e) => setPurgeAge(e.target.value)}
              placeholder="days"
            />
            <span className="ml-2 text-slate-500">days</span>
          </label>
          <select aria-label="Purge scans with status" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={purgeStatus} onChange={(e) => setPurgeStatus(e.target.value)}>
            <option value="">Any status</option>
            <option value="completed">Completed</option>
            <option value="failed">Failed</option>
            <option value="cancelled">Cancelled</option>
          </select>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={purgeArchivedOnly} onChange={(e) => setPurgeArchivedOnly(e.target.checked)} />
            Archived only
          </label>
          <Button variant="danger" onClick={() => setPurgeOpen(true)}>
            Purge scans
          </Button>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Permanently deletes matching scans, their findings, report files and history. With no filters it purges every scan.
          </span>
        </div>
      )}
      {canManage && (
        <LifecycleBar
          count={selectedIds.size}
          onArchive={canArchive && tab === 'active' ? bulkArchive : undefined}
          archiveLabel="Archive"
          onDelete={isSuperadmin && canDelete ? () => setBulkDeleting(true) : undefined}
          onClear={() => {
            setSelectedIds(new Set())
            setAllMatchingSelected(false)
          }}
          busy={bulkBusy}
          matchingTotal={counts[tab]}
          allMatchingSelected={allMatchingSelected}
          onSelectAllMatching={selectAllMatching}
          selectAllBusy={selectAllBusy}
          matchingNoun="scans"
        />
      )}
      {canDelete && !isSuperadmin && (
        <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
          Bulk delete is superadmin-only — you can still delete scans one at a time. Ask a superadmin to delete many at once.
        </p>
      )}
      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : pageRows.length === 0 ? (
        <Card>
          <EmptyState title={tab === 'archived' ? 'No archived scans' : 'No scans found'} sub={tab === 'archived' ? 'Archived scans will appear here.' : search ? `No scans match “${search}”.` : 'Try a different filter, or start your first scan.'} />
        </Card>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  {canManage && (
                    <th className="px-4 py-3">
                      <input type="checkbox" aria-label="Select all scans on this page" checked={allPageSelected} onChange={toggleSelectPage} />
                    </th>
                  )}
                  <th className="px-4 py-3">Scan</th>
                  <th className="px-4 py-3">Targets</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Hosts</th>
                  <th className="px-4 py-3">Ports</th>
                  <th className="px-4 py-3">Elapsed</th>
                  <th className="px-4 py-3">Started</th>
                  <th className="px-4 py-3">Owner</th>
                  <th className="px-4 py-3">Actions</th>
                </tr>
              </thead>
              <tbody>
                {pageRows.map((s) => (
                  <tr key={String(s.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                    {canManage && (
                      <td className="px-4 py-3">
                        <input type="checkbox" aria-label={`Select scan ${String(s.id).slice(0, 8)}`} checked={selectedIds.has(String(s.id))} onChange={() => toggleSelect(String(s.id))} />
                      </td>
                    )}
                    <td className="px-4 py-3 font-medium">
                      <Link to={`/scans/${s.id}`} className="hover:text-teal-600">{s.name || `#${s.id}`}</Link>
                    </td>
                    <td className="px-4 py-3 font-mono text-xs">{targetsText(s)}</td>
                    <td className="px-4 py-3"><Badge color={statusColor(s.status)}>{s.status}</Badge></td>
                    <td className="px-4 py-3 tabular-nums">{s.hosts_discovered ?? '—'}</td>
                    <td className="px-4 py-3 tabular-nums">{s.ports_found ?? '—'}</td>
                    <td className="px-4 py-3">{formatDuration(s.elapsed_seconds)}</td>
                    <td className="px-4 py-3 text-xs text-slate-500">{formatDateTime(s.started_at || s.created_at)}</td>
                    <td className="px-4 py-3 text-xs">{s.owner_username ?? '—'}</td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {canRestart && (
                          <Button variant="secondary" onClick={() => restart(s.id)}>
                            Restart
                          </Button>
                        )}
                        {canArchive && (
                          <Button variant="secondary" onClick={() => archiveOne(s)}>
                            {tab === 'archived' ? 'Restore' : 'Archive'}
                          </Button>
                        )}
                        {canDelete && (
                          <Button
                            variant="danger"
                            onClick={() => setDeleting(s)}
                            disabled={!isDeletable(s)}
                            title={isDeletable(s) ? undefined : 'Cancel the scan first — running or pending scans cannot be deleted'}
                          >
                            Delete
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="flex items-center justify-between px-4 py-3 text-sm">
            <span className="text-slate-500">Page {page}{hasNext ? '' : ' (last)'}</span>
            <div className="flex gap-2">
              <Button variant="secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
              <Button variant="secondary" disabled={!hasNext} onClick={() => setPage(page + 1)}>Next</Button>
            </div>
          </div>
        </Card>
      )}
      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={removeOne}
        title="Delete scan?"
        message={`Delete scan #${String(deleting?.id ?? '').slice(0, 8)} (${deleting ? targetsText(deleting) : ''})? This also deletes its findings, report files and history. This is permanent.`}
      />
      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDelete}
        title="Delete scans?"
        message={
          allMatchingSelected
            ? `Delete all ${selectedIds.size} scans matching the current filters? This also deletes their findings, report files and history. Running or pending scans are skipped — cancel them first. This is permanent.`
            : `Delete ${selectedIds.size} selected scan${selectedIds.size === 1 ? '' : 's'}? This also deletes their findings, report files and history. Running or pending scans are skipped — cancel them first. This is permanent.`
        }
        requireType="DELETE"
        requireTypeHint={`Type DELETE to permanently delete ${selectedIds.size} scan${selectedIds.size === 1 ? '' : 's'}.`}
      />
      <ConfirmDialog
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        onConfirm={runPurge}
        title="Purge scans?"
        message={purgeDescription()}
        confirmLabel="Purge"
        requireType={purgeNeedsTyping() ? 'PURGE' : undefined}
        requireTypeHint="Purging with no filters deletes every scan. Type PURGE to confirm."
      />
    </div>
  )
}

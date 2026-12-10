import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, asArray, buildQuery, getErrorMessage, saveBlob } from '../api/client'
import { BULK_MAX, bulkDeleteByIds, fetchAllMatching, skippedCount } from '../api/bulk'
import type { AssetClass, Finding, FindingsSummary, TagInfo } from '../api/types'
import { SEVERITY_ORDER } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Modal, Pagination, Skeleton, formatDateTime, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import DateRangePicker from '../components/DateRangePicker'
import { LifecycleBar } from '../components/LifecycleBar'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { FindingDetail, FindingsByHostCards, FindingsBySourceCards, FindingsCveCard, FindingsSummaryCards, SeverityBadge, SourceBadge, findingSource } from '../components/Findings'
import { FINDING_SOURCES, SOURCE_LABELS } from '../api/types'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

const PAGE_SIZE = 25

type SortKey = 'severity' | 'newest' | 'name' | 'host'
const SORT_OPTIONS: { value: SortKey; label: string }[] = [
  { value: 'severity', label: 'Severity (worst first)' },
  { value: 'newest', label: 'Newest first' },
  { value: 'name', label: 'Name (A–Z)' },
  { value: 'host', label: 'Host (A–Z)' },
]

/** The CVE id in a finding's reference (e.g. "CVE-2024-1234"),
 *  or null — the Patch page is searched by CVE id, so only a real
 *  CVE id ever gets a "Patch status" link. */
function findingReferenceCve(f: Finding): string | null {
  const m = /CVE-\d{4}-\d{4,}/i.exec(f.reference || '')
  return m ? m[0].toUpperCase() : null
}

/** "Patch status" link for a finding row whose reference carries
 *  a CVE id — opens the Patch page pre-searched for that CVE. */
function PatchStatusLink({ finding }: { finding: Finding }) {
  const cve = findingReferenceCve(finding)
  if (!cve) return null
  return (
    <span className="block text-xs font-normal" onClick={(e) => e.stopPropagation()}>
      <Link to={`/patches?search=${encodeURIComponent(cve)}`} className="text-teal-600 hover:underline">
        Patch status
      </Link>
    </span>
  )
}

/** Client-side sort of the loaded page. The /findings contract exposes
 *  no sort parameter, so sorting applies to the findings shown on this
 *  page (stated under the table) rather than the whole result set. */
function sortFindings(rows: Finding[], sort: SortKey): Finding[] {
  const rank = (f: Finding) => {
    const i = SEVERITY_ORDER.indexOf((f.severity || '').toLowerCase() as (typeof SEVERITY_ORDER)[number])
    return i === -1 ? SEVERITY_ORDER.length : i
  }
  const time = (f: Finding) => new Date(f.matched_at || f.created_at || 0).getTime()
  return [...rows].sort((a, b) => {
    switch (sort) {
      case 'severity':
        return rank(a) - rank(b) || time(b) - time(a)
      case 'newest':
        return time(b) - time(a)
      case 'name':
        return (a.name || '').localeCompare(b.name || '')
      case 'host':
        return (a.host || '').localeCompare(b.host || '')
    }
  })
}

/** Empty-state guidance for the findings list. Takes the filter values
 *  as parameters (rather than reading the narrowed component state) so
 *  the source-specific hints type-check in every branch. */
function emptyFindingsSub(filtersActive: boolean, source: string, scanId: string, deviceId: string): string {
  if (filtersActive) {
    if (source === 'zap') return 'No ZAP findings match the current filters.'
    if (source === 'metasploit') return 'No Metasploit findings match the current filters.'
    if (source === 'default-creds') return 'No default-credential findings match the current filters.'
    if (source === 'misp-ioc') return 'No known-bad-address findings match the current filters.'
    return 'No findings match the current filters.'
  }
  if (scanId || deviceId) return 'No vulnerabilities were found in this scope.'
  if (source === 'zap') return 'No ZAP findings yet — enable “Check websites for common weaknesses (OWASP ZAP)” on a scan.'
  if (source === 'metasploit') return 'No Metasploit findings yet — enable “Exploit checks (Metasploit)” on a scan and choose a tier.'
  if (source === 'default-creds') return 'No default-credential findings yet — enable “Default credential check” on a scan (on by default for vulnerability scans).'
  if (source === 'misp-ioc') return 'No known-bad-address findings yet — enable “Threat intelligence feeds” in Settings and wait for the next nightly update.'
  return 'No vulnerabilities found yet. Run a scan with “Include vulnerability scan (Nuclei)” enabled, or add the ZAP website check or Metasploit exploit checks.'
}

/** One active-filter chip with a × button that clears just that filter. */
function FilterChip({ label, onClear }: { label: string; onClear: () => void }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-teal-100 px-3 py-1 text-xs font-medium text-teal-800 dark:bg-teal-900 dark:text-teal-200">
      {label}
      <button type="button" aria-label={`Clear filter ${label}`} onClick={onClear} className="rounded-full px-1 font-bold hover:bg-teal-200 dark:hover:bg-teal-800">
        ×
      </button>
    </span>
  )
}

export default function Vulnerabilities() {
  const [params, setParams] = useSearchParams()
  const [findings, setFindings] = useState<Finding[]>([])
  const [summary, setSummary] = useState<FindingsSummary | null>(null)
  const [summaryError, setSummaryError] = useState('')
  // Filters initialise from the URL so Dashboard / Scan Detail / Host
  // Detail links (e.g. ?severity=critical, ?scan_id=…, ?device_id=…)
  // land pre-filtered.
  const [severity, setSeverity] = useState(params.get('severity') || '')
  const [search, setSearch] = useState(params.get('search') || '')
  // Source filter (pen-test contract: GET /findings?source=nuclei|zap|
  // metasploit). Unknown values in the URL fall back to "all".
  const sourceParam = params.get('source') || ''
  const [source, setSource] = useState<string>(FINDING_SOURCES.includes(sourceParam as (typeof FINDING_SOURCES)[number]) ? sourceParam : '')
  // CVE + host filters (A8): has_cve filters to findings carrying a CVE
  // id; host filters to one host; cve filters to one CVE id.
  const [hasCve, setHasCve] = useState(params.get('has_cve') === 'true')
  const [fullMode, setFullMode] = useState(params.get('full_mode') === 'true' ? 'true' : params.get('full_mode') === 'false' ? 'false' : '')
  const [host, setHost] = useState(params.get('host') || '')
  const [cve, setCve] = useState(params.get('cve') || '')
  // A10: findings on devices in this class / carrying this tag.
  const [assetClass, setAssetClass] = useState(params.get('asset_class') || '')
  const [tagFilter, setTagFilter] = useState(params.get('tag') || '')
  // 1.22.0: date filter on created_at ("Findings found in this
  // range") — page state, not URL.
  const [dateFrom, setDateFrom] = useState<string | undefined>(undefined)
  const [dateTo, setDateTo] = useState<string | undefined>(undefined)
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  const [scanId] = useState(params.get('scan_id') || '')
  const [deviceId] = useState(params.get('device_id') || '')
  const [sort, setSort] = useState<SortKey>('severity')
  const [page, setPage] = useState(1)
  const [total, setTotal] = useState<number | null>(null)
  const [hasMore, setHasMore] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [selected, setSelected] = useState<Finding | null>(null)
  const { push } = useToast()
  const { hasPermission, roleName } = usePermissions()
  // The backend gates findings archive/delete on `vuln.run` (see
  // backend/app/api/v1/findings.py) — findings are vulnerability
  // results, so curating them follows the vulnerability permission,
  // not the scan lifecycle permissions. Purge follows purge.run.
  const canArchive = hasPermission('vuln.run')
  const canDelete = hasPermission('vuln.run')
  const canPurge = hasPermission('purge.run')
  // 1.29.0: the "Config drift" chip (below, in the header actions)
  // jumps to the drift page pre-filtered by this device.
  const canSeeDrift = hasPermission('config_drift.view')
  // Bulk delete is superadmin-only (Round 2, workstream A1) — a senior
  // holds vuln.run for per-row deletes but may not bulk-delete.
  const isSuperadmin = roleName === 'superadmin'
  const canManage = canArchive || canDelete
  const canCreateScan = hasPermission('scans.create')
  // Active / Archived tab. `archived=true` lists archived rows only;
  // the default (no param) lists active rows only.
  const [tab, setTab] = useState<'active' | 'archived'>('active')
  const [counts, setCounts] = useState<{ active: number | null; archived: number | null }>({ active: null, archived: null })
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [deleting, setDeleting] = useState<Finding | null>(null)
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)
  // "Select all N matching" (Round 2, workstream A1): true when the
  // selection is every finding matching the current filters, fetched
  // across pages. A ref mirror lets the page-change effect keep a
  // matching selection while still clearing a page-scoped one.
  const [allMatchingSelected, setAllMatchingSelected] = useState(false)
  const [selectAllBusy, setSelectAllBusy] = useState(false)
  const allMatchingRef = useRef(false)
  useEffect(() => {
    allMatchingRef.current = allMatchingSelected
  }, [allMatchingSelected])
  // Purge (admin only): age in days + optional severity; purging with no
  // filters deletes every finding and needs a typed PURGE confirmation.
  const [purgeAge, setPurgeAge] = useState('')
  const [purgeSeverity, setPurgeSeverity] = useState('')
  const [purgeArchivedOnly, setPurgeArchivedOnly] = useState(false)
  const [purgeOpen, setPurgeOpen] = useState(false)

  const [exportBusy, setExportBusy] = useState(false)

  // 1.10.6: CSV export — the same filter query the list uses (keep in
  // step with load() below), so the file holds exactly the rows the
  // filters match, not just the visible page. GET /findings/export
  // takes the same params as GET /findings, minus pagination.
  async function exportCsv() {
    setExportBusy(true)
    try {
      const { blob, filename } = await api.download(
        `/findings/export${buildQuery({
          scan_id: scanId || undefined,
          device_id: deviceId || undefined,
          severity: severity || undefined,
          source: source || undefined,
          search: search.trim() || undefined,
          has_cve: hasCve || undefined,
        full_mode: fullMode || undefined,
          host: host || undefined,
          cve: cve || undefined,
          asset_class: assetClass || undefined,
          tag: tagFilter || undefined,
          archived: tab === 'archived' ? true : undefined,
          // 1.22.0: findings found in this range.
          from: dateFrom || undefined,
          to: dateTo || undefined,
        })}`,
      )
      saveBlob(blob, filename)
      push('success', `Exported findings to ${filename}`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setExportBusy(false)
    }
  }

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    // Request one extra row: if the backend omits X-Total-Count, the
    // extra row is what proves a next page exists.
    api
      .getPage<Finding>(
        `/findings${buildQuery({
          scan_id: scanId || undefined,
          device_id: deviceId || undefined,
          severity: severity || undefined,
          source: source || undefined,
          search: search.trim() || undefined,
          has_cve: hasCve || undefined,
        full_mode: fullMode || undefined,
          host: host || undefined,
          cve: cve || undefined,
          asset_class: assetClass || undefined,
          tag: tagFilter || undefined,
          archived: tab === 'archived' ? true : undefined,
          from: dateFrom || undefined,
          to: dateTo || undefined,
          skip: (page - 1) * PAGE_SIZE,
          limit: PAGE_SIZE + 1,
        })}`,
      )
      .then(({ items, total: t }) => {
        setHasMore(items.length > PAGE_SIZE)
        setFindings(sortFindings(items.slice(0, PAGE_SIZE), sort))
        setTotal(t)
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    // Tab counts (X-Total-Count via a 1-row fetch; null when the backend
    // does not send the header — the tabs then show without counts).
    for (const archived of [false, true]) {
      api
        .getPage<Finding>(
          `/findings${buildQuery({
            scan_id: scanId || undefined,
            device_id: deviceId || undefined,
            severity: severity || undefined,
            source: source || undefined,
            search: search.trim() || undefined,
            has_cve: hasCve || undefined,
        full_mode: fullMode || undefined,
            host: host || undefined,
            cve: cve || undefined,
            asset_class: assetClass || undefined,
            tag: tagFilter || undefined,
            archived: archived ? true : undefined,
            from: dateFrom || undefined,
            to: dateTo || undefined,
            limit: 1,
          })}`,
        )
        .then(({ total: t }) => setCounts((prev) => ({ ...prev, [archived ? 'archived' : 'active']: t })))
        .catch(() => undefined)
    }
    // Summary is scoped the same way (scan/device + the active
    // filters + the tab), so the cards always show the totals for the
    // current scope. The backend facets each count: it excludes a
    // facet's own dimension (severity counts ignore the severity
    // filter, and so on), so a card's number always equals the list
    // total you get by clicking it.
    api
      .get<FindingsSummary>(
        `/findings/summary${buildQuery({
          scan_id: scanId || undefined,
          device_id: deviceId || undefined,
          severity: severity || undefined,
          source: source || undefined,
          search: search.trim() || undefined,
          has_cve: hasCve || undefined,
        full_mode: fullMode || undefined,
          host: host || undefined,
          cve: cve || undefined,
          asset_class: assetClass || undefined,
          tag: tagFilter || undefined,
          archived: tab === 'archived' ? true : undefined,
          from: dateFrom || undefined,
          to: dateTo || undefined,
        })}`,
      )
      .then((s) => {
        setSummary(s)
        setSummaryError('')
      })
      .catch((e) => {
        setSummary(null)
        setSummaryError(getErrorMessage(e))
      })
  }, [scanId, deviceId, severity, source, search, sort, page, tab, hasCve, fullMode, host, cve, assetClass, tagFilter, dateFrom, dateTo])

  // A10 option lists for the class/tag filters.
  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
  }, [])

  // A new filter/tab invalidates the selection (the rows it referred
  // to may no longer match). A page change clears a page-scoped
  // selection but NOT a select-all-matching one (it spans pages).
  useEffect(() => {
    setSelectedIds(new Set())
    setAllMatchingSelected(false)
  }, [severity, source, search, scanId, deviceId, tab, hasCve, fullMode, host, cve, assetClass, tagFilter, dateFrom, dateTo])

  useEffect(() => {
    if (!allMatchingRef.current) setSelectedIds(new Set())
  }, [page])

  async function archiveOne(f: Finding) {
    try {
      if (tab === 'archived') {
        await api.restoreFinding(f.id)
        push('success', 'Finding restored')
      } else {
        await api.archiveFinding(f.id)
        push('success', 'Finding archived')
      }
      setSelectedIds((prev) => {
        const next = new Set(prev)
        next.delete(String(f.id))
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
      await api.deleteFinding(deleting.id)
      push('success', 'Finding deleted')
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
      const pageIds = findings.map((f) => String(f.id))
      const allSelected = pageIds.length > 0 && pageIds.every((id) => prev.has(id))
      if (allSelected) {
        const next = new Set(prev)
        pageIds.forEach((id) => next.delete(id))
        return next
      }
      return new Set([...prev, ...pageIds])
    })
  }

  /** Select every finding matching the current filters, across pages
   *  (up to BULK_MAX — more than that, the user refines the filters
   *  instead of acting on a partial set). */
  async function selectAllMatching() {
    if (selectAllBusy) return
    setSelectAllBusy(true)
    try {
      const { items, total, truncated } = await fetchAllMatching<Finding>('/findings', {
        scan_id: scanId || undefined,
        device_id: deviceId || undefined,
        severity: severity || undefined,
        source: source || undefined,
        search: search.trim() || undefined,
        has_cve: hasCve || undefined,
        full_mode: fullMode || undefined,
        host: host || undefined,
        cve: cve || undefined,
        archived: tab === 'archived' ? true : undefined,
      })
      if (truncated || total > BULK_MAX) {
        push('error', `${total} findings match the current filters — refine the filters; bulk actions cover at most ${BULK_MAX} at a time`)
        return
      }
      if (items.length === 0) {
        push('error', 'No findings match the current filters')
        return
      }
      setSelectedIds(new Set(items.map((f) => String(f.id))))
      setAllMatchingSelected(true)
      push('success', `Selected all ${items.length} matching finding${items.length === 1 ? '' : 's'}`)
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
      const res = await api.bulkArchiveFindings(ids)
      const done = res.archived ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Archived ${done} finding${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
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
      const res = await bulkDeleteByIds('findings', ids)
      const done = res.deleted ?? ids.length
      const skipped = skippedCount(res)
      push('success', `Deleted ${done} finding${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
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
    const what = age !== null && Number.isFinite(age) ? `findings older than ${age} days` : 'ALL findings'
    const severityPart = purgeSeverity ? ` with severity “${purgeSeverity}”` : ''
    const archivedPart = purgeArchivedOnly ? ' (archived only)' : ''
    return `Deletes ${what}${severityPart}${archivedPart}. This is permanent and cannot be undone.`
  }

  /** Purging everything (no filters) needs a typed PURGE confirmation. */
  function purgeNeedsTyping(): boolean {
    return !purgeAge.trim() && !purgeSeverity && !purgeArchivedOnly
  }

  async function runPurge() {
    const age = purgeAge.trim() ? Number(purgeAge) : undefined
    if (age !== undefined && (!Number.isFinite(age) || age < 0)) {
      push('error', 'Age must be a number of days (0 or more)')
      return
    }
    try {
      const res = await api.purgeFindings({
        older_than_days: age,
        severity: purgeSeverity || undefined,
        archived_only: purgeArchivedOnly || undefined,
      })
      push('success', `Purged ${res.deleted} finding${res.deleted === 1 ? '' : 's'}`)
      setPurgeOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  const findingIds = findings.map((f) => String(f.id))
  const allPageSelected = findingIds.length > 0 && findingIds.every((id) => selectedIds.has(id))
  const tabLabel = (t: 'active' | 'archived', label: string) => {
    const n = counts[t]
    return n === null ? label : `${label} (${n})`
  }

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  // Sync the filter state FROM the URL whenever it changes. This is
  // the fix for "clicking the numbers does nothing": the severity /
  // source cards navigate to this same route with a new query string,
  // but the component stays mounted and useState initialisers do not
  // re-run — so without this the filters never moved and the list
  // never re-filtered. Each setter is guarded (only set when the
  // value actually differs) so this cannot loop with the state→URL
  // sync below.
  useEffect(() => {
    const pSeverity = params.get('severity') || ''
    if (pSeverity !== severity) setSeverity(pSeverity)
    const pSource = params.get('source') || ''
    const validSource = FINDING_SOURCES.includes(pSource as (typeof FINDING_SOURCES)[number]) ? pSource : ''
    if (validSource !== source) setSource(validSource)
    const pSearch = params.get('search') || ''
    if (pSearch !== search) setSearch(pSearch)
    const pHasCve = params.get('has_cve') === 'true'
    if (pHasCve !== hasCve) setHasCve(pHasCve)
    const pFull = params.get('full_mode') === 'true' ? 'true' : params.get('full_mode') === 'false' ? 'false' : ''
    if (pFull !== fullMode) setFullMode(pFull)
    const pHost = params.get('host') || ''
    if (pHost !== host) setHost(pHost)
    const pCve = params.get('cve') || ''
    if (pCve !== cve) setCve(pCve)
    // Only the URL drives this sync.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params])

  // Keep the URL in step with the filters (so a filtered view is
  // shareable / refreshable); scan_id and device_id stay fixed.
  useEffect(() => {
    const next = new URLSearchParams()
    if (scanId) next.set('scan_id', scanId)
    if (deviceId) next.set('device_id', deviceId)
    if (severity) next.set('severity', severity)
    if (source) next.set('source', source)
    if (search.trim()) next.set('search', search.trim())
    if (hasCve) next.set('has_cve', 'true')
    if (fullMode) next.set('full_mode', fullMode)
    if (host) next.set('host', host)
    if (cve) next.set('cve', cve)
    if (assetClass) next.set('asset_class', assetClass)
    if (tagFilter) next.set('tag', tagFilter)
    if (next.toString() !== params.toString()) setParams(next, { replace: true })
    // Only the user-facing filters drive this sync.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [severity, source, search, hasCve, fullMode, host, cve, assetClass, tagFilter])

  useEffect(() => {
    setPage(1)
  }, [severity, source, search, scanId, deviceId, hasCve, fullMode, host, cve, assetClass, tagFilter, dateFrom, dateTo])

  function clearFilters() {
    setSeverity('')
    setSource('')
    setSearch('')
    setHasCve(false)
    setFullMode('')
    setHost('')
    setCve('')
    setAssetClass('')
    setTagFilter('')
    setDateFrom(undefined)
    setDateTo(undefined)
    setPage(1)
  }

  const filtersActive = severity !== '' || source !== '' || search.trim() !== '' || hasCve || fullMode !== '' || host !== '' || cve !== '' || assetClass !== '' || tagFilter !== '' || dateFrom !== undefined || dateTo !== undefined
  // Pagination total: prefer the X-Total-Count header; otherwise derive
  // it from the page held plus the known next-page flag (as Inventory).
  const paginationTotal = total !== null ? total : (page - 1) * PAGE_SIZE + findings.length + (hasMore ? 1 : 0)

  function openFinding(f: Finding) {
    setSelected(f)
    // Refresh from GET /findings/{id} so the drawer shows the stored
    // record; the row data stays if that fetch fails.
    api
      .get<Finding>(`/findings/${f.id}`)
      .then((d) => setSelected(d))
      .catch(() => undefined)
  }

  return (
    <div>
      <PageHeader
        title="Vulnerabilities"
        sub={
          scanId
            ? `Findings from scan ${scanId}`
            : deviceId
              ? 'Findings for this host'
              : 'Findings from Nuclei, ZAP and Metasploit across all scans — click a number above to filter the list, click a row for full detail'
        }
        actions={<><HelpGuideLink guideId="vulnerabilities" />{
          <>
            {scanId ? (
              <Link to={`/scans/${scanId}`}>
                <Button variant="secondary">View scan</Button>
              </Link>
            ) : deviceId ? (
              <Link to={`/devices/${deviceId}`}>
                <Button variant="secondary">View host</Button>
              </Link>
            ) : null}
            {/* 1.29.0 Config drift: when this page is showing one
                host's findings, jump to its drift — the drift page
                pre-filters by the same device. */}
            {deviceId && canSeeDrift ? (
              <Link to={`/config-drift?device=${encodeURIComponent(deviceId)}`}>
                <Button variant="secondary">Config drift</Button>
              </Link>
            ) : null}
            <Button variant="secondary" disabled={exportBusy} onClick={() => void exportCsv()}>
              {exportBusy ? 'Exporting…' : 'Export CSV'}
            </Button>
          </>
        }</>}
      />

      {summary ? (
        <div className="mb-4 space-y-3">
          <FindingsSummaryCards
            summary={summary}
            extraParams={{ ...(scanId ? { scan_id: scanId } : {}), ...(deviceId ? { device_id: deviceId } : {}) }}
            onSelect={(s) => setSeverity((prev) => (prev === s ? '' : s))}
            activeSeverity={severity}
          />
          <FindingsBySourceCards
            summary={summary}
            extraParams={{ ...(scanId ? { scan_id: scanId } : {}), ...(deviceId ? { device_id: deviceId } : {}) }}
            onSelect={(s) => setSource((prev) => (prev === s ? '' : s))}
            activeSource={source}
          />
          <div className="flex flex-wrap items-start gap-3">
            <FindingsCveCard count={summary.with_cve ?? 0} active={hasCve} onSelect={() => setHasCve((v) => !v)} />
            <button type="button" aria-pressed={fullMode === 'true'} title="Click to show only Full-mode findings" onClick={() => setFullMode((v) => (v === 'true' ? '' : 'true'))} className={`w-40 rounded-lg border p-3 text-center ${fullMode === 'true' ? 'border-amber-500 bg-amber-50 ring-1 ring-amber-500 dark:bg-amber-950' : 'border-slate-200 hover:border-amber-500 dark:border-slate-700'}`}>
              <p className="text-2xl font-bold tabular-nums">{summary.full_mode ?? 0}</p>
              <p className="mt-1 text-xs font-medium text-slate-500 dark:text-slate-400">From Full-mode scans</p>
            </button>
            <p className="max-w-md pt-3 text-xs text-slate-500 dark:text-slate-400">
              Click any number above to filter the list — click it again, or its chip below, to clear it. The address bar
              always shows the active filter, so a filtered view can be shared or refreshed.
            </p>
          </div>
          <FindingsByHostCards
            hosts={summary.by_host ?? []}
            activeHost={host}
            onSelect={(h) => setHost((prev) => (prev === h ? '' : h))}
          />
        </div>
      ) : summaryError ? (
        <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">Severity totals unavailable: {summaryError}</p>
      ) : null}

      <div className="mb-4 flex flex-wrap gap-2">
        <div className="flex rounded-lg border border-slate-300 dark:border-slate-600" role="tablist" aria-label="Active or archived findings">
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
          aria-label="Search findings"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          placeholder="Search template, name or host…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="Filter by severity"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="">All severities</option>
          {SEVERITY_ORDER.map((s) => (
            <option key={s} value={s}>
              {s[0].toUpperCase() + s.slice(1)}
            </option>
          ))}
        </select>
        <select
          aria-label="Filter by source"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          value={source}
          onChange={(e) => setSource(e.target.value)}
        >
          <option value="">All sources</option>
          {FINDING_SOURCES.map((s) => (
            <option key={s} value={s}>
              {SOURCE_LABELS[s]}
            </option>
          ))}
        </select>
        <select aria-label="Filter by Nuclei mode" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={fullMode} onChange={(e) => setFullMode(e.target.value)}>
          <option value="">All modes</option>
          <option value="false">Safe only</option>
          <option value="true">Full mode only</option>
        </select>
        {/* A10: findings on devices in this class / with this tag. */}
        <select
          aria-label="Filter by asset class"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          value={assetClass}
          onChange={(e) => setAssetClass(e.target.value)}
        >
          <option value="">All asset classes</option>
          {assetClasses.map((c) => (
            <option key={c.id} value={c.name}>{c.name}</option>
          ))}
        </select>
        <select
          aria-label="Filter by tag"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          value={tagFilter}
          onChange={(e) => setTagFilter(e.target.value)}
        >
          <option value="">All tags</option>
          {allTags.map((t) => (
            <option key={t.id} value={t.name}>{t.name} ({t.device_count})</option>
          ))}
        </select>
        <select
          aria-label="Sort findings"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          value={sort}
          onChange={(e) => setSort(e.target.value as SortKey)}
        >
          {SORT_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        {/* 1.22.0: date filter — findings found in this range. */}
        <DateRangePicker
          label="Findings found in this range"
          from={dateFrom ?? null}
          to={dateTo ?? null}
          onChange={({ from: f, to: t }) => { setDateFrom(f); setDateTo(t); setPage(1) }}
        />
        {filtersActive && (
          <Button variant="secondary" onClick={clearFilters}>
            Clear filters
          </Button>
        )}
      </div>

      {filtersActive && (
        <div className="mb-4 flex flex-wrap items-center gap-2" aria-label="Active filters">
          <span className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Active filters:</span>
          {severity && <FilterChip label={`Severity: ${severity}`} onClear={() => setSeverity('')} />}
          {source && (
            <FilterChip
              label={`Source: ${(SOURCE_LABELS as Record<string, string>)[source] ?? source}`}
              onClear={() => setSource('')}
            />
          )}
          {hasCve && <FilterChip label="With a CVE" onClear={() => setHasCve(false)} />}
          {fullMode && <FilterChip label={fullMode === 'true' ? 'Full mode only' : 'Safe only'} onClear={() => setFullMode('')} />}
          {cve && <FilterChip label={`CVE: ${cve.toUpperCase()}`} onClear={() => setCve('')} />}
          {host && <FilterChip label={`Host: ${host}`} onClear={() => setHost('')} />}
          {assetClass && <FilterChip label={`Class: ${assetClass}`} onClear={() => setAssetClass('')} />}
          {tagFilter && <FilterChip label={`Tag: ${tagFilter}`} onClear={() => setTagFilter('')} />}
          {(dateFrom || dateTo) && (
            <FilterChip
              label={`Found: ${dateFrom ? new Date(dateFrom).toLocaleDateString('en-GB') : '…'} – ${dateTo ? new Date(dateTo).toLocaleDateString('en-GB') : 'now'}`}
              onClear={() => { setDateFrom(undefined); setDateTo(undefined) }}
            />
          )}
          {search.trim() && <FilterChip label={`Search: “${search.trim()}”`} onClear={() => setSearch('')} />}
        </div>
      )}

      {canPurge && (
        <div className="mb-4 flex flex-wrap items-end gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-sm font-semibold">Purge findings</span>
          <label className="text-sm">
            <span className="mr-2 text-slate-500">Older than</span>
            <input
              type="number"
              min={0}
              aria-label="Purge findings older than N days"
              className="w-20 rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={purgeAge}
              onChange={(e) => setPurgeAge(e.target.value)}
              placeholder="days"
            />
            <span className="ml-2 text-slate-500">days</span>
          </label>
          <select aria-label="Purge findings with severity" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={purgeSeverity} onChange={(e) => setPurgeSeverity(e.target.value)}>
            <option value="">Any severity</option>
            {SEVERITY_ORDER.map((s) => (
              <option key={s} value={s}>{s[0].toUpperCase() + s.slice(1)}</option>
            ))}
          </select>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={purgeArchivedOnly} onChange={(e) => setPurgeArchivedOnly(e.target.checked)} />
            Archived only
          </label>
          <Button variant="danger" onClick={() => setPurgeOpen(true)}>
            Purge findings
          </Button>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Permanently deletes matching findings. With no filters it purges every finding.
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
          matchingNoun="findings"
        />
      )}
      {canDelete && !isSuperadmin && (
        <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
          Bulk delete is superadmin-only — you can still delete findings one at a time. Ask a superadmin to delete many at once.
        </p>
      )}
      {(!canArchive || !canDelete || !canPurge) && (
        <div className="mb-4 space-y-1">
          {!canArchive && <PermissionNote permission="scans.archive" action="archiving findings" />}
          {!canDelete && <PermissionNote permission="scans.delete" action="deleting findings" />}
          {!canPurge && <PermissionNote permission="purge.run" action="purging findings" />}
        </div>
      )}

      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : findings.length === 0 ? (
        <Card>
          <EmptyState
            title={tab === 'archived' ? 'No archived findings' : 'No findings'}
            sub={tab === 'archived' ? 'Archived findings will appear here.' : emptyFindingsSub(filtersActive, source, scanId, deviceId)}
            action={
              filtersActive ? (
                <Button variant="secondary" onClick={clearFilters}>
                  Clear filters
                </Button>
              ) : canCreateScan ? (
                <Link to="/scans/new">
                  <Button>New Scan</Button>
                </Link>
              ) : undefined
            }
          />
        </Card>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  {canManage && (
                    <th className="px-4 py-3">
                      <input type="checkbox" aria-label="Select all findings on this page" checked={allPageSelected} onChange={toggleSelectPage} />
                    </th>
                  )}
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3">Finding</th>
                  <th className="px-4 py-3">Template</th>
                  <th className="px-4 py-3">Host</th>
                  <th className="px-4 py-3">Port</th>
                  <th className="px-4 py-3">Matched</th>
                  {canManage && <th className="px-4 py-3">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr
                    key={String(f.id)}
                    onClick={() => openFinding(f)}
                    className="cursor-pointer border-b border-slate-100 last:border-0 hover:bg-teal-50 dark:border-slate-800 dark:hover:bg-teal-950"
                  >
                    {canManage && (
                      <td className="px-4 py-3" onClick={(e) => e.stopPropagation()}>
                        <input type="checkbox" aria-label={`Select finding ${f.name}`} checked={selectedIds.has(String(f.id))} onChange={() => toggleSelect(String(f.id))} />
                      </td>
                    )}
                    <td className="px-4 py-3">
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="px-4 py-3">
                      <SourceBadge source={findingSource(f)} />
                      {f.full_mode && <span className="ml-1"><Badge color="amber">Full mode</Badge></span>}
                    </td>
                    <td className="px-4 py-3 font-medium">{f.name}<PatchStatusLink finding={f} /></td>
                    <td className="px-4 py-3 font-mono text-xs">{f.template_id}</td>
                    <td className="px-4 py-3 font-mono text-xs" onClick={(e) => e.stopPropagation()}>
                      {f.device_id ? (
                        <Link to={`/devices/${f.device_id}`} className="hover:text-teal-600 hover:underline">
                          {f.host || '—'}
                        </Link>
                      ) : (
                        f.host || '—'
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs">
                      {f.port ? `${f.port}${f.protocol ? `/${f.protocol}` : ''}` : '—'}
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-500">{formatDateTime(f.matched_at || f.created_at)}</td>
                    {canManage && (
                      <td className="px-4 py-3" onClick={(e) => e.stopPropagation()}>
                        <div className="flex flex-wrap gap-1">
                          {canArchive && (
                            <Button variant="secondary" onClick={() => archiveOne(f)}>
                              {tab === 'archived' ? 'Restore' : 'Archive'}
                            </Button>
                          )}
                          {canDelete && <Button variant="danger" onClick={() => setDeleting(f)}>Delete</Button>}
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination page={page} pageSize={PAGE_SIZE} total={paginationTotal} onPage={setPage} />
          <p className="px-4 pb-3 text-xs text-slate-500 dark:text-slate-400">
            Sort applies to the findings shown on this page (the findings API exposes no server-side sort).
          </p>
        </Card>
      )}

      <Modal open={!!selected} onClose={() => setSelected(null)} title={selected?.name || 'Finding'} wide>
        {selected && (
          <div>
            <div className="mb-3 flex flex-wrap gap-2">
              {selected.scan_id !== undefined && selected.scan_id !== null && (
                <Badge color="teal">Scan {String(selected.scan_id).slice(0, 8)}</Badge>
              )}
              {selected.full_mode && <Badge color="amber">Full mode</Badge>}
              {selected.device_id !== undefined && selected.device_id !== null && (
                <Badge color="teal">Device {String(selected.device_id).slice(0, 8)}</Badge>
              )}
            </div>
            <FindingDetail
              finding={selected}
              onFilterCve={(c) => {
                setCve(c)
                setSelected(null)
              }}
            />
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={removeOne}
        title="Delete finding?"
        message={`Delete the finding “${deleting?.name}” (${deleting?.severity}) on ${deleting?.host || 'unknown host'}? This is permanent.`}
      />
      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDelete}
        title="Delete findings?"
        message={
          allMatchingSelected
            ? `Delete all ${selectedIds.size} findings matching the current filters? This is permanent.`
            : `Delete ${selectedIds.size} selected finding${selectedIds.size === 1 ? '' : 's'}? This is permanent.`
        }
        requireType="DELETE"
        requireTypeHint={`Type DELETE to permanently delete ${selectedIds.size} finding${selectedIds.size === 1 ? '' : 's'}.`}
      />
      <ConfirmDialog
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        onConfirm={runPurge}
        title="Purge findings?"
        message={purgeDescription()}
        confirmLabel="Purge"
        requireType={purgeNeedsTyping() ? 'PURGE' : undefined}
        requireTypeHint="Purging with no filters deletes every finding. Type PURGE to confirm."
      />
    </div>
  )
}

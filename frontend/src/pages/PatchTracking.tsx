/**
 * Patch tracking (1.28.0) — /patches. One row per device with a
 * version signal, worst state first. A vulnerable version is MosNIC's
 * own judgement from version data + NVD data — it never creates a
 * finding row, and "no known vulnerabilities" is never shown as
 * "up to date". "Not covered" and "unknown" are first-class rows
 * with a plain explanation, not hidden.
 *
 * Data: GET /patch/summary (counts + products) and GET /patch/devices
 * (paginated, server-side filters). When patch_tracking_enabled is
 * off the endpoints answer 403 and the page shows the disabled
 * wording instead of an empty table.
 */
import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, getPatchSummary, listPatchDevices, refreshPatchAdvisories, getErrorMessage } from '../api/client'
import type { AssetClass, PatchDevice, PatchSummary } from '../api/types'
import { PATCH_STATES, PATCH_STATE_DESCRIPTIONS, PATCH_STATE_LABELS } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Pagination, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { PatchCveLine, PatchStateBadge, patchSourceLabel, topCve, worstSignal } from '../components/PatchStatus'

const PAGE_SIZE = 50

const STATE_ORDER: Record<string, number> = {
  'vulnerable-kev': 0,
  vulnerable: 1,
  ok: 2,
  unknown: 3,
  'not-covered': 4,
}

export default function PatchTracking() {
  const { push } = useToast()
  const [params] = useSearchParams()
  // The dashboard widget links here with ?state=<state> — land
  // pre-filtered, like /inventory?os= does.
  const initialState = params.get('state') || ''
  const [stateFilter, setStateFilter] = useState((PATCH_STATES as string[]).includes(initialState) ? initialState : '')
  const [summary, setSummary] = useState<PatchSummary | null>(null)
  const [devices, setDevices] = useState<PatchDevice[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [disabled, setDisabled] = useState(false)
  const [notLanded, setNotLanded] = useState(false)
  const [page, setPage] = useState(1)
  // Filters: product (dropdown from the map), vendor (text, like
  // Inventory), class (asset-class dropdown, like Inventory), text
  // search (IP / hostname / CVE id). State lives above (it reads
  // ?state= from the URL for the dashboard widget deep-link, and
  // ?search= for the Vulnerabilities "Patch status" deep-link).
  const [productFilter, setProductFilter] = useState('')
  const [vendorFilter, setVendorFilter] = useState('')
  const [classFilter, setClassFilter] = useState('')
  const [search, setSearch] = useState(params.get('search') || '')
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [refreshing, setRefreshing] = useState(false)
  const [refreshMsg, setRefreshMsg] = useState('')

  const loadSummary = useCallback(async () => {
    try {
      const s = await getPatchSummary()
      setSummary(s)
      setDisabled(false)
      setNotLanded(false)
    } catch (e) {
      const msg = getErrorMessage(e)
      if (/403|forbidden|disabled|off/i.test(msg)) setDisabled(true)
      else if (/404|not found/i.test(msg)) setNotLanded(true)
      else setError(msg)
    }
  }, [])

  const loadDevices = useCallback(async () => {
    try {
      const { items, total: t } = await listPatchDevices({
        state: stateFilter || undefined,
        product: productFilter || undefined,
        search: search.trim() || undefined,
        vendor: vendorFilter.trim() || undefined,
        asset_class: classFilter || undefined,
        skip: (page - 1) * PAGE_SIZE,
        limit: PAGE_SIZE,
      })
      setDevices(items)
      setTotal(t ?? items.length)
      setError('')
      setDisabled(false)
      setNotLanded(false)
    } catch (e) {
      const msg = getErrorMessage(e)
      if (/403|forbidden|disabled|off/i.test(msg)) setDisabled(true)
      else if (/404|not found/i.test(msg)) setNotLanded(true)
      else setError(msg)
    }
  }, [stateFilter, productFilter, search, vendorFilter, classFilter, page])

  useEffect(() => {
    setLoading(true)
    Promise.all([loadSummary(), loadDevices()]).finally(() => setLoading(false))
  }, [loadSummary, loadDevices])

  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => setAssetClasses([]))
  }, [])

  // Any filter change restarts on page 1.
  function setFilter(fn: () => void) {
    setPage(1)
    fn()
  }

  async function refreshAdvisories() {
    setRefreshing(true)
    setRefreshMsg('')
    try {
      const res = await refreshPatchAdvisories(productFilter ? [productFilter] : [])
      const outcomes = res.results ?? res.products ?? {}
      const parts = Object.entries(outcomes).map(([p, o]) => `${p}: ${o}`)
      setRefreshMsg(parts.length ? `Advisories refreshed — ${parts.join(', ')}` : 'Advisories refreshed.')
      await loadSummary()
      await loadDevices()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setRefreshing(false)
    }
  }

  const counts = summary?.counts ?? {}
  const products = summary?.products_covered ?? []
  const filtersActive = stateFilter !== '' || productFilter !== '' || vendorFilter !== '' || classFilter !== '' || search.trim() !== ''

  function clearFilters() {
    setPage(1)
    setStateFilter('')
    setProductFilter('')
    setVendorFilter('')
    setClassFilter('')
    setSearch('')
  }

  if (disabled) {
    return (
      <div>
        <PageHeader title="Patch tracking" sub="Which devices are behind on updates, and the CVE that makes it urgent."
          actions={<HelpGuideLink guideId="patch-tracking" />}
        />
        <Card>
          <EmptyState
            title="Patch tracking is off"
            sub="Patch tracking is off — enable it in Settings → Updates. While it is off, no advisories are refreshed and the patch endpoints stay closed."
            action={
              <Link to="/settings#section-updates">
                <Button variant="primary">Open Settings</Button>
              </Link>
            }
          />
        </Card>
      </div>
    )
  }

  if (notLanded) {
    return (
      <div>
        <PageHeader title="Patch tracking" sub="Which devices are behind on updates, and the CVE that makes it urgent."
          actions={<HelpGuideLink guideId="patch-tracking" />}
        />
        <Card>
          <EmptyState
            title="Patch tracking is not available yet"
            sub="The patch endpoints have not landed on this server yet — the backend for 1.28.0 is still being deployed. Nothing here is invented while it is missing."
          />
        </Card>
      </div>
    )
  }

  return (
    <div>
      <PageHeader
        title="Patch tracking"
        sub="Which devices are behind on updates, and the CVE that makes it urgent."
        actions={<><HelpGuideLink guideId="patch-tracking" />{
          <Button variant="secondary" onClick={() => void refreshAdvisories()} disabled={refreshing}>
            {refreshing ? 'Refreshing…' : 'Refresh advisories'}
          </Button>
        }</>}
      />
      {error && <ErrorBox message={error} onRetry={() => { setLoading(true); Promise.all([loadSummary(), loadDevices()]).finally(() => setLoading(false)) }} />}
      {refreshMsg && <p className="mb-4 text-sm text-teal-700 dark:text-teal-300" role="status">{refreshMsg}</p>}

      {/* Summary strip: five state counts, each a filter chip. */}
      {loading && !summary ? (
        <Skeleton className="mb-4 h-16" />
      ) : (
        <div className="mb-4 flex flex-wrap gap-2" role="group" aria-label="Filter by patch state">
          {PATCH_STATES.map((st) => {
            const n = counts[st] ?? 0
            const active = stateFilter === st
            return (
              <button
                key={st}
                type="button"
                onClick={() => setFilter(() => setStateFilter(active ? '' : st))}
                aria-pressed={active}
                title={PATCH_STATE_DESCRIPTIONS[st]}
                className={`rounded-full border px-3 py-1.5 text-sm font-medium transition-colors ${
                  active
                    ? 'border-teal-600 bg-teal-600 text-white'
                    : 'border-slate-300 bg-white text-slate-700 hover:border-teal-600 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200'
                }`}
              >
                {PATCH_STATE_LABELS[st]}: <span className="tabular-nums font-bold">{n}</span>
              </button>
            )
          })}
          <span className="ml-2 self-center text-sm text-slate-500 dark:text-slate-400">
            {summary?.devices_with_signals != null && summary?.devices_total != null
              ? `${summary.devices_with_signals} of ${summary.devices_total} devices have version data`
              : ''}
            {summary?.advisories_as_of ? ` · Advisories checked ${formatDateTime(summary.advisories_as_of)}` : ''}
          </span>
        </div>
      )}

      {/* Filters: product, vendor, class, text search. */}
      <Card className="mb-4 p-4">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <label className="text-sm">
            <span className="mb-1 block font-medium">Product</span>
            <select
              aria-label="Filter by product"
              className={inputCls}
              value={productFilter}
              onChange={(e) => setFilter(() => setProductFilter(e.target.value))}
            >
              <option value="">All products</option>
              {products.map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium">Vendor</span>
            <input
              aria-label="Filter by vendor"
              className={inputCls}
              placeholder="Filter by vendor…"
              value={vendorFilter}
              onChange={(e) => setFilter(() => setVendorFilter(e.target.value))}
            />
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium">Asset class</span>
            <select
              aria-label="Filter by asset class"
              className={inputCls}
              value={classFilter}
              onChange={(e) => setFilter(() => setClassFilter(e.target.value))}
            >
              <option value="">All classes</option>
              {assetClasses.map((c) => (
                <option key={c.id} value={c.name}>{c.name}</option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium">Search</span>
            <input
              aria-label="Search by IP, hostname or CVE id"
              className={inputCls}
              placeholder="IP, hostname or CVE id…"
              value={search}
              onChange={(e) => setFilter(() => setSearch(e.target.value))}
            />
          </label>
        </div>
        {filtersActive && (
          <div className="mt-3">
            <Button variant="secondary" onClick={clearFilters}>Clear filters</Button>
          </div>
        )}
      </Card>

      {loading ? (
        <Skeleton className="h-64" />
      ) : devices.length === 0 ? (
        <Card>
          <EmptyState
            title={filtersActive ? 'No devices match these filters' : 'No version data yet'}
            sub={
              filtersActive
                ? 'Try clearing a filter — a device with no version data shows as “Unknown”, never as up to date.'
                : 'No device has a version signal yet. Run a scan with SNMP / service detection, or inventory a host over WMI or SSH, and the versions will appear here.'
            }
            action={filtersActive ? <Button variant="secondary" onClick={clearFilters}>Clear filters</Button> : undefined}
          />
        </Card>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  <th className="px-4 py-3">Device</th>
                  <th className="px-4 py-3">Patch status</th>
                  <th className="px-4 py-3">Worst version</th>
                  <th className="px-4 py-3">Top CVE</th>
                  <th className="px-4 py-3">Source</th>
                  <th className="px-4 py-3">Advisories checked</th>
                </tr>
              </thead>
              <tbody>
                {[...devices]
                  .sort((a, b) => (STATE_ORDER[a.state] ?? 5) - (STATE_ORDER[b.state] ?? 5))
                  .map((d) => {
                    const worst = worstSignal(d.signals)
                    const cve = topCve(worst)
                    return (
                      <tr key={d.device_id} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                        <td className="px-4 py-3">
                          <Link to={`/devices/${d.device_id}`} className="font-mono font-medium text-teal-600 hover:underline dark:text-teal-400">
                            {d.ip || d.hostname || d.device_id}
                          </Link>
                          {d.hostname && d.ip ? <span className="block text-xs text-slate-500">{d.hostname}</span> : null}
                        </td>
                        <td className="px-4 py-3">
                          <PatchStateBadge state={d.state} />
                          <span className="block text-xs text-slate-500 dark:text-slate-400" title={PATCH_STATE_DESCRIPTIONS[d.state as keyof typeof PATCH_STATE_DESCRIPTIONS]}>
                            {d.state === 'unknown'
                              ? 'No version data collected for this device yet'
                              : d.state === 'not-covered'
                                ? 'Not covered — no version data for this product'
                                : PATCH_STATE_DESCRIPTIONS[d.state as keyof typeof PATCH_STATE_DESCRIPTIONS] ?? ''}
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          {worst ? (
                            <span title={worst.raw ? `Raw version string: ${worst.raw}` : undefined}>
                              <span className="font-medium">{worst.label || worst.product}</span>
                              {worst.parsed ? <span className="ml-1 font-mono text-xs">{worst.parsed}</span> : null}
                              {worst.raw && worst.raw !== worst.parsed ? (
                                <span className="block max-w-xs truncate text-xs text-slate-500 dark:text-slate-400" title={worst.raw}>
                                  {worst.raw}
                                </span>
                              ) : null}
                            </span>
                          ) : (
                            <span className="text-slate-500">No version signal</span>
                          )}
                        </td>
                        <td className="px-4 py-3">{cve ? <PatchCveLine cve={cve} /> : <span className="text-slate-500">—</span>}</td>
                        <td className="px-4 py-3">{patchSourceLabel(worst?.source)}</td>
                        <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500">
                          {d.advisories_as_of ? formatDateTime(d.advisories_as_of) : '—'}
                          {d.advisories_cached === false ? <span className="block">Advisory data unavailable</span> : null}
                        </td>
                      </tr>
                    )
                  })}
              </tbody>
            </table>
          </div>
          <div className="flex items-center justify-between gap-3 px-4 py-3">
            <p className="text-sm text-slate-500 dark:text-slate-400">
              {total} device{total === 1 ? '' : 's'}
              {summary?.advisories_as_of ? ` · Advisories as of ${formatDateTime(summary.advisories_as_of)}` : ''}
            </p>
            <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
          </div>
        </Card>
      )}
    </div>
  )
}

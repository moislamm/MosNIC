import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, asArray, buildQuery, getErrorMessage, saveBlob } from '../api/client'
import type { AssetClass, Device, PortGroup, PortGroupsResponse, PortSummaryRow, TagInfo } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, statusColor, useToast } from '../components/ui'
import { IntelButton } from '../components/IntelLookup'
import DateRangePicker from '../components/DateRangePicker'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

// Grouped by port: one row per (port, protocol, service_name), hosts
// nested underneath. Grouping happens server-side in
// GET /ports/by-port (paginated per group); the flat GET /ports list
// is no longer used here (ServiceDiscovery still uses it).
const GROUP_LIMIT = 20
const HOSTS_PREVIEW = 20

// 1.10.6: the right-side detail panel is collapsible and starts
// collapsed; the choice persists per browser like the nav groups.
const PORT_DETAIL_KEY = 'mosnic.portDetailOpen'

type SortKey = 'port-asc' | 'port-desc' | 'service-asc' | 'hosts-desc'
type ViewMode = 'table' | 'summary'

const groupKey = (g: { port: number; protocol: string; service_name?: string | null }) =>
  `${g.port}/${g.protocol.toLowerCase()}/${g.service_name ?? ''}`

export default function PortExplorer() {
  const [params, setParams] = useSearchParams()
  const [groups, setGroups] = useState<PortGroup[]>([])
  const [totalGroups, setTotalGroups] = useState(0)
  const [page, setPage] = useState(0)
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [fullHosts, setFullHosts] = useState<Record<string, PortGroup['hosts']>>({})
  const [loadingFullHosts, setLoadingFullHosts] = useState('')
  // Backend params for GET /ports/by-port: port, service, device_id,
  // state, search, protocol, sort (all server-side, combinable).
  // Filters initialise from the URL so dashboard links such as
  // /ports?port=22 land pre-filtered.
  const [portFilter, setPortFilter] = useState(params.get('port') || '')
  const [serviceFilter, setServiceFilter] = useState(params.get('service') || '')
  const [deviceFilter, setDeviceFilter] = useState(params.get('device_id') || '')
  const [stateFilter, setStateFilter] = useState(params.get('state') || '')
  const [protocolFilter, setProtocolFilter] = useState(params.get('protocol') || '')
  const [search, setSearch] = useState(params.get('search') || '')
  // A10: ports on devices in this class / carrying this tag.
  const [assetClass, setAssetClass] = useState(params.get('asset_class') || '')
  const [tagFilter, setTagFilter] = useState(params.get('tag') || '')
  // 1.22.0: date filter on Port.first_seen ("Ports first seen in
  // this range") — page state, not URL.
  const [dateFrom, setDateFrom] = useState<string | undefined>(undefined)
  const [dateTo, setDateTo] = useState<string | undefined>(undefined)
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  const [sort, setSort] = useState<SortKey>('hosts-desc')
  const [view, setView] = useState<ViewMode>('table')
  const [summary, setSummary] = useState<PortSummaryRow[]>([])
  const [summaryError, setSummaryError] = useState('')
  const [summaryLoading, setSummaryLoading] = useState(false)
  const [devices, setDevices] = useState<Device[]>([])
  const [selected, setSelected] = useState<PortGroup | null>(null)
  const { push } = useToast()
  const [exportBusy, setExportBusy] = useState(false)
  // 1.10.6: detail panel starts COLLAPSED. Opening a port row expands
  // it (the click is an explicit request for that port's detail).
  const [detailsOpen, setDetailsOpen] = useState<boolean>(() => {
    try {
      return localStorage.getItem(PORT_DETAIL_KEY) === 'true'
    } catch {
      return false
    }
  })
  useEffect(() => {
    try {
      localStorage.setItem(PORT_DETAIL_KEY, detailsOpen ? 'true' : 'false')
    } catch {
      // Storage unavailable: the panel still works for the session.
    }
  }, [detailsOpen])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const groupQuery = useCallback(
    (extra?: Record<string, string | number | undefined>) => {
      const portNum = portFilter.trim() === '' ? undefined : Number(portFilter)
      return buildQuery({
        port: portNum !== undefined && !Number.isNaN(portNum) ? portNum : undefined,
        service: serviceFilter || undefined,
        device_id: deviceFilter || undefined,
        state: stateFilter || undefined,
        search: search || undefined,
        protocol: protocolFilter || undefined,
        asset_class: assetClass || undefined,
        tag: tagFilter || undefined,
        // 1.22.0: ports first seen in this range.
        from: dateFrom || undefined,
        to: dateTo || undefined,
        ...extra,
      })
    },
    [portFilter, serviceFilter, deviceFilter, stateFilter, search, protocolFilter, assetClass, tagFilter, dateFrom, dateTo],
  )

  // 1.10.6: CSV export — the same filter query the list uses, so the
  // file holds exactly the rows the filters match (not just the
  // visible page). GET /ports/export takes the same params as
  // GET /ports, minus pagination.
  async function exportCsv() {
    setExportBusy(true)
    try {
      const { blob, filename } = await api.download(`/ports/export${groupQuery()}`)
      saveBlob(blob, filename)
      push('success', `Exported ports to ${filename}`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setExportBusy(false)
    }
  }

  const load = useCallback(() => {
    setLoading(true)
    api
      .get<PortGroupsResponse>(
        `/ports/by-port${groupQuery({ sort, skip: page * GROUP_LIMIT, limit: GROUP_LIMIT, hosts_limit: HOSTS_PREVIEW })}`,
      )
      .then((d) => {
        setGroups(asArray<PortGroup>((d as unknown as PortGroupsResponse).groups))
        setTotalGroups((d as unknown as PortGroupsResponse).total_groups ?? 0)
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [groupQuery, sort, page])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  // Keep the URL in step with the filters (shareable / refreshable
  // filtered view), mirroring Vulnerabilities.
  useEffect(() => {
    const next = new URLSearchParams()
    if (portFilter.trim()) next.set('port', portFilter.trim())
    if (serviceFilter.trim()) next.set('service', serviceFilter.trim())
    if (deviceFilter) next.set('device_id', deviceFilter)
    if (stateFilter) next.set('state', stateFilter)
    if (protocolFilter) next.set('protocol', protocolFilter)
    if (search.trim()) next.set('search', search.trim())
    if (assetClass) next.set('asset_class', assetClass)
    if (tagFilter) next.set('tag', tagFilter)
    if (next.toString() !== params.toString()) setParams(next, { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [portFilter, serviceFilter, deviceFilter, stateFilter, protocolFilter, search, assetClass, tagFilter])

  // Summary by port reads the SAME endpoint as the grouped table
  // (/ports/by-port, state=open, all groups) — the two views cannot
  // disagree because they share one source. limit must stay within
  // the endpoint's cap (le=100): limit=500 422s and the summary
  // never renders (1.17.10). hosts_limit caps at 500, so 500 is fine.
  const loadSummary = useCallback(() => {
    setSummaryLoading(true)
    setSummaryError('')
    api
      .get<PortGroupsResponse>(`/ports/by-port${buildQuery({ state: 'open', sort: 'hosts-desc', limit: 100, hosts_limit: 500, from: dateFrom || undefined, to: dateTo || undefined })}`)
      .then((d) => {
        const gs = asArray<PortGroup>((d as unknown as PortGroupsResponse).groups)
        setSummary(
          gs.map((g) => ({
            port: g.port,
            protocol: g.protocol,
            service_name: g.service_name,
            count: g.host_count,
            hosts: g.hosts.map((h) => h.ip),
          })),
        )
      })
      .catch((e) => setSummaryError(getErrorMessage(e)))
      .finally(() => setSummaryLoading(false))
  }, [dateFrom, dateTo])

  useEffect(() => {
    if (view === 'summary') loadSummary()
  }, [view, loadSummary])

  // Device lookup for the device filter dropdown.
  useEffect(() => {
    api
      .get('/devices?skip=0&limit=500')
      .then((d) => setDevices(asArray<Device>(d)))
      .catch(() => setDevices([]))
  }, [])

  // A10 option lists for the class/tag filters.
  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
  }, [])

  const deviceByIp = useMemo(() => {
    const m = new Map<string, Device>()
    for (const d of devices) m.set(d.ip, d)
    return m
  }, [devices])

  /** Hosts to show for a group: the full list once fetched, else the preview. */
  const hostsFor = useCallback(
    (g: PortGroup) => fullHosts[groupKey(g)] ?? g.hosts,
    [fullHosts],
  )

  function toggleGroup(g: PortGroup) {
    const key = groupKey(g)
    setSelected(g)
    // Selecting a port is a request for its detail — open the panel.
    setDetailsOpen(true)
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
    // Expanding a group with more hosts than the preview fetches the
    // full host list for that one group (server-side, one group only).
    if (!expanded.has(key) && g.host_count > g.hosts.length && !fullHosts[key]) {
      setLoadingFullHosts(key)
      api
        .get<PortGroupsResponse>(
          `/ports/by-port${groupQuery({
            port: g.port,
            protocol: g.protocol.toLowerCase(),
            service: g.service_name ?? undefined,
            sort,
            limit: 1,
            hosts_limit: 500,
          })}`,
        )
        .then((d) => {
          const fetched = asArray<PortGroup>((d as unknown as PortGroupsResponse).groups).find(
            (x) => groupKey(x) === key,
          )
          if (fetched) setFullHosts((prev) => ({ ...prev, [key]: fetched.hosts }))
        })
        .catch(() => undefined)
        .finally(() => setLoadingFullHosts(''))
    }
  }

  /** Clicking a summary row drills into the grouped view for that port. */
  function drillSummaryRow(row: PortSummaryRow) {
    setPortFilter(String(row.port))
    setProtocolFilter(row.protocol.toLowerCase())
    setSearch('')
    setPage(0)
    setView('table')
    setSelected(null)
  }

  /** Detail panel: narrow the grouped view to just this port. */
  function filterToGroup(g: PortGroup) {
    setPortFilter(String(g.port))
    setProtocolFilter(g.protocol.toLowerCase())
    setPage(0)
    setSelected(null)
  }

  function changeFilter(setter: (v: string) => void) {
    return (v: string) => {
      setter(v)
      setPage(0)
      setSelected(null)
    }
  }

  function clearFilters() {
    setPortFilter('')
    setServiceFilter('')
    setDeviceFilter('')
    setStateFilter('')
    setProtocolFilter('')
    setSearch('')
    setAssetClass('')
    setTagFilter('')
    setDateFrom(undefined)
    setDateTo(undefined)
    setPage(0)
    setSelected(null)
  }

  const filtersActive =
    portFilter !== '' || serviceFilter !== '' || deviceFilter !== '' || stateFilter !== '' || protocolFilter !== '' || search !== '' || assetClass !== '' || tagFilter !== '' || dateFrom !== undefined || dateTo !== undefined
  const pageCount = Math.max(1, Math.ceil(totalGroups / GROUP_LIMIT))
  const showingFrom = totalGroups === 0 ? 0 : page * GROUP_LIMIT + 1
  const showingTo = Math.min(totalGroups, (page + 1) * GROUP_LIMIT)
  const selectedHosts = selected ? hostsFor(selected) : []

  return (
    <div>
      <PageHeader
        title="Port Explorer"
        sub="Hosts grouped by discovered port — expand a port to see its hosts"
        actions={<><HelpGuideLink guideId="port-explorer" />{
          <Button variant="secondary" disabled={exportBusy} onClick={() => void exportCsv()}>
            {exportBusy ? 'Exporting…' : 'Export CSV'}
          </Button>
        }</>}
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <input
          aria-label="Search ports or services"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          placeholder="Search port or service…"
          value={search}
          onChange={(e) => changeFilter(setSearch)(e.target.value)}
        />
        <input
          aria-label="Filter by port number"
          inputMode="numeric"
          className="w-32 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          placeholder="Port number…"
          value={portFilter}
          onChange={(e) => changeFilter(setPortFilter)(e.target.value.replace(/[^0-9]/g, ''))}
        />
        <input aria-label="Filter by service" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Service name…" value={serviceFilter} onChange={(e) => changeFilter(setServiceFilter)(e.target.value)} />
        <select aria-label="Filter by device" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={deviceFilter} onChange={(e) => changeFilter(setDeviceFilter)(e.target.value)}>
          <option value="">All devices</option>
          {devices.map((d) => (
            <option key={String(d.id)} value={String(d.id)}>{d.hostname || d.ip} ({d.ip})</option>
          ))}
        </select>
        <select aria-label="Filter by state" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={stateFilter} onChange={(e) => changeFilter(setStateFilter)(e.target.value)}>
          <option value="">All states</option>
          <option value="open">Open</option>
          <option value="closed">Closed</option>
          <option value="filtered">Filtered</option>
        </select>
        <select aria-label="Filter by protocol" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={protocolFilter} onChange={(e) => changeFilter(setProtocolFilter)(e.target.value)}>
          <option value="">All protocols</option>
          <option value="tcp">TCP</option>
          <option value="udp">UDP</option>
        </select>
        {/* A10: ports on devices in this class / with this tag. */}
        <select aria-label="Filter by asset class" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={assetClass} onChange={(e) => changeFilter(setAssetClass)(e.target.value)}>
          <option value="">All asset classes</option>
          {assetClasses.map((c) => (
            <option key={c.id} value={c.name}>{c.name}</option>
          ))}
        </select>
        <select aria-label="Filter by tag" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={tagFilter} onChange={(e) => changeFilter(setTagFilter)(e.target.value)}>
          <option value="">All tags</option>
          {allTags.map((t) => (
            <option key={t.id} value={t.name}>{t.name} ({t.device_count})</option>
          ))}
        </select>
        <select aria-label="Sort port groups" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={sort} onChange={(e) => { setSort(e.target.value as SortKey); setPage(0) }}>
          <option value="hosts-desc">Most hosts first</option>
          <option value="port-asc">Port ↑</option>
          <option value="port-desc">Port ↓</option>
          <option value="service-asc">Service A–Z</option>
        </select>
        <div className="flex overflow-hidden rounded-lg border border-slate-300 dark:border-slate-600" role="group" aria-label="Port view">
          <button
            type="button"
            onClick={() => setView('table')}
            aria-pressed={view === 'table'}
            className={`px-3 py-2 text-sm ${view === 'table' ? 'bg-teal-600 text-white' : 'bg-white dark:bg-slate-800'}`}
          >
            Grouped by port
          </button>
          <button
            type="button"
            onClick={() => setView('summary')}
            aria-pressed={view === 'summary'}
            className={`px-3 py-2 text-sm ${view === 'summary' ? 'bg-teal-600 text-white' : 'bg-white dark:bg-slate-800'}`}
          >
            Summary by port
          </button>
        </div>
        {/* 1.22.0: date filter — ports first seen in this range. */}
        <DateRangePicker
          label="Ports first seen in this range"
          from={dateFrom ?? null}
          to={dateTo ?? null}
          onChange={({ from: f, to: t }) => { setDateFrom(f); setDateTo(t); setPage(0) }}
        />
        {filtersActive && (
          <Button variant="secondary" onClick={clearFilters}>Clear filters</Button>
        )}
      </div>

      {view === 'summary' ? (
        <Card>
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
            <div>
              <h3 className="text-base font-semibold">Ports by host count</h3>
              <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">Open ports grouped by port, protocol and service — click a row to drill into its hosts.</p>
            </div>
            <Button variant="secondary" onClick={loadSummary}>Refresh</Button>
          </div>
          {summaryError ? (
            <div className="px-5 py-4"><ErrorBox message={summaryError} onRetry={loadSummary} /></div>
          ) : summaryLoading ? (
            <Skeleton className="m-5 h-64" />
          ) : summary.length === 0 ? (
            <EmptyState title="No open ports yet" sub="Run a scan to discover open ports." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                    <th className="px-5 py-3">Port</th>
                    <th className="px-4 py-3">Protocol</th>
                    <th className="px-4 py-3">Service</th>
                    <th className="px-4 py-3">Hosts</th>
                    <th className="px-4 py-3">Host IPs</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.map((row) => (
                    <tr
                      key={`${row.port}-${row.protocol}-${row.service_name ?? ''}`}
                      onClick={() => drillSummaryRow(row)}
                      className="cursor-pointer border-b border-slate-100 last:border-0 hover:bg-teal-50 dark:border-slate-800 dark:hover:bg-teal-950"
                    >
                      <td className="px-5 py-3 font-mono font-medium">{row.port}</td>
                      <td className="px-4 py-3 uppercase">{row.protocol}</td>
                      <td className="px-4 py-3">{row.service_name || '—'}</td>
                      <td className="px-4 py-3 tabular-nums">{row.count}</td>
                      <td className="px-4 py-3 font-mono text-xs">
                        {row.hosts.map((ip) => {
                          const host = deviceByIp.get(ip)
                          return (
                            <span key={ip} className="mr-2 inline-flex items-center gap-1">
                              {host ? (
                                <Link
                                  to={`/devices/${host.id}`}
                                  onClick={(e) => e.stopPropagation()}
                                  className="hover:text-teal-600"
                                >
                                  {host.hostname || ip}
                                </Link>
                              ) : (
                                <span>{ip}</span>
                              )}
                              <IntelButton target={ip} kind="ip" />
                            </span>
                          )
                        })}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-5">
          <div className={detailsOpen ? 'lg:col-span-3' : 'lg:col-span-5'}>
            {error ? (
              <ErrorBox message={error} onRetry={load} />
            ) : loading ? (
              <Skeleton className="h-64" />
            ) : groups.length === 0 ? (
              <Card>
                <EmptyState
                  title="No ports found"
                  sub={filtersActive ? 'No ports match the current filters.' : 'Run a scan to discover open ports.'}
                  action={filtersActive ? <Button variant="secondary" onClick={clearFilters}>Clear filters</Button> : undefined}
                />
              </Card>
            ) : (
              <Card>
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                        <th className="px-4 py-3">Port</th>
                        <th className="px-4 py-3">Protocol</th>
                        <th className="px-4 py-3">Service</th>
                        <th className="px-4 py-3">Hosts</th>
                        <th className="px-4 py-3">States</th>
                      </tr>
                    </thead>
                    <tbody>
                      {groups.map((g) => {
                        const key = groupKey(g)
                        const isOpen = expanded.has(key)
                        const isSelected = selected !== null && groupKey(selected) === key
                        const hosts = hostsFor(g)
                        const states = [...new Set(hosts.map((h) => h.state))]
                        return (
                          <FragmentRow
                            key={key}
                            g={g}
                            isOpen={isOpen}
                            isSelected={isSelected}
                            hosts={hosts}
                            states={states}
                            loadingFull={loadingFullHosts === key}
                            onToggle={() => toggleGroup(g)}
                          />
                        )
                      })}
                    </tbody>
                  </table>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200 px-4 py-3 text-xs text-slate-500 dark:border-slate-800">
                  <span>
                    Showing {showingFrom}–{showingTo} of {totalGroups} port groups
                  </span>
                  <span className="flex gap-2">
                    <Button variant="secondary" onClick={() => setPage((p) => Math.max(0, p - 1))} disabled={page === 0}>
                      Previous
                    </Button>
                    <span className="self-center">Page {page + 1} of {pageCount}</span>
                    <Button variant="secondary" onClick={() => setPage((p) => Math.min(pageCount - 1, p + 1))} disabled={page >= pageCount - 1}>
                      Next
                    </Button>
                  </span>
                </div>
              </Card>
            )}
          </div>
          {detailsOpen ? (
            <Card className="p-5 lg:col-span-2">
              <div className="flex items-start justify-between gap-2">
                <h2 className="text-base font-semibold">Port detail</h2>
                <Button variant="secondary" onClick={() => setDetailsOpen(false)} aria-label="Collapse port detail">
                  Hide
                </Button>
              </div>
            {selected ? (
              <div className="mt-3 text-sm">
                <p className="font-mono text-2xl font-bold">{selected.port}/{selected.protocol}</p>
                <dl className="mt-3 grid gap-2">
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Service</dt><dd className="font-medium">{selected.service_name || '—'}</dd></div>
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Product</dt><dd>{selectedHosts[0]?.service_product || '—'}</dd></div>
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Version</dt><dd>{selectedHosts[0]?.service_version || '—'}</dd></div>
                  <div className="flex justify-between gap-2"><dt className="text-slate-500">Hosts</dt><dd className="font-medium tabular-nums">{selected.host_count}</dd></div>
                </dl>
                <div className="mt-4">
                  <Button variant="secondary" onClick={() => filterToGroup(selected)}>
                    Show only this port
                  </Button>
                </div>
                <h3 className="mt-5 font-medium">Hosts with this port ({selectedHosts.length}{selected.host_count > selectedHosts.length ? ` of ${selected.host_count}` : ''})</h3>
                {selectedHosts.length ? (
                  <ul className="mt-2 space-y-1">
                    {selectedHosts.map((h) => (
                      <li key={h.device_id} className="flex items-center justify-between gap-2 rounded bg-slate-100 px-2 py-1.5 text-xs dark:bg-slate-800">
                        <Link to={`/devices/${h.device_id}`} className="font-mono font-medium hover:text-teal-600">
                          {h.hostname || h.ip}
                          {h.hostname && <span className="ml-2 text-slate-500">{h.ip}</span>}
                        </Link>
                        <Badge color={statusColor(h.state)}>{h.state}</Badge>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-2 text-xs text-slate-500">No hosts recorded for this port.</p>
                )}
              </div>
            ) : (
              <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">Select a port group to see its service, product, version and hosts.</p>
            )}
            </Card>
          ) : (
            <Card className="p-3 lg:col-span-5">
              <button
                type="button"
                onClick={() => setDetailsOpen(true)}
                aria-label="Expand port detail"
                className="flex w-full items-center justify-between gap-2 text-left text-sm text-slate-600 hover:text-slate-900 dark:text-slate-300 dark:hover:text-white"
              >
                <span>
                  <span className="font-semibold">Port detail</span>
                  <span className="text-slate-500 dark:text-slate-400"> — collapsed. Expand to see the selected port&apos;s service, product, version and hosts.</span>
                </span>
                <span aria-hidden="true">▸</span>
              </button>
            </Card>
          )}
        </div>
      )}
    </div>
  )
}

function FragmentRow({
  g,
  isOpen,
  isSelected,
  hosts,
  states,
  loadingFull,
  onToggle,
}: {
  g: PortGroup
  isOpen: boolean
  isSelected: boolean
  hosts: PortGroup['hosts']
  states: string[]
  loadingFull: boolean
  onToggle: () => void
}) {
  return (
    <>
      <tr
        onClick={onToggle}
        className={`cursor-pointer border-b border-slate-100 hover:bg-teal-50 dark:border-slate-800 dark:hover:bg-teal-950 ${isSelected ? 'bg-teal-50 dark:bg-teal-950' : ''}`}
      >
        <td className="px-4 py-3 font-mono font-medium">
          <span className="mr-2 inline-block w-4 text-slate-400">{isOpen ? '▾' : '▸'}</span>
          {g.port}
        </td>
        <td className="px-4 py-3 uppercase">{g.protocol}</td>
        <td className="px-4 py-3">{g.service_name || '—'}</td>
        <td className="px-4 py-3 tabular-nums">
          {g.host_count} host{g.host_count === 1 ? '' : 's'}
        </td>
        <td className="px-4 py-3">
          {states.map((s) => (
            <Badge key={s} color={statusColor(s)}>{s}</Badge>
          ))}
        </td>
      </tr>
      {isOpen && (
        <tr className="border-b border-slate-100 dark:border-slate-800">
          <td colSpan={5} className="bg-slate-50 px-4 py-2 dark:bg-slate-900">
            {loadingFull ? (
              <p className="py-2 text-xs text-slate-500">Loading all hosts…</p>
            ) : (
              <ul className="space-y-1">
                {hosts.map((h) => (
                  <li key={h.device_id} className="flex items-center justify-between gap-2 rounded bg-white px-2 py-1.5 text-xs dark:bg-slate-800">
                    <Link to={`/devices/${h.device_id}`} onClick={(e) => e.stopPropagation()} className="font-mono font-medium hover:text-teal-600">
                      {h.hostname || h.ip}
                      {h.hostname && <span className="ml-2 text-slate-500">{h.ip}</span>}
                    </Link>
                    <span className="flex items-center gap-2">
                      {h.service_product && <span className="text-slate-500">{h.service_product}{h.service_version ? ` ${h.service_version}` : ''}</span>}
                      <Badge color={statusColor(h.state)}>{h.state}</Badge>
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {g.host_count > hosts.length && !loadingFull && (
              <p className="mt-1 text-xs text-slate-500">Showing {hosts.length} of {g.host_count} hosts.</p>
            )}
          </td>
        </tr>
      )}
    </>
  )
}

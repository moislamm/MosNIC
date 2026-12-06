import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, asArray, buildQuery, getErrorMessage, saveBlob } from '../api/client'
import type { Device, PortRow, ServiceRow } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton, Spinner, statusColor, useToast } from '../components/ui'
import DateRangePicker from '../components/DateRangePicker'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

const COLORS = ['#0d9488', '#0ea5e9', '#f59e0b', '#8b5cf6', '#ef4444', '#22c55e', '#ec4899', '#64748b']

type SortKey = 'count-desc' | 'count-asc' | 'name-asc' | 'name-desc'

/** Hosts running one service, derived from real /ports rows joined to /devices. */
interface ServiceHosts {
  loading: boolean
  error: string
  /** Distinct devices running the service, with their port rows. */
  hosts: { device: Device; ports: PortRow[] }[]
}

export default function ServiceDiscovery() {
  const [params, setParams] = useSearchParams()
  const [services, setServices] = useState<ServiceRow[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  // Search / selected service initialise from the URL so dashboard
  // links such as /services?service=ssh land pre-filtered / drilled-in.
  const [search, setSearch] = useState(params.get('search') || '')
  const [sort, setSort] = useState<SortKey>('count-desc')
  // 1.22.0: date filter on Port.first_seen. GET /services has no
  // filterable timestamp, so the services list itself stays
  // unfiltered; the date applies to the ports query (the hosts shown
  // for a service are only those with ports first seen in range).
  const [dateFrom, setDateFrom] = useState<string | undefined>(undefined)
  const [dateTo, setDateTo] = useState<string | undefined>(undefined)
  // Service currently drilled into (via chart bar, card, or detail close).
  const [selected, setSelected] = useState<string | null>(params.get('service') || null)
  const [drill, setDrill] = useState<Record<string, ServiceHosts>>({})
  // Services whose drill-down was loaded AFTER the devices list arrived.
  // A drill loaded while devices were still empty can legitimately show
  // zero hosts, so it must be re-run once devices arrive (see effect below).
  const drillLoadedWithDevices = useRef(new Set<string>())
  const { push } = useToast()
  const [exportBusy, setExportBusy] = useState(false)

  // 1.10.6: CSV export of the service list (service + host count),
  // honouring the search box — the same substring the page filters
  // by client-side, applied server-side by GET /services/export.
  // Host-level detail for one service is the Port Explorer export
  // with ?service=<name>&state=open.
  async function exportCsv() {
    setExportBusy(true)
    try {
      const { blob, filename } = await api.download(`/services/export${buildQuery({ search: search.trim() || undefined })}`)
      saveBlob(blob, filename)
      push('success', `Exported services to ${filename}`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setExportBusy(false)
    }
  }

  useEffect(() => {
    api
      .get('/services')
      // Backend returns {service, count} per row — never {name, count}.
      .then((d) =>
        setServices(
          asArray<ServiceRow>(d)
            .filter((s) => s.service)
            .sort((a, b) => b.count - a.count),
        ),
      )
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    // Device lookup so the drill-down can show real hostnames/IPs for a
    // service — GET /ports returns only device_id.
    api
      .get('/devices?skip=0&limit=500')
      .then((d) => setDevices(asArray<Device>(d)))
      .catch(() => setDevices([]))
  }, [])

  // Keep the URL in step with the search / selection (shareable /
  // refreshable filtered view), mirroring Vulnerabilities.
  useEffect(() => {
    const next = new URLSearchParams()
    if (search.trim()) next.set('search', search.trim())
    if (selected) next.set('service', selected)
    if (next.toString() !== params.toString()) setParams(next, { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, selected])

  const deviceById = useMemo(() => {
    const m = new Map<string, Device>()
    for (const d of devices) m.set(String(d.id), d)
    return m
  }, [devices])

  /** Load the hosts/ports for one service from GET /ports (open rows only). */
  const loadDrill = useCallback(
    (service: string) => {
      setDrill((prev) => ({ ...prev, [service]: { loading: true, error: '', hosts: prev[service]?.hosts ?? [] } }))
      api
        .get(`/ports${buildQuery({ service, state: 'open', limit: 500, from: dateFrom || undefined, to: dateTo || undefined })}`)
        .then((d) => {
          // Backend `service=` is a substring match; keep only exact hits.
          const rows = asArray<PortRow>(d).filter(
            (p) => (p.service_name || '').toLowerCase() === service.toLowerCase(),
          )
          const byDevice = new Map<string, { device: Device; ports: PortRow[] }>()
          for (const p of rows) {
            const host = p.device_id ? deviceById.get(String(p.device_id)) : undefined
            if (!host) continue
            const entry = byDevice.get(String(host.id)) ?? { device: host, ports: [] }
            entry.ports.push(p)
            byDevice.set(String(host.id), entry)
          }
          const hosts = [...byDevice.values()].sort((a, b) => (a.device.hostname || a.device.ip).localeCompare(b.device.hostname || b.device.ip))
          if (deviceById.size > 0) drillLoadedWithDevices.current.add(service)
          setDrill((prev) => ({ ...prev, [service]: { loading: false, error: '', hosts } }))
        })
        .catch((e) =>
          setDrill((prev) => ({ ...prev, [service]: { loading: false, error: getErrorMessage(e), hosts: [] } })),
        )
    },
    [deviceById, dateFrom, dateTo],
  )

  function selectService(service: string) {
    const next = selected === service ? null : service
    setSelected(next)
    if (next && devices.length > 0 && !drill[next]) loadDrill(next)
  }

  // If a service was selected before /devices finished loading, its
  // drill-down ran against an empty device map — re-run it once devices
  // arrive. The ref guard prevents re-running a genuine zero-host result.
  useEffect(() => {
    if (
      selected &&
      devices.length > 0 &&
      !drillLoadedWithDevices.current.has(selected) &&
      !drill[selected]?.loading
    ) {
      loadDrill(selected)
    }
  }, [selected, devices, drill, loadDrill])

  // 1.22.0: a changed date range re-runs the drill-down for the
  // selected service, so its hosts are the in-range ones.
  useEffect(() => {
    if (selected) {
      drillLoadedWithDevices.current.delete(selected)
      loadDrill(selected)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dateFrom, dateTo])

  const visibleServices = useMemo(() => {
    const q = search.trim().toLowerCase()
    const filtered = q ? services.filter((s) => s.service.toLowerCase().includes(q)) : services
    const sorted = [...filtered]
    switch (sort) {
      case 'count-asc':
        sorted.sort((a, b) => a.count - b.count)
        break
      case 'name-asc':
        sorted.sort((a, b) => a.service.localeCompare(b.service))
        break
      case 'name-desc':
        sorted.sort((a, b) => b.service.localeCompare(a.service))
        break
      default:
        sorted.sort((a, b) => b.count - a.count)
    }
    return sorted
  }, [services, search, sort])

  if (error) return <ErrorBox message={error} onRetry={() => window.location.reload()} />
  if (loading) {
    return (
      <div>
        <PageHeader title="Service Discovery" sub="Services detected across the network"
          actions={<HelpGuideLink guideId="service-discovery" />}
        />
        <Skeleton className="h-80" />
      </div>
    )
  }

  const chartData = visibleServices.slice(0, 12).map((s) => ({ service: s.service, count: s.count }))
  const selectedDrill = selected ? drill[selected] : undefined
  const searchActive = search.trim() !== ''

  return (
    <div>
      <PageHeader
        title="Service Discovery"
        sub="Services detected across the network"
        actions={<><HelpGuideLink guideId="service-discovery" />{
          <Button variant="secondary" disabled={exportBusy} onClick={() => void exportCsv()}>
            {exportBusy ? 'Exporting…' : 'Export CSV'}
          </Button>
        }</>}
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <input
          aria-label="Search services"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          placeholder="Search services…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select
          aria-label="Sort services"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          value={sort}
          onChange={(e) => setSort(e.target.value as SortKey)}
        >
          <option value="count-desc">Most hosts first</option>
          <option value="count-asc">Fewest hosts first</option>
          <option value="name-asc">Name A–Z</option>
          <option value="name-desc">Name Z–A</option>
        </select>
        {/* 1.22.0: date filter — services with ports first seen in
          * this range. The services list has no date of its own, so
          * the range narrows the hosts shown for a service. */}
        <DateRangePicker
          label="Services with ports first seen in this range"
          from={dateFrom ?? null}
          to={dateTo ?? null}
          onChange={({ from: f, to: t }) => { setDateFrom(f); setDateTo(t) }}
        />
        {selected && (
          <Button variant="secondary" onClick={() => setSelected(null)}>
            Clear selection ({selected})
          </Button>
        )}
      </div>
      {services.length === 0 ? (
        <Card><EmptyState title="No services discovered yet" sub="Run a scan with service detection enabled." /></Card>
      ) : visibleServices.length === 0 ? (
        <Card>
          <EmptyState
            title="No services match"
            sub={`No service name contains "${search.trim()}".`}
            action={searchActive ? <Button variant="secondary" onClick={() => setSearch('')}>Clear search</Button> : undefined}
          />
        </Card>
      ) : (
        <>
          <Card>
            <CardHeader title="Top services" sub="By number of hosts exposing the service — click a bar to drill in" />
            <div className="h-80 w-full p-4">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chartData} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} />
                  <XAxis dataKey="service" tick={{ fontSize: 12 }} stroke="#94a3b8" interval={0} angle={-20} textAnchor="end" height={60} />
                  <YAxis allowDecimals={false} tick={{ fontSize: 12 }} stroke="#94a3b8" />
                  <Tooltip />
                  <Bar dataKey="count" name="Hosts" cursor="pointer">
                    {chartData.map((d, i) => (
                      <Cell
                        key={d.service}
                        fill={COLORS[i % COLORS.length]}
                        fillOpacity={selected === d.service ? 1 : selected ? 0.35 : 1}
                        stroke={selected === d.service ? '#0f766e' : undefined}
                        strokeWidth={selected === d.service ? 2 : 0}
                        onClick={() => selectService(d.service)}
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </Card>

          {selected && (
            <Card className="mt-4">
              <CardHeader
                title={`Hosts running ${selected}`}
                sub={
                  selectedDrill?.loading
                    ? 'Loading hosts…'
                    : selectedDrill
                      ? `${selectedDrill.hosts.length} host${selectedDrill.hosts.length === 1 ? '' : 's'} with this service open`
                      : ''
                }
                actions={<Button variant="secondary" onClick={() => setSelected(null)}>Close</Button>}
              />
              {selectedDrill?.loading ? (
                <div className="flex items-center gap-2 px-5 py-6 text-sm text-slate-500"><Spinner /> Loading hosts…</div>
              ) : selectedDrill?.error ? (
                <div className="px-5 py-4"><ErrorBox message={selectedDrill.error} onRetry={() => loadDrill(selected)} /></div>
              ) : selectedDrill && selectedDrill.hosts.length === 0 ? (
                <div className="px-5 py-4"><EmptyState title="No hosts found" sub={`No device currently has ${selected} open (the service count may come from closed/filtered rows).`} /></div>
              ) : selectedDrill ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                        <th className="px-5 py-3">Host</th>
                        <th className="px-4 py-3">IP Address</th>
                        <th className="px-4 py-3">OS</th>
                        <th className="px-4 py-3">Port(s)</th>
                        <th className="px-4 py-3">Product / Version</th>
                        <th className="px-4 py-3">Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {selectedDrill.hosts.map(({ device, ports }) => (
                        <tr key={String(device.id)} className="border-b border-slate-100 last:border-0 hover:bg-teal-50 dark:border-slate-800 dark:hover:bg-teal-950">
                          <td className="px-5 py-3 font-medium">
                            <Link to={`/devices/${device.id}`} className="hover:text-teal-600">{device.hostname || device.ip}</Link>
                          </td>
                          <td className="px-4 py-3 font-mono text-xs">{device.ip}</td>
                          <td className="px-4 py-3">{device.os_name || 'Unknown'}</td>
                          <td className="px-4 py-3 font-mono text-xs">
                            {ports.map((p) => `${p.port}/${p.protocol}`).join(', ')}
                          </td>
                          <td className="px-4 py-3 text-xs">
                            {ports.map((p) => [p.service_product, p.service_version].filter(Boolean).join(' ') || '—').join('; ')}
                          </td>
                          <td className="px-4 py-3"><Badge color={statusColor(device.status)}>{device.status}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : null}
            </Card>
          )}

          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {visibleServices.map((s) => {
              const isSelected = selected === s.service
              return (
                <button
                  key={s.service}
                  type="button"
                  onClick={() => selectService(s.service)}
                  aria-pressed={isSelected}
                  className={`rounded-xl border bg-white p-5 text-left shadow-sm transition-colors dark:bg-slate-900 ${
                    isSelected
                      ? 'border-teal-600 ring-2 ring-teal-500'
                      : 'border-slate-200 hover:border-teal-500 dark:border-slate-800'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="font-mono text-base font-semibold">{s.service}</h3>
                    <Badge color="teal">{s.count} host{s.count === 1 ? '' : 's'}</Badge>
                  </div>
                  <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                    {isSelected ? 'Selected — hosts shown above' : 'Click to see the hosts running this service'}
                  </p>
                </button>
              )
            })}
          </div>
        </>
      )}
    </div>
  )
}

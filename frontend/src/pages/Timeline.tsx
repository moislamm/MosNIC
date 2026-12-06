import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, asArray, buildQuery, getErrorMessage } from '../api/client'
import type { Device, TimelineEntry, TimelineResponse } from '../api/types'
import { TIMELINE_TYPES, TIMELINE_TYPE_LABELS } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Pagination, Skeleton, formatDateTime } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

const PAGE_SIZE = 25

function severityColor(sev: string | null | undefined): 'red' | 'orange' | 'amber' | 'blue' | 'slate' {
  switch ((sev || '').toLowerCase()) {
    case 'critical':
      return 'red'
    case 'high':
      return 'orange'
    case 'medium':
      return 'amber'
    case 'low':
      return 'blue'
    default:
      return 'slate'
  }
}

function typeColor(type: string): 'green' | 'red' | 'blue' | 'amber' | 'orange' | 'slate' {
  if (type === 'new_device') return 'amber'
  if (type === 'port_opened' || type === 'scan_completed') return 'green'
  if (type === 'port_closed' || type === 'host_lost' || type === 'scan_failed') return 'red'
  if (type === 'new_finding') return 'orange'
  return 'blue'
}

export default function Timeline() {
  const [entries, setEntries] = useState<TimelineEntry[]>([])
  const [summary, setSummary] = useState<Record<string, number>>({})
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [type, setType] = useState('')
  const [from, setFrom] = useState('')
  const [to, setTo] = useState('')
  const [page, setPage] = useState(1)
  // Device picker: the backend filter takes a device id, so the picker
  // is fed by the real device list, narrowed by typed text.
  const [devices, setDevices] = useState<Device[]>([])
  const [deviceSearch, setDeviceSearch] = useState('')
  const [deviceId, setDeviceId] = useState('')

  useEffect(() => {
    api
      .get('/devices?skip=0&limit=500')
      .then((d) => setDevices(asArray<Device>(d)))
      .catch(() => setDevices([]))
  }, [])

  const deviceOptions = useMemo(() => {
    const q = deviceSearch.trim().toLowerCase()
    const list = q
      ? devices.filter(
          (d) =>
            d.ip.toLowerCase().includes(q) ||
            (d.hostname || '').toLowerCase().includes(q),
        )
      : devices
    return list.slice(0, 50)
  }, [devices, deviceSearch])

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    api
      .get<TimelineResponse>(
        `/timeline${buildQuery({
          type: type || undefined,
          device_id: deviceId || undefined,
          from: from || undefined,
          to: to || undefined,
          skip: (page - 1) * PAGE_SIZE,
          limit: PAGE_SIZE,
        })}`,
      )
      .then((body) => {
        setEntries(body.entries || [])
        setSummary(body.summary?.counts || {})
        setTotal(body.total ?? body.entries?.length ?? 0)
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [type, deviceId, from, to, page])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  function clearFilters() {
    setType('')
    setFrom('')
    setTo('')
    setDeviceId('')
    setDeviceSearch('')
    setPage(1)
  }

  const filtersActive = type !== '' || from !== '' || to !== '' || deviceId !== ''
  const selectedDevice = deviceId ? devices.find((d) => String(d.id) === deviceId) : undefined

  return (
    <div>
      <PageHeader
        title="Timeline"
        sub="Every change on the network — new devices, port changes, scans and findings, newest first"
        actions={<HelpGuideLink guideId="timeline" />}
      />
      <Card className="mb-4 p-4">
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Filtered period view: the counts below cover the selected dates. This is not a
          point-in-time inventory snapshot — it lists the changes recorded in that period.
          Run a scan to record new changes.
        </p>
        <div className="mt-3 flex flex-wrap items-end gap-2">
          <label className="text-sm">
            <span className="mb-1 block font-medium">Event type</span>
            <select
              aria-label="Filter by event type"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={type}
              onChange={(e) => { setType(e.target.value); setPage(1) }}
            >
              <option value="">All types</option>
              {TIMELINE_TYPES.map((t) => (
                <option key={t} value={t}>{TIMELINE_TYPE_LABELS[t] || t}</option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium">Device</span>
            <input
              aria-label="Search device by IP or hostname"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
              placeholder="Search IP or hostname…"
              value={deviceSearch}
              onChange={(e) => setDeviceSearch(e.target.value)}
            />
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium">Device (pick one)</span>
            <select
              aria-label="Filter by device"
              className="max-w-72 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={deviceId}
              onChange={(e) => { setDeviceId(e.target.value); setPage(1) }}
            >
              <option value="">All devices</option>
              {deviceOptions.map((d) => (
                <option key={String(d.id)} value={String(d.id)}>
                  {d.ip}{d.hostname ? ` (${d.hostname})` : ''}
                </option>
              ))}
            </select>
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium">From</span>
            <input
              type="date"
              aria-label="From date"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={from}
              onChange={(e) => { setFrom(e.target.value); setPage(1) }}
            />
          </label>
          <label className="text-sm">
            <span className="mb-1 block font-medium">To</span>
            <input
              type="date"
              aria-label="To date"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={to}
              onChange={(e) => { setTo(e.target.value); setPage(1) }}
            />
          </label>
          {filtersActive && (
            <Button variant="secondary" onClick={clearFilters}>Clear filters</Button>
          )}
        </div>
        {selectedDevice && (
          <p className="mt-2 text-sm">
            Showing changes for{' '}
            <Link to={`/devices/${selectedDevice.id}`} className="font-medium text-teal-600 hover:underline">
              {selectedDevice.ip}{selectedDevice.hostname ? ` (${selectedDevice.hostname})` : ''}
            </Link>
          </p>
        )}
      </Card>

      {!loading && !error && Object.keys(summary).length > 0 && (
        <Card className="mb-4 p-4">
          <h2 className="text-sm font-semibold">Period summary — {total} change{total === 1 ? '' : 's'} in range</h2>
          <div className="mt-2 flex flex-wrap gap-2">
            {Object.entries(summary)
              .sort((a, b) => b[1] - a[1])
              .map(([t, n]) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => { setType(t); setPage(1) }}
                  className="rounded-full border border-slate-300 px-3 py-1 text-xs font-medium hover:border-teal-600 hover:text-teal-600 dark:border-slate-600"
                  title={`Filter to ${TIMELINE_TYPE_LABELS[t] || t}`}
                >
                  {TIMELINE_TYPE_LABELS[t] || t}: {n}
                </button>
              ))}
          </div>
        </Card>
      )}

      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : entries.length === 0 ? (
        <Card>
          <EmptyState
            title="No changes recorded yet"
            sub={
              filtersActive
                ? 'No changes match the current filters — widen the date range or clear the filters.'
                : 'Nothing has been recorded yet. Run a scan to discover devices: new devices, port changes and findings will appear here as the timeline fills in.'
            }
            action={
              filtersActive ? (
                <Button variant="secondary" onClick={clearFilters}>Clear filters</Button>
              ) : (
                <Link to="/scans/new">
                  <Button>New Scan</Button>
                </Link>
              )
            }
          />
        </Card>
      ) : (
        <Card>
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {entries.map((e) => (
              <li key={String(e.id)} className="flex items-start gap-3 px-5 py-3 text-sm">
                <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full bg-teal-600" aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <p className="font-medium">{e.title}</p>
                  {e.detail && e.detail !== e.title && (
                    <p className="truncate text-xs text-slate-500 dark:text-slate-400">{e.detail}</p>
                  )}
                  <p className="mt-1 flex flex-wrap gap-2 text-xs">
                    {e.device_id && (
                      <Link to={`/devices/${e.device_id}`} className="font-medium text-teal-600 hover:underline">
                        View device →
                      </Link>
                    )}
                    {e.scan_id && (
                      <Link to={`/scans/${e.scan_id}`} className="font-medium text-teal-600 hover:underline">
                        View scan →
                      </Link>
                    )}
                  </p>
                </div>
                <span className="flex shrink-0 flex-col items-end gap-1">
                  <Badge color={typeColor(e.type)}>{TIMELINE_TYPE_LABELS[e.type] || e.type}</Badge>
                  {e.severity && <Badge color={severityColor(e.severity)}>{e.severity}</Badge>}
                  <span className="text-xs text-slate-500">{formatDateTime(e.timestamp)}</span>
                </span>
              </li>
            ))}
          </ul>
          <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
        </Card>
      )}
    </div>
  )
}

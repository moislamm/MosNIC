import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { getErrorMessage, saveBlob } from '../api/client'
import {
  bulkDeleteTrafficRollups, createTrafficCollector, deleteTrafficCollector,
  exportTrafficRollups, getDeviceTraffic, getTrafficApplications, getTrafficDomains,
  getTrafficOverview, getTrafficStatus, ignoreUnidentifiedDevice, listTrafficCollectors,
  listTrafficRollups, listUnidentifiedDevices, rotateTrafficCollectorToken,
  runTrafficAggregate,
  type TrafficApp, type TrafficCollector, type TrafficDomain, type TrafficOverview,
  type TrafficRollup, type TrafficStatus, type TrafficUnidentified,
} from '../api/traffic'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { GenericBarChart, GenericLineChart } from '../components/Charts'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { useAuth } from '../context/AuthContext'

/** Traffic (NetFlow / sFlow / IPFIX) (1.30.5, netflow-brief.md):
 *  your own devices' flows, rolled up every 5 minutes — top
 *  talkers, applications, domains, unidentified devices, collectors.
 *  Rollups only: no raw flow record is ever shown or exported.
 *
 *  Plain-language notes (brief §4.2/§4.3):
 *  - An app name marked "(port guess)" is a guess from the port
 *    number only — it was not observed. "observed (Suricata)" means
 *    a Suricata record saw the same connection in the same 5 minutes.
 *    "Unknown" is an honest answer, not a gap to hide.
 *  - A domain is shown only when a DNS answer or a TLS SNI matched
 *    the flow in the same 5 minutes; unmatched flows show the bare
 *    IP. Full URLs are never shown: once a connection is secure,
 *    everything after the domain is encrypted.
 *  - Unidentified devices are review-first: nothing here is added
 *    to the inventory automatically. Scan an address to bring it
 *    in, or ignore it. */

function fmtBytes(n?: number | null): string {
  if (n === undefined || n === null) return '—'
  if (n < 1024) return `${n} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB']
  let v = n
  let u = -1
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u += 1 }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[u]}`
}

function fmtPct(n?: number | null): string {
  if (n === undefined || n === null) return '—'
  return `${(n * 100).toFixed(1)}%`
}

/** 1.30.8: a flow count that is genuinely unknown shows '—', never
 *  a fabricated number — and never crashes the page. Before this,
 *  `{a.flow_count.toLocaleString(...)}` in the Applications tab
 *  threw on the `undefined` the backend returned (overview()
 *  built top_apps without flow_count), tripping the ErrorBoundary
 *  every time the tab opened. */
function fmtCount(n?: number | null): string {
  if (n === undefined || n === null) return '—'
  return n.toLocaleString('en-GB')
}

const HOURS_OPTIONS = [1, 6, 24, 72, 168]
const OWNERSHIP_LABELS: Record<string, string> = {
  internal: 'Internal', outbound: 'Outbound', inbound: 'Inbound', unknown: 'Unknown',
}

type Tab = 'overview' | 'explorer' | 'applications' | 'domains' | 'collectors'

export default function Traffic() {
  const [tab, setTab] = useState<Tab>('overview')
  const [status, setStatus] = useState<TrafficStatus | null>(null)
  const [overview, setOverview] = useState<TrafficOverview | null>(null)
  const [unidentified, setUnidentified] = useState<TrafficUnidentified[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [hours, setHours] = useState(24)
  const { push } = useToast()
  const { hasPermission, isAdmin } = useAuth()
  const canManage = hasPermission('traffic.manage')
  const canDelete = canManage && isAdmin

  const load = useCallback(() => {
    setLoading(true)
    Promise.all([
      getTrafficStatus().then(setStatus),
      getTrafficOverview(hours).then(setOverview),
      listUnidentifiedDevices(hours).then(setUnidentified),
    ])
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [hours])
  useEffect(() => { load() }, [load])

  async function runAction(label: string, fn: () => Promise<unknown>, doneMsg?: string) {
    setBusy(true)
    try { await fn(); push('success', doneMsg ?? `${label} done.`); load() }
    catch (e) { push('error', getErrorMessage(e)) }
    finally { setBusy(false) }
  }

  const enabled = status?.enabled ?? false
  const diskGuard = status?.disk_guard
  const tabs: { id: Tab; label: string }[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'explorer', label: 'Flow Explorer' },
    { id: 'applications', label: 'Applications' },
    { id: 'domains', label: 'Domains' },
    { id: 'collectors', label: 'Collectors' },
  ]

  return (
    <div className="space-y-4">
      <PageHeader title="Traffic" sub="NetFlow / sFlow / IPFIX flows from your own network — rolled up every 5 minutes, never kept raw past a week."
        actions={<HelpGuideLink guideId="traffic" />}
      />
      {error && <ErrorBox message={error} onRetry={load} />}
      {loading && !status ? (
        <Skeleton className="h-64" />
      ) : status && (
        <>
          {!enabled && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 dark:border-amber-800 dark:bg-amber-950 px-4 py-3 text-sm text-amber-900 dark:text-amber-200">
              Traffic is off. Turn it on in <Link to="/settings#section-traffic" className="font-medium underline">System settings (Traffic section)</Link> — until then the listener
              and the aggregator are both stopped, and this page shows history only.
            </div>
          )}
          {diskGuard && diskGuard.level === 2 && (
            <div className="rounded-lg border border-red-300 bg-red-50 dark:border-red-800 dark:bg-red-950 px-4 py-3 text-sm text-red-900 dark:text-red-200">
              Intake is paused — disk is critically low (disk guard level 2). Free disk space, then the aggregator resumes automatically.
            </div>
          )}
          {diskGuard && diskGuard.level === 1 && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 dark:border-amber-800 dark:bg-amber-950 px-4 py-3 text-sm text-amber-900 dark:text-amber-200">
              Disk is low (disk guard level 1) — raw flow records are not being written, but rollups continue. Free space to resume raw intake.
            </div>
          )}
          <Card>
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
              <span>Status: <Badge color={enabled ? 'green' : 'slate'}>{enabled ? 'On' : 'Off'}</Badge></span>
              <span>Listener: <Badge color={status.listener_on ? 'green' : 'slate'}>{status.listener_on ? 'Listening' : 'Stopped'}</Badge></span>
              <span>Flows last hour: <strong>{status.flows_last_hour ?? '—'}</strong></span>
              <span>5-min rollups: <strong>{status.rollups_5m ?? '—'}</strong></span>
              <span>Last aggregation: <strong>{status.last_aggregation ? formatDateTime(status.last_aggregation) : '—'}</strong></span>
              <span>Ports: <strong>{(status.ports ?? []).join(', ') || '—'}</strong></span>
              {status.ioc_matching_note && <span className="text-slate-500 dark:text-slate-400">{status.ioc_matching_note}</span>}
              {canManage && (
                <Button className="px-2 py-1 text-xs" variant="secondary" disabled={busy || !enabled}
                  onClick={() => void runAction('Aggregation run', runTrafficAggregate, 'Aggregation queued — it runs on the worker; the last-run time updates when it finishes.')}>
                  Run aggregation now
                </Button>
              )}
            </div>
          </Card>
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex rounded-lg border border-slate-300 dark:border-slate-600 overflow-hidden">
              {tabs.map((t) => (
                <button key={t.id} type="button" onClick={() => setTab(t.id)}
                  className={`px-3 py-2 text-sm ${tab === t.id ? 'bg-teal-600 text-white' : 'bg-white dark:bg-slate-800 hover:bg-slate-100 dark:hover:bg-slate-700'}`}>
                  {t.label}
                </button>
              ))}
            </div>
            <label className="ml-auto flex items-center gap-2 text-sm">
              Range
              <select className={inputCls} value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                {HOURS_OPTIONS.map((h) => (
                  <option key={h} value={h}>{h === 1 ? 'Last hour' : h === 24 ? 'Last 24 hours' : h === 168 ? 'Last 7 days' : `Last ${h} hours`}</option>
                ))}
              </select>
            </label>
          </div>
          {tab === 'overview' && overview && (
            <OverviewTab overview={overview} unidentified={unidentified} onChanged={load} canManage={canManage} />
          )}
          {tab === 'explorer' && (
            <ExplorerTab hours={hours} canDelete={canDelete} />
          )}
          {tab === 'applications' && (
            <ApplicationsTab hours={hours} />
          )}
          {tab === 'domains' && (
            <DomainsTab hours={hours} />
          )}
          {tab === 'collectors' && (
            <CollectorsTab canManage={canManage} />
          )}
        </>
      )}
    </div>
  )
}

function OverviewTab({ overview, unidentified, onChanged, canManage }: {
  overview: TrafficOverview
  unidentified: TrafficUnidentified[]
  onChanged: () => void
  canManage: boolean
}) {
  const { push } = useToast()
  const [busyIp, setBusyIp] = useState<string | null>(null)

  async function ignore(ip: string) {
    setBusyIp(ip)
    try { await ignoreUnidentifiedDevice(ip); push('success', `${ip} ignored.`); onChanged() }
    catch (e) { push('error', getErrorMessage(e)) }
    finally { setBusyIp(null) }
  }

  return (
    <div className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card><div className="text-xs uppercase tracking-wide text-slate-500">Total bytes</div><div className="text-2xl font-semibold">{fmtBytes(overview.total_bytes)}</div></Card>
        <Card><div className="text-xs uppercase tracking-wide text-slate-500">Total packets</div><div className="text-2xl font-semibold">{overview.total_packets.toLocaleString('en-GB')}</div></Card>
        <Card><div className="text-2xl font-semibold">{overview.total_flows.toLocaleString('en-GB')}</div><div className="text-xs uppercase tracking-wide text-slate-500">Flows</div></Card>
        <Card><div className="text-xs uppercase tracking-wide text-slate-500">Rollup rows</div><div className="text-2xl font-semibold">{overview.rollup_rows.toLocaleString('en-GB')}</div></Card>
      </div>
      {overview.series.length > 0 && (
        <Card><CardHeader title="Traffic over time" /><div className="p-5">
          <GenericLineChart data={overview.series.map((p) => ({ date: p.bucket, value: p.bytes }))} name="Bytes" />
        </div></Card>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card><CardHeader title="Top talkers (by bytes)" /><div className="p-5">
          {overview.top_talkers.length === 0 ? <EmptyState title="No talkers in this period" /> : (
            <>
              <GenericBarChart data={overview.top_talkers.slice(0, 8).map((t) => ({ label: t.device_name || t.src_ip, value: t.bytes }))} />
              <table className="mt-2 w-full text-sm">
                <thead><tr className="text-left text-slate-500"><th className="py-1">Source</th><th>Device</th><th className="text-right">Bytes</th><th className="text-right">Flows</th></tr></thead>
                <tbody>
                  {overview.top_talkers.map((t) => (
                    <tr key={t.src_ip} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-1 font-mono">{t.device_id
                        ? <Link to={`/devices/${t.device_id}`} className="text-teal-700 hover:underline dark:text-teal-300">{t.src_ip}</Link>
                        : t.src_ip}</td>
                      <td>{t.device_name || 'unknown'}</td>
                      <td className="text-right">{fmtBytes(t.bytes)}</td>
                      <td className="text-right">{t.flow_count.toLocaleString('en-GB')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div></Card>
        <Card><CardHeader title="Top applications (by bytes)" /><div className="p-5">
          {overview.top_apps.length === 0 ? <EmptyState title="No applications in this period" /> : (
            <table className="w-full text-sm">
              <thead><tr className="text-left text-slate-500"><th className="py-1">Application</th><th>How labelled</th><th className="text-right">Bytes</th><th className="text-right">Share</th></tr></thead>
              <tbody>
                {overview.top_apps.map((a) => (
                  <tr key={a.app_label} className="border-t border-slate-200 dark:border-slate-700">
                    <td className="py-1">{a.app_label}</td>
                    <td>{a.app_source || '—'}</td>
                    <td className="text-right">{fmtBytes(a.bytes)}</td>
                    <td className="text-right">{fmtPct(a.share)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            {fmtBytes(overview.unknown_app_bytes)} ({fmtPct(overview.total_bytes ? overview.unknown_app_bytes / overview.total_bytes : 0)}) of bytes are still “Unknown” — no port guess and no Suricata label matched.
          </p>
        </div></Card>
      </div>
      <Card><CardHeader title="Top domains (matched flows only)" /><div className="p-5">
        {overview.top_domains.length === 0 ? <EmptyState title="No domains matched in this period" /> : (
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Domain</th><th>Learned via</th><th className="text-right">Bytes</th><th className="text-right">Share</th></tr></thead>
            <tbody>
              {overview.top_domains.map((d) => (
                <tr key={d.domain} className="border-t border-slate-200 dark:border-slate-700">
                  <td className="py-1">{d.domain}</td>
                  <td>{d.domain_source || '—'}</td>
                  <td className="text-right">{fmtBytes(d.bytes)}</td>
                  <td className="text-right">{fmtPct(d.share)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div></Card>
      <Card><CardHeader title={`Unidentified devices (${unidentified.length})`} /><div className="p-5">
        <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
          Addresses seen in traffic that are not in the inventory. Review-first: nothing here is added to the inventory
          automatically — scan an address to bring it in, or ignore it.
        </p>
        {unidentified.length === 0 ? <EmptyState title="No unidentified devices in this period" /> : (
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">IP</th><th>First seen</th><th>Last seen</th><th className="text-right">Bytes</th><th>Top ports</th><th /></tr></thead>
            <tbody>
              {unidentified.map((u) => (
                <tr key={u.ip} className="border-t border-slate-200 dark:border-slate-700">
                  <td className="py-1 font-mono">{u.ip}</td>
                  <td>{u.first_seen ? formatDateTime(u.first_seen) : '—'}</td>
                  <td>{u.last_seen ? formatDateTime(u.last_seen) : '—'}</td>
                  <td className="text-right">{fmtBytes(u.bytes)}</td>
                  <td>{(u.top_ports || []).join(', ') || '—'}</td>
                  <td className="text-right space-x-2">
                    <Link to="/scans/new" className="text-teal-700 hover:underline dark:text-teal-300">Scan to add</Link>
                    {canManage && (
                      <Button className="px-2 py-1 text-xs" variant="secondary" disabled={busyIp === u.ip} onClick={() => void ignore(u.ip)}>
                        Ignore
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div></Card>
    </div>
  )
}

function ExplorerTab({ hours, canDelete }: { hours: number; canDelete: boolean }) {
  const [rows, setRows] = useState<TrafficRollup[]>([])
  const [total, setTotal] = useState<number | null>(null)
  const [page, setPage] = useState(1)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [filters, setFilters] = useState({ src_ip: '', dst_ip: '', domain: '', app: '', dst_port: '', protocol: '', ownership: '', q: '' })
  const { push } = useToast()
  const limit = 50

  const load = useCallback(() => {
    setLoading(true)
    const params: Record<string, string | number> = { hours, skip: (page - 1) * limit, limit }
    for (const [k, v] of Object.entries(filters)) if (v) params[k] = k === 'dst_port' || k === 'protocol' ? Number(v) : v
    listTrafficRollups(params)
      .then((r) => { setRows(r.items); setTotal(r.total) })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [hours, page, filters])
  useEffect(() => { load() }, [load])
  useEffect(() => { setPage(1) }, [hours, filters])

  const pages = total === null ? null : Math.max(1, Math.ceil(total / limit))

  async function doExport(format: 'csv' | 'json') {
    setBusy(true)
    try {
      const params: Record<string, string | number> = { hours }
      for (const [k, v] of Object.entries(filters)) if (v) params[k] = k === 'dst_port' || k === 'protocol' ? Number(v) : v
      const { blob, filename } = await exportTrafficRollups(params, format)
      saveBlob(blob, filename)
      push('success', `Exported ${filename}.`)
    } catch (e) { push('error', getErrorMessage(e)) }
    finally { setBusy(false) }
  }

  async function doDelete() {
    setBusy(true)
    try {
      const r = await bulkDeleteTrafficRollups({ ids: [...selected], confirmation: 'DELETE' })
      push('success', `Deleted ${r.deleted} rollup row${r.deleted === 1 ? '' : 's'}.`)
      setSelected(new Set())
      setConfirmDelete(false)
      load()
    } catch (e) { push('error', getErrorMessage(e)) }
    finally { setBusy(false) }
  }

  const setF = (k: keyof typeof filters) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setFilters((f) => ({ ...f, [k]: e.target.value }))
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n })

  return (
    <div className="space-y-4">
      <Card>
        <div className="grid gap-2 md:grid-cols-4">
          <Field label="Search"><input className={inputCls} placeholder="IP, domain or app" value={filters.q} onChange={setF('q')} /></Field>
          <Field label="Source IP"><input className={inputCls} placeholder="192.168.…" value={filters.src_ip} onChange={setF('src_ip')} /></Field>
          <Field label="Destination IP"><input className={inputCls} placeholder="203.0.113.…" value={filters.dst_ip} onChange={setF('dst_ip')} /></Field>
          <Field label="Domain"><input className={inputCls} placeholder="example.com" value={filters.domain} onChange={setF('domain')} /></Field>
          <Field label="Application"><input className={inputCls} placeholder="HTTPS" value={filters.app} onChange={setF('app')} /></Field>
          <Field label="Destination port"><input className={inputCls} type="number" placeholder="443" value={filters.dst_port} onChange={setF('dst_port')} /></Field>
          <Field label="Protocol"><input className={inputCls} type="number" placeholder="6 = TCP, 17 = UDP" value={filters.protocol} onChange={setF('protocol')} /></Field>
          <Field label="Ownership">
            <select className={inputCls} value={filters.ownership} onChange={setF('ownership')}>
              <option value="">Any</option>
              {Object.entries(OWNERSHIP_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </Field>
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button className="px-2 py-1 text-xs" variant="secondary" disabled={busy} onClick={() => void doExport('csv')}>Export CSV</Button>
          <Button className="px-2 py-1 text-xs" variant="secondary" disabled={busy} onClick={() => void doExport('json')}>Export JSON</Button>
          {canDelete && selected.size > 0 && (
            <Button className="px-2 py-1 text-xs" variant="danger" disabled={busy} onClick={() => setConfirmDelete(true)}>
              Delete {selected.size} selected
            </Button>
          )}
          <span className="ml-auto text-sm text-slate-500 dark:text-slate-400">
            {total === null ? '' : `${total.toLocaleString('en-GB')} rows · page ${page}${pages ? ` of ${pages}` : ''}`}
          </span>
        </div>
      </Card>
      {error && <ErrorBox message={error} onRetry={load} />}
      {loading ? <Skeleton className="h-64" /> : rows.length === 0 ? (
        <EmptyState title="No flows in this period" />
      ) : (
        <Card>
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500">
              {canDelete && <th className="py-1"><input type="checkbox" aria-label="Select all on page"
                checked={rows.length > 0 && rows.every((r) => selected.has(r.id))}
                onChange={(e) => setSelected(e.target.checked ? new Set(rows.map((r) => r.id)) : new Set())} /></th>}
              <th>Bucket</th><th>Source</th><th>Destination</th><th>Port</th><th>Proto</th><th>App</th><th>Domain</th><th>Ownership</th>
              <th className="text-right">Bytes</th><th className="text-right">Flows</th>
            </tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-t border-slate-200 dark:border-slate-700">
                  {canDelete && <td className="py-1"><input type="checkbox" aria-label={`Select ${r.id}`} checked={selected.has(r.id)} onChange={() => toggle(r.id)} /></td>}
                  <td className="py-1 font-mono text-xs">{formatDateTime(r.bucket_5m)}</td>
                  <td className="font-mono">{r.src_device_id
                    ? <Link to={`/devices/${r.src_device_id}`} className="text-teal-700 hover:underline dark:text-teal-300">{r.src_ip}</Link>
                    : r.src_ip}</td>
                  <td className="font-mono">{r.dst_ip || '—'}</td>
                  <td>{r.dst_port ?? '—'}</td>
                  <td>{r.protocol ?? '—'}</td>
                  <td>{r.app_label || 'Unknown'}{r.app_source ? ` (${r.app_source})` : ''}</td>
                  <td>{r.domain || '—'}{r.domain_source ? ` (${r.domain_source})` : ''}</td>
                  <td>{r.ownership ? OWNERSHIP_LABELS[r.ownership] ?? r.ownership : '—'}</td>
                  <td className="text-right">{fmtBytes(r.bytes)}</td>
                  <td className="text-right">{r.flow_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {pages !== null && pages > 1 && (
            <div className="mt-3 flex items-center gap-2">
              <Button className="px-2 py-1 text-xs" variant="secondary" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</Button>
              <span className="text-sm">Page {page} of {pages}</span>
              <Button className="px-2 py-1 text-xs" variant="secondary" disabled={page >= pages} onClick={() => setPage(page + 1)}>Next</Button>
            </div>
          )}
        </Card>
      )}
      {confirmDelete && (
        <ConfirmDialog
          open
          title={`Delete ${selected.size} rollup row${selected.size === 1 ? '' : 's'}?`}
          message="Rollups are summaries — deleting them removes that history from reports and the explorer. Raw flow records are unaffected. This cannot be undone."
          confirmLabel="Delete rollups"
          requireType="DELETE"
          requireTypeHint="Type DELETE to confirm"
          onClose={() => setConfirmDelete(false)}
          onConfirm={() => void doDelete()}
        />
      )}
    </div>
  )
}

export function ApplicationsTab({ hours }: { hours: number }) {
  const [apps, setApps] = useState<TrafficApp[]>([])
  const [unknownShare, setUnknownShare] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    setLoading(true)
    getTrafficApplications(hours)
      .then((r) => { setApps(r.applications); setUnknownShare(r.unknown_app_share) })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [hours])
  useEffect(() => { load() }, [load])
  return (
    <Card><CardHeader title="Applications (ranked by bytes)" /><div className="p-5">
      <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
        “(port guess)” means the name came from the port number only and was not observed — a guess, labelled as one.
        “observed (Suricata)” means Suricata saw the same connection in the same 5 minutes. A guess never overrides an observed label.
      </p>
      {error && <ErrorBox message={error} onRetry={load} />}
      {loading ? <Skeleton className="h-64" /> : apps.length === 0 ? <EmptyState title="No applications in this period" /> : (
        <>
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Application</th><th>How labelled</th><th className="text-right">Bytes</th><th className="text-right">Flows</th><th className="text-right">Share</th></tr></thead>
            <tbody>
              {apps.map((a) => (
                <tr key={a.app_label} className="border-t border-slate-200 dark:border-slate-700">
                  <td className="py-1">{a.app_label}</td>
                  <td>{a.app_source || '—'}</td>
                  <td className="text-right">{fmtBytes(a.bytes)}</td>
                  <td className="text-right">{fmtCount(a.flow_count)}</td>
                  <td className="text-right">{fmtPct(a.share)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{fmtPct(unknownShare)} of bytes are still “Unknown”.</p>
        </>
      )}
    </div></Card>
  )
}

export function DomainsTab({ hours }: { hours: number }) {
  const [domains, setDomains] = useState<TrafficDomain[]>([])
  const [matchedNote, setMatchedNote] = useState<string | null>(null)
  const [urlNote, setUrlNote] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const load = useCallback(() => {
    setLoading(true)
    getTrafficDomains(hours)
      .then((r) => { setDomains(r.domains); setMatchedNote(r.matched_only_note ?? null); setUrlNote(r.url_limit_note ?? null) })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [hours])
  useEffect(() => { load() }, [load])
  return (
    <Card><CardHeader title="Domains (ranked by bytes)" /><div className="p-5">
      {matchedNote && <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">{matchedNote}</p>}
      {urlNote && <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">{urlNote}</p>}
      {error && <ErrorBox message={error} onRetry={load} />}
      {loading ? <Skeleton className="h-64" /> : domains.length === 0 ? <EmptyState title="No domains matched in this period" /> : (
        <table className="w-full text-sm">
          <thead><tr className="text-left text-slate-500"><th className="py-1">Domain</th><th>Learned via</th><th className="text-right">Bytes</th><th className="text-right">Flows</th><th className="text-right">Share</th></tr></thead>
          <tbody>
            {domains.map((d) => (
              <tr key={d.domain} className="border-t border-slate-200 dark:border-slate-700">
                <td className="py-1">{d.domain}</td>
                <td>{d.domain_source || '—'}</td>
                <td className="text-right">{fmtBytes(d.bytes)}</td>
                <td className="text-right">{fmtCount(d.flow_count)}</td>
                <td className="text-right">{fmtPct(d.share)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div></Card>
  )
}

function CollectorsTab({ canManage }: { canManage: boolean }) {
  const [collectors, setCollectors] = useState<TrafficCollector[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [name, setName] = useState('')
  const [kind, setKind] = useState('opnsense')
  const [shownToken, setShownToken] = useState<{ name: string; token: string } | null>(null)
  const [deleting, setDeleting] = useState<TrafficCollector | null>(null)
  const { push } = useToast()

  const load = useCallback(() => {
    setLoading(true)
    listTrafficCollectors()
      .then(setCollectors)
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])
  useEffect(() => { load() }, [load])

  async function create(e: FormEvent) {
    e.preventDefault()
    if (!name.trim()) return
    setBusy(true)
    try {
      const c = await createTrafficCollector({ name: name.trim(), kind })
      if (c.token) setShownToken({ name: c.name, token: c.token })
      setName('')
      push('success', `Collector ${c.name} created.`)
      load()
    } catch (err) { push('error', getErrorMessage(err)) }
    finally { setBusy(false) }
  }

  async function rotate(c: TrafficCollector) {
    setBusy(true)
    try {
      const r = await rotateTrafficCollectorToken(c.id)
      if (r.token) setShownToken({ name: r.name, token: r.token })
      push('success', `Token rotated for ${c.name}.`)
      load()
    } catch (err) { push('error', getErrorMessage(err)) }
    finally { setBusy(false) }
  }

  async function remove(c: TrafficCollector) {
    setBusy(true)
    try {
      await deleteTrafficCollector(c.id)
      push('success', `Collector ${c.name} deleted — its rollups were kept.`)
      setDeleting(null)
      load()
    } catch (err) { push('error', getErrorMessage(err)) }
    finally { setBusy(false) }
  }

  const kindLabel = (k: string) => ({ opnsense: 'OPNsense export', node: 'Remote node', agent: 'Agent feed' }[k] ?? k)

  return (
    <div className="space-y-4">
      {shownToken && (
        <div className="rounded-lg border border-teal-300 bg-teal-50 dark:border-teal-800 dark:bg-teal-950 px-4 py-3 text-sm">
          <p className="font-medium">Token for “{shownToken.name}” — shown once, copy it now:</p>
          <p className="mt-1 break-all font-mono text-xs">{shownToken.token}</p>
          <Button variant="secondary" className="mt-2 px-2 py-1 text-xs" onClick={() => setShownToken(null)}>I have saved it</Button>
        </div>
      )}
      <Card><CardHeader title="Collectors" /><div className="p-5">
        <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
          A collector is a source that sends 5-minute summaries here — the OPNsense exporter, a remote node, or an
          agent feed. Each has its own token (shown once, rotatable). The endpoint is LAN-only; MosNIC never opens
          an inbound port to the internet for it.
        </p>
        {error && <ErrorBox message={error} onRetry={load} />}
        {loading ? <Skeleton className="h-40" /> : collectors.length === 0 ? <EmptyState title="No collectors yet" /> : (
          <table className="w-full text-sm">
            <thead><tr className="text-left text-slate-500"><th className="py-1">Name</th><th>Kind</th><th>Status</th><th>Last seen</th><th className="text-right">Flows received</th><th>Token</th><th /></tr></thead>
            <tbody>
              {collectors.map((c) => (
                <tr key={c.id} className="border-t border-slate-200 dark:border-slate-700">
                  <td className="py-1 font-medium">{c.name}</td>
                  <td>{kindLabel(c.kind)}</td>
                  <td><Badge color={c.status === 'ok' ? 'green' : c.status === 'silent' ? 'amber' : 'slate'}>{c.status || '—'}</Badge></td>
                  <td>{c.last_seen_at ? formatDateTime(c.last_seen_at) : 'never'}</td>
                  <td className="text-right">{c.flows_received.toLocaleString('en-GB')}</td>
                  <td className="font-mono text-xs">{c.has_token ? 'set' : '—'}</td>
                  <td className="text-right space-x-2">
                    {canManage && (
                      <>
                        <Button className="px-2 py-1 text-xs" variant="secondary" disabled={busy} onClick={() => void rotate(c)}>Rotate token</Button>
                        <Button className="px-2 py-1 text-xs" variant="danger" disabled={busy} onClick={() => setDeleting(c)}>Delete</Button>
                      </>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div></Card>
      {canManage && (
        <Card><CardHeader title="Add a collector" /><div className="p-5">
          <form onSubmit={create} className="grid gap-2 md:grid-cols-3">
            <Field label="Name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="OPNsense" /></Field>
            <Field label="Kind">
              <select className={inputCls} value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="opnsense">OPNsense export</option>
                <option value="node">Remote node</option>
                <option value="agent">Agent feed</option>
              </select>
            </Field>
            <div className="flex items-end"><Button type="submit" disabled={busy || !name.trim()}>Create collector</Button></div>
          </form>
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
            The token is shown once after creation. Send 5-minute summary batches to POST /api/v1/traffic/collect with
            the token as a Bearer token — a batch that fails validation is rejected whole, with the offending row named.
          </p>
        </div></Card>
      )}
      <Card><CardHeader title="OPNsense setup (exporter)" /><div className="p-5">
        <ol className="list-decimal space-y-1 pl-5 text-sm">
          <li>In OPNsense: Services → NetFlow → enable the exporter.</li>
          <li>Pick the interfaces to export from — and the WAN interface, so NAT is accounted for.</li>
          <li>Version 5 or 9 (v9 also covers IPv6).</li>
          <li>Destinations: this host, ports 2055 (NetFlow), 6343 (sFlow) or 4739 (IPFIX) — whichever the exporter speaks.</li>
          <li>Egress only, and capture local traffic too, so LAN-to-LAN flows are seen.</li>
          <li>Back here: the Collectors list above shows flows arriving within a minute or two.</li>
        </ol>
        <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
          No plugin needed for the export itself. App names stay port-based guesses until a DPI source (ntopng, or
          Suricata app labels) is in place — the page says so on every row.
        </p>
      </div></Card>
      {deleting && (
        <ConfirmDialog
          open
          title={`Delete collector ${deleting.name}?`}
          message="The collector and its token stop working. Its rollups stay — deleting a collector never deletes traffic history."
          confirmLabel="Delete collector"
          onClose={() => setDeleting(null)}
          onConfirm={() => void remove(deleting)}
        />
      )}
    </div>
  )
}

/** Per-host traffic, for the device page (HostDetail.tsx). Reuses the
 *  same rollups — one host's top apps, top destinations and series. */
export function DeviceTrafficSection({ deviceId }: { deviceId: string }) {
  const [data, setData] = useState<Awaited<ReturnType<typeof getDeviceTraffic>> | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [hours, setHours] = useState(24)
  const load = useCallback(() => {
    setLoading(true)
    getDeviceTraffic(deviceId, hours)
      .then(setData)
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [deviceId, hours])
  useEffect(() => { load() }, [load])
  const total = data?.total_bytes ?? 0

  return (
    <Card><CardHeader title="Traffic" /><div className="p-5">
      <div className="mb-2 flex items-center gap-2 text-sm">
        <label className="flex items-center gap-2">
          Range
          <select className={inputCls} value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {HOURS_OPTIONS.map((h) => <option key={h} value={h}>{h === 1 ? 'Last hour' : h === 24 ? 'Last 24 hours' : h === 168 ? 'Last 7 days' : `Last ${h} hours`}</option>)}
          </select>
        </label>
        <Link to="/traffic" className="ml-auto text-teal-700 hover:underline dark:text-teal-300">Open Traffic</Link>
      </div>
      {error && <ErrorBox message={error} onRetry={load} />}
      {loading ? <Skeleton className="h-40" /> : !data || total === 0 ? (
        <EmptyState title="No traffic seen in this period" />
      ) : (
        <div className="space-y-3">
          <p className="text-sm">
            {fmtBytes(data.bytes_in)} in · {fmtBytes(data.bytes_out)} out · {fmtBytes(total)} total · {data.total_flows.toLocaleString('en-GB')} flows
          </p>
          {data.series.length > 0 && (
            <GenericLineChart data={data.series.map((p) => ({ date: p.bucket, value: p.bytes }))} name="Bytes" />
          )}
          <div className="grid gap-4 md:grid-cols-2">
            <div>
              <h4 className="mb-1 text-sm font-medium">Top applications</h4>
              <table className="w-full text-sm">
                <tbody>
                  {data.top_apps.map((a) => (
                    <tr key={a.app_label} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-1">{a.app_label}{a.app_source ? ` (${a.app_source})` : ''}</td>
                      <td className="text-right">{fmtBytes(a.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div>
              <h4 className="mb-1 text-sm font-medium">Top destinations</h4>
              <table className="w-full text-sm">
                <tbody>
                  {data.top_destinations.map((d) => (
                    <tr key={d.dst_ip} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-1 font-mono">{d.domain || d.dst_ip}</td>
                      <td className="text-right">{fmtBytes(d.bytes)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div></Card>
  )
}


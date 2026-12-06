/**
 * Config drift (1.29.0) — /config-drift. What changed on your network
 * gear since the approved baseline, in plain words.
 *
 * Two tabs: Findings (one row per drift, worst first, with the
 * redacted diff on expand) and Devices (per-device collection
 * status, collector pick, last collected, baseline). The diff the
 * backend returns is already secret-masked (§6.5) — the page never
 * unmasks anything.
 *
 * Approve / Dismiss buttons are HIDDEN — not just disabled — for
 * users without config.approve (manager+). Dismiss needs a reason.
 * Approving a change as the new baseline is a database-only action,
 * not a device write (Q15: read-only only).
 *
 * Deep-links: ?device=<id> (Vulnerabilities chip, HostDetail card),
 * ?severity=<severity>.
 */
import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  approveDriftFinding,
  dismissDriftFinding,
  getConfigDriftFinding,
  listConfigDriftDevices,
  listConfigDriftFindings,
  runConfigDrift,
  getErrorMessage,
} from '../api/client'
import type { ConfigDriftDevice, ConfigDriftFinding } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Pagination, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePermissions } from '../context/AuthContext'

const PAGE_SIZE = 50
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
const STATUSES = ['open', 'approved', 'dismissed'] as const

const SEV_BADGE: Record<string, 'red' | 'amber' | 'orange' | 'slate' | 'blue'> = {
  critical: 'red',
  high: 'amber',
  medium: 'orange',
  low: 'slate',
  info: 'blue',
}

const SEV_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
}

export default function ConfigDrift() {
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  const canApprove = hasPermission('config.approve')
  const canRun = hasPermission('config_drift.run')
  const [params, setParams] = useSearchParams()
  const initialDevice = params.get('device') || ''
  const initialSeverity = params.get('severity') || ''

  const [tab, setTab] = useState<'findings' | 'devices'>('findings')
  const [findings, setFindings] = useState<ConfigDriftFinding[]>([])
  const [total, setTotal] = useState(0)
  const [devices, setDevices] = useState<ConfigDriftDevice[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [disabled, setDisabled] = useState(false)
  const [page, setPage] = useState(1)
  const [severityFilter, setSeverityFilter] = useState(
    SEVERITIES.includes(initialSeverity as (typeof SEVERITIES)[number]) ? initialSeverity : '',
  )
  const [statusFilter, setStatusFilter] = useState('open')
  const [deviceFilter, setDeviceFilter] = useState(initialDevice)
  const [fromFilter, setFromFilter] = useState('')
  const [toFilter, setToFilter] = useState('')
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [expanded, setExpanded] = useState<ConfigDriftFinding | null>(null)
  const [expanding, setExpanding] = useState(false)
  const [dismissReason, setDismissReason] = useState('')
  const [dismissingId, setDismissingId] = useState<string | null>(null)
  const [running, setRunning] = useState(false)
  const [runMsg, setRunMsg] = useState('')

  const loadFindings = useCallback(async () => {
    try {
      const { items, total: t } = await listConfigDriftFindings({
        device_id: deviceFilter || undefined,
        severity: severityFilter || undefined,
        status: statusFilter || undefined,
        from: fromFilter || undefined,
        to: toFilter || undefined,
        skip: (page - 1) * PAGE_SIZE,
        limit: PAGE_SIZE,
      })
      setFindings(items)
      setTotal(t ?? items.length)
      setError('')
      setDisabled(false)
    } catch (e) {
      const msg = getErrorMessage(e)
      if (/403|forbidden|disabled|off/i.test(msg)) setDisabled(true)
      else setError(msg)
    }
  }, [deviceFilter, severityFilter, statusFilter, fromFilter, toFilter, page])

  const loadDevices = useCallback(async () => {
    try {
      // One call covers the whole inventory (80 devices); the page
      // sums open_counts for the summary strip.
      const { items } = await listConfigDriftDevices({ skip: 0, limit: 500 })
      setDevices(items)
      setDisabled(false)
    } catch (e) {
      const msg = getErrorMessage(e)
      if (/403|forbidden|disabled|off/i.test(msg)) setDisabled(true)
      else setError(msg)
    }
  }, [])

  useEffect(() => {
    setLoading(true)
    Promise.all([loadFindings(), loadDevices()]).finally(() => setLoading(false))
  }, [loadFindings, loadDevices])

  function setFilter(fn: () => void) {
    setPage(1)
    fn()
  }

  function clearFilters() {
    setPage(1)
    setSeverityFilter('')
    setStatusFilter('open')
    setDeviceFilter('')
    setFromFilter('')
    setToFilter('')
    setParams({}, { replace: true })
  }

  // Summary strip: open findings by severity, summed from the
  // per-device open_counts (the findings list is paginated, so its
  // page cannot give totals).
  const openCounts: Record<string, number> = {}
  let devicesWithConfig = 0
  for (const d of devices) {
    if (d.last_collected_at) devicesWithConfig += 1
    for (const [sev, n] of Object.entries(d.open_counts ?? {})) {
      openCounts[sev] = (openCounts[sev] ?? 0) + n
    }
  }
  const openTotal = Object.values(openCounts).reduce((a, b) => a + b, 0)
  const filtersActive =
    severityFilter !== '' || statusFilter !== 'open' || deviceFilter !== '' || fromFilter !== '' || toFilter !== ''

  async function runCollection(deviceId?: string) {
    setRunning(true)
    setRunMsg('')
    try {
      const run = await runConfigDrift(deviceId)
      setRunMsg(
        run.status === 'running'
          ? 'Collection already running — this run joined it. Refresh in a minute to see the results.'
          : `Collection started (run ${String(run.id).slice(0, 8)}…). Refresh in a minute to see the results.`,
      )
      push('success', 'Collection started')
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setRunning(false)
    }
  }

  async function expandFinding(id: string) {
    if (expandedId === id) {
      setExpandedId(null)
      setExpanded(null)
      return
    }
    setExpandedId(id)
    setExpanding(true)
    try {
      const f = await getConfigDriftFinding(id)
      setExpanded(f)
    } catch (e) {
      push('error', getErrorMessage(e))
      setExpandedId(null)
    } finally {
      setExpanding(false)
    }
  }

  async function approve(id: string) {
    try {
      await approveDriftFinding(id)
      push('success', 'Change approved as the new baseline')
      setExpandedId(null)
      setExpanded(null)
      await Promise.all([loadFindings(), loadDevices()])
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function dismiss(id: string) {
    const reason = dismissReason.trim()
    if (!reason) {
      push('error', 'A reason is required to dismiss a finding')
      return
    }
    try {
      await dismissDriftFinding(id, reason)
      push('success', 'Finding dismissed')
      setDismissingId(null)
      setDismissReason('')
      setExpandedId(null)
      setExpanded(null)
      await Promise.all([loadFindings(), loadDevices()])
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  if (disabled) {
    return (
      <div>
        <PageHeader title="Config drift" sub="What changed on your network gear since the approved baseline."
          actions={<HelpGuideLink guideId="config-drift" />}
        />
        <Card>
          <EmptyState
            title="Config drift is off"
            sub="Config drift is off — enable it in Settings → Config drift. While it is off, no configs are collected and the drift endpoints stay closed."
            action={
              <Link to="/settings#section-config-drift">
                <Button variant="primary">Open Settings</Button>
              </Link>
            }
          />
        </Card>
      </div>
    )
  }

  return (
    <div>
      <PageHeader
        title="Config drift"
        sub="What changed on your network gear since the approved baseline."
        actions={<><HelpGuideLink guideId="config-drift" />{
          canRun ? (
            <Button variant="secondary" onClick={() => void runCollection()} disabled={running}>
              {running ? 'Starting…' : 'Run collection now'}
            </Button>
          ) : undefined
        }</>}
      />
      {error && <ErrorBox message={error} onRetry={() => { setLoading(true); Promise.all([loadFindings(), loadDevices()]).finally(() => setLoading(false)) }} />}
      {runMsg && <p className="mb-4 text-sm text-teal-700 dark:text-teal-300" role="status">{runMsg}</p>}

      {/* Summary strip: open findings by severity, each a filter chip. */}
      {loading && devices.length === 0 ? (
        <Skeleton className="mb-4 h-16" />
      ) : (
        <div className="mb-4 flex flex-wrap gap-2" role="group" aria-label="Filter by severity">
          {SEVERITIES.map((sev) => {
            const n = openCounts[sev] ?? 0
            const active = severityFilter === sev
            return (
              <button
                key={sev}
                type="button"
                onClick={() => setFilter(() => { setSeverityFilter(active ? '' : sev); setStatusFilter('open') })}
                aria-pressed={active}
                className={`rounded-full border px-3 py-1.5 text-sm font-medium capitalize transition-colors ${
                  active
                    ? 'border-teal-600 bg-teal-600 text-white'
                    : 'border-slate-300 bg-white text-slate-700 hover:border-teal-600 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200'
                }`}
              >
                {sev}: <span className="tabular-nums font-bold">{n}</span>
              </button>
            )
          })}
          <span className="ml-2 self-center text-sm text-slate-500 dark:text-slate-400">
            {openTotal} open drift finding{openTotal === 1 ? '' : 's'} · {devicesWithConfig} of {devices.length} devices have a stored config
          </span>
        </div>
      )}

      {/* Tabs */}
      <div className="mb-4 flex gap-2" role="tablist" aria-label="Config drift views">
        <Button variant={tab === 'findings' ? 'primary' : 'secondary'} onClick={() => setTab('findings')}>
          Findings ({total})
        </Button>
        <Button variant={tab === 'devices' ? 'primary' : 'secondary'} onClick={() => setTab('devices')}>
          Devices ({devices.length})
        </Button>
      </div>

      {tab === 'findings' ? (
        <>
          {/* Filters */}
          <Card className="mb-4 p-4">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <label className="text-sm">
                <span className="mb-1 block font-medium">Status</span>
                <select
                  aria-label="Filter by status"
                  className={inputCls}
                  value={statusFilter}
                  onChange={(e) => setFilter(() => setStatusFilter(e.target.value))}
                >
                  <option value="">All statuses</option>
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </label>
              <label className="text-sm">
                <span className="mb-1 block font-medium">From</span>
                <input
                  type="date"
                  aria-label="From date"
                  className={inputCls}
                  value={fromFilter}
                  onChange={(e) => setFilter(() => setFromFilter(e.target.value))}
                />
              </label>
              <label className="text-sm">
                <span className="mb-1 block font-medium">To</span>
                <input
                  type="date"
                  aria-label="To date"
                  className={inputCls}
                  value={toFilter}
                  onChange={(e) => setFilter(() => setToFilter(e.target.value))}
                />
              </label>
              <div className="text-sm">
                <span className="mb-1 block font-medium">Device</span>
                {deviceFilter ? (
                  <span className="inline-flex items-center gap-2 rounded-full border border-slate-300 px-3 py-1.5 dark:border-slate-600">
                    <span className="font-mono text-xs">{deviceFilter.slice(0, 8)}…</span>
                    <button type="button" className="text-teal-600 hover:underline dark:text-teal-400" onClick={() => setFilter(() => { setDeviceFilter(''); setParams({}, { replace: true }) })}>
                      Clear
                    </button>
                  </span>
                ) : (
                  <span className="text-slate-500 dark:text-slate-400">All devices</span>
                )}
              </div>
            </div>
            {filtersActive && (
              <div className="mt-3">
                <Button variant="secondary" onClick={clearFilters}>Clear filters</Button>
              </div>
            )}
          </Card>

          {loading ? (
            <Skeleton className="h-64" />
          ) : findings.length === 0 ? (
            <Card>
              <EmptyState
                title={filtersActive ? 'No drift matches these filters' : 'No drift found'}
                sub={
                  filtersActive
                    ? 'Try clearing a filter — dismissed and approved findings stay listed under their status.'
                    : 'Every collected config matches its approved baseline. Run a collection, or check that each device has a collector picked in Settings → Config drift.'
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
                      <th className="px-4 py-3">Severity</th>
                      <th className="px-4 py-3">What changed</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">First seen</th>
                      <th className="px-4 py-3">Last seen</th>
                      <th className="px-4 py-3">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...findings]
                      .sort((a, b) => (SEV_ORDER[a.severity] ?? 5) - (SEV_ORDER[b.severity] ?? 5))
                      .map((f) => (
                        <tr key={f.id} className="border-b border-slate-100 align-top last:border-0 dark:border-slate-800">
                          <td className="px-4 py-3">
                            {f.device_id ? (
                              <Link to={`/devices/${f.device_id}`} className="font-medium text-teal-600 hover:underline dark:text-teal-400">
                                {f.device}
                              </Link>
                            ) : (
                              <span>{f.device || 'device removed'}</span>
                            )}
                          </td>
                          <td className="px-4 py-3">
                            <Badge color={SEV_BADGE[f.severity] ?? 'slate'}>{f.severity}</Badge>
                          </td>
                          <td className="max-w-md px-4 py-3">{f.change_summary || '—'}</td>
                          <td className="px-4 py-3">
                            <Badge color={f.status === 'open' ? 'amber' : f.status === 'approved' ? 'green' : 'slate'}>{f.status}</Badge>
                            {f.status === 'dismissed' && f.dismiss_reason ? (
                              <span className="block text-xs text-slate-500 dark:text-slate-400">{f.dismiss_reason}</span>
                            ) : null}
                          </td>
                          <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500">{formatDateTime(f.first_seen)}</td>
                          <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500">{formatDateTime(f.last_seen)}</td>
                          <td className="whitespace-nowrap px-4 py-3">
                            <Button variant="ghost" onClick={() => void expandFinding(f.id)}>
                              {expandedId === f.id ? 'Hide diff' : 'View diff'}
                            </Button>
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>
              {/* Expanded diff viewer: redacted diff + scored parts.
                  The backend masks secrets before sending (§6.5); the
                  page never shows raw config text. */}
              {expandedId && (
                <div className="border-t border-slate-200 px-4 py-4 dark:border-slate-800">
                  {expanding || !expanded ? (
                    <Skeleton className="h-32" />
                  ) : (
                    <>
                      <p className="mb-2 text-sm font-medium">
                        {expanded.device} — {expanded.change_summary}
                      </p>
                      {expanded.scored_parts ? (
                        <p className="mb-3 text-xs text-slate-500 dark:text-slate-400">
                          What the change touches:{' '}
                          {Object.entries(expanded.scored_parts)
                            .filter(([, v]) => Array.isArray(v) && v.length > 0)
                            .map(([k, v]) => `${k} (${(v as unknown[]).length})`)
                            .join(', ') || 'nothing the scorer recognises — treated as medium'}
                        </p>
                      ) : null}
                      <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-lg bg-slate-50 p-4 font-mono text-xs dark:bg-slate-900">
                        {expanded.diff_text || 'No diff stored for this finding.'}
                      </pre>
                      {canApprove && expanded.status === 'open' && (
                        <div className="mt-4 flex flex-wrap items-center gap-3">
                          <Button variant="primary" onClick={() => void approve(expanded.id)}>
                            Approve as new baseline
                          </Button>
                          {dismissingId === expanded.id ? (
                            <>
                              <input
                                aria-label="Dismissal reason"
                                className={inputCls}
                                placeholder="Reason (required)…"
                                value={dismissReason}
                                onChange={(e) => setDismissReason(e.target.value)}
                              />
                              <Button variant="secondary" onClick={() => void dismiss(expanded.id)}>
                                Confirm dismiss
                              </Button>
                              <Button variant="ghost" onClick={() => { setDismissingId(null); setDismissReason('') }}>
                                Cancel
                              </Button>
                            </>
                          ) : (
                            <Button variant="secondary" onClick={() => setDismissingId(expanded.id)}>
                              Dismiss
                            </Button>
                          )}
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}
              <div className="flex items-center justify-between gap-3 px-4 py-3">
                <p className="text-sm text-slate-500 dark:text-slate-400">{total} finding{total === 1 ? '' : 's'}</p>
                <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
              </div>
            </Card>
          )}
        </>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  <th className="px-4 py-3">Device</th>
                  <th className="px-4 py-3">Collector</th>
                  <th className="px-4 py-3">Last collected</th>
                  <th className="px-4 py-3">Hash</th>
                  <th className="px-4 py-3">Baseline</th>
                  <th className="px-4 py-3">Open drift</th>
                  <th className="px-4 py-3">Collect</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => {
                  const open = Object.entries(d.open_counts ?? {}).filter(([, n]) => n > 0)
                  return (
                    <tr key={d.device_id} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                      <td className="px-4 py-3">
                        <Link to={`/devices/${d.device_id}`} className="font-mono font-medium text-teal-600 hover:underline dark:text-teal-400">
                          {d.ip || d.hostname || d.device_id}
                        </Link>
                        {d.hostname && d.ip ? <span className="block text-xs text-slate-500">{d.hostname}</span> : null}
                      </td>
                      <td className="px-4 py-3">
                        {d.collector_family ? (
                          <span>{d.collector_family}{d.method ? <span className="block text-xs text-slate-500">{d.method}</span> : null}</span>
                        ) : (
                          <span className="text-slate-500">
                            No collector picked
                            {d.suggestion ? <span className="block text-xs">Suggestion: {d.suggestion}</span> : null}
                          </span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-500">
                        {d.last_collected_at ? formatDateTime(d.last_collected_at) : 'Never'}
                        {d.collection_status && d.collection_status !== 'ok' ? <span className="block">Last run: {d.collection_status}</span> : null}
                      </td>
                      <td className="px-4 py-3 font-mono text-xs">{d.config_hash || '—'}</td>
                      <td className="px-4 py-3">{d.baseline || 'None yet'}</td>
                      <td className="px-4 py-3">
                        {open.length === 0 ? (
                          <span className="text-slate-500">None</span>
                        ) : (
                          open.map(([sev, n]) => (
                            <span key={sev} className="mr-2">
                              <Badge color={SEV_BADGE[sev] ?? 'slate'}>{sev}: {n}</Badge>
                            </span>
                          ))
                        )}
                      </td>
                      <td className="px-4 py-3">
                        {canRun && d.collector_family ? (
                          <Button variant="ghost" onClick={() => void runCollection(d.device_id)} disabled={running}>
                            Collect now
                          </Button>
                        ) : (
                          <span className="text-xs text-slate-500">{d.collector_family ? 'No permission' : 'Pick a collector first'}</span>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          {devices.length === 0 && !loading && (
            <EmptyState title="No devices" sub="No devices in the inventory yet." />
          )}
        </Card>
      )}
    </div>
  )
}

/**
 * Correlation review queue (1.27.0, brief §5.4): every disagreement
 * between engines is an open row here, waiting for a human. NOTHING
 * auto-resolves — not even DHCP churn. Actions: Accept new / Keep
 * old / Merge devices (duplicate_device only, confirm pattern) /
 * Dismiss (with a reason, audit-logged). The device detail page
 * links here from its "Open conflicts (n)" banner.
 */
import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { getErrorMessage } from '../api/client'
import { CONFLICT_TYPE_LABELS, CONFLICT_TYPES, listCorrelationConflicts, resolveCorrelationConflict, runCorrelationNow, type CorrelationConflict } from '../api/discovery'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, formatDateTime, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePermissions } from '../context/AuthContext'
import { PermissionNote } from '../components/Access'

const SEVERITIES = ['low', 'medium', 'high', 'info']

function severityColor(s?: string | null): 'red' | 'amber' | 'slate' | 'green' {
  if (s === 'high') return 'red'
  if (s === 'medium') return 'amber'
  if (s === 'info') return 'green'
  return 'slate'
}

export default function Correlation() {
  const { hasPermission } = usePermissions()
  const { push } = useToast()
  const [searchParams] = useSearchParams()
  const canReview = hasPermission('correlation.review')
  const canMerge = hasPermission('correlation.merge')
  const canExport = hasPermission('correlation.export')
  const [conflicts, setConflicts] = useState<CorrelationConflict[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  // 1.30.1 D1: the 1.10.0 disabled-banner pattern — when
  // correlation_enabled is off the endpoint 403s ("Correlation is
  // disabled"), and the page shows the off state instead of an error.
  const [disabled, setDisabled] = useState(false)
  const [statusFilter, setStatusFilter] = useState('open')
  const [typeFilter, setTypeFilter] = useState('')
  const [severityFilter, setSeverityFilter] = useState('')
  const [deviceFilter, setDeviceFilter] = useState(() => searchParams.get('device_id') || '')
  const [reason, setReason] = useState('')
  const [mergeTarget, setMergeTarget] = useState<CorrelationConflict | null>(null)
  const [dismissTarget, setDismissTarget] = useState<CorrelationConflict | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [running, setRunning] = useState(false)

  const load = useCallback(async () => {
    try {
      const rows = await listCorrelationConflicts({ status: statusFilter || undefined })
      setConflicts(rows)
      setError('')
      setDisabled(false)
    } catch (e) {
      const msg = getErrorMessage(e)
      if (/403|forbidden|disabled|off/i.test(msg)) setDisabled(true)
      else setError(msg)
    } finally {
      setLoading(false)
    }
  }, [statusFilter])

  useEffect(() => {
    setLoading(true)
    void load()
  }, [load])

  const filtered = useMemo(
    () =>
      conflicts.filter((c) => {
        if (typeFilter && c.conflict_type !== typeFilter) return false
        if (severityFilter && c.severity !== severityFilter) return false
        if (deviceFilter) {
          const q = deviceFilter.trim().toLowerCase()
          const hay = `${c.device_hostname || ''} ${c.device_ip || ''} ${c.device_id || ''}`.toLowerCase()
          if (!hay.includes(q)) return false
        }
        return true
      }),
    [conflicts, typeFilter, severityFilter, deviceFilter],
  )

  async function resolve(c: CorrelationConflict, action: 'accept_new' | 'keep_old' | 'merge' | 'dismiss', reasonText?: string) {
    setBusyId(String(c.id))
    try {
      await resolveCorrelationConflict(String(c.id), { action, reason: reasonText })
      push('success', `Conflict ${action === 'accept_new' ? 'accepted (new value stored)' : action === 'keep_old' ? 'kept (old value stays)' : action === 'merge' ? 'merged' : 'dismissed'}`)
      setMergeTarget(null)
      setDismissTarget(null)
      setReason('')
      void load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBusyId(null)
    }
  }

  function exportCsv() {
    const header = 'id,device,field,conflict_type,severity,status,values,created_at\n'
    const lines = filtered.map((c) =>
      [c.id, c.device_hostname || c.device_ip || c.device_id || '', c.field || '', c.conflict_type, c.severity || '', c.status || '', JSON.stringify(c.values ?? {}), c.created_at || '']
        .map((v) => `"${String(v).replace(/"/g, '""')}"`)
        .join(','),
    )
    const blob = new Blob([header + lines.join('\n')], { type: 'text/csv' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `mosnic-correlation-${new Date().toISOString().slice(0, 10)}.csv`
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  async function reCorrelate() {
    setRunning(true)
    try {
      await runCorrelationNow()
      push('success', 'Re-correlation started — the queue refreshes when it finishes.')
      void load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setRunning(false)
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Correlation" sub="Conflicts waiting for your decision"
          actions={<HelpGuideLink guideId="correlation" />}
        />
        <Skeleton className="h-64" />
      </div>
    )
  }

  if (disabled) {
    return (
      <div>
        <PageHeader title="Correlation" sub="Conflicts waiting for your decision"
          actions={<HelpGuideLink guideId="correlation" />}
        />
        <Card>
          <EmptyState
            title="Correlation is off"
            sub="Correlation is off — enable it in Settings → Correlation. While it is off, no conflicts are collected and the correlation endpoints stay closed."
            action={
              <Link to="/settings#section-discovery-correlation">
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
        title="Correlation"
        sub={`${filtered.length} conflict${filtered.length === 1 ? '' : 's'} shown — nothing here auto-resolves; every row waits for a human decision`}
        actions={<><HelpGuideLink guideId="correlation" />{
          <div className="flex flex-wrap gap-2">
            {canExport && (
              <Button variant="secondary" onClick={exportCsv}>Export CSV</Button>
            )}
            <Button variant="secondary" disabled={running || !canReview} onClick={() => void reCorrelate()}>
              {running ? 'Running…' : 'Re-correlate now'}
            </Button>
          </div>
        }</>}
      />
      {!canReview && <PermissionNote permission="correlation.review" action="resolving conflicts" />}
      {error && <ErrorBox message={error} onRetry={() => { setLoading(true); void load() }} />}
      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-2 p-4">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by status"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="open">Open</option>
            <option value="">All statuses</option>
            <option value="accepted_new">Accepted new</option>
            <option value="kept_old">Kept old</option>
            <option value="dismissed">Dismissed</option>
          </select>
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            aria-label="Filter by conflict type"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All types</option>
            {CONFLICT_TYPES.map((t) => (
              <option key={t} value={t}>{CONFLICT_TYPE_LABELS[t]}</option>
            ))}
          </select>
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All severities</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <input
            type="search"
            value={deviceFilter}
            onChange={(e) => setDeviceFilter(e.target.value)}
            placeholder="Filter by device…"
            aria-label="Filter by device"
            className="w-56 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          />
        </div>
      </Card>
      {filtered.length === 0 ? (
        <Card>
          <EmptyState
            title={statusFilter === 'open' ? 'No open conflicts' : 'No conflicts match the filters'}
            sub="Every engine agrees — or correlation has not run yet. Run a discovery method, or tap “Re-correlate now”."
          />
        </Card>
      ) : (
        <div className="space-y-3">
          {filtered.map((c) => {
            const values = (c.values && typeof c.values === 'object' ? c.values : {}) as Record<string, unknown>
            const sources = Array.isArray(c.sources) ? c.sources : Object.keys(values)
            return (
              <Card key={String(c.id)} className="p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <p className="font-semibold">
                      {CONFLICT_TYPE_LABELS[c.conflict_type] || c.conflict_type}
                      {c.field ? <span className="ml-2 font-normal text-slate-500">field: {c.field}</span> : null}
                    </p>
                    <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
                      {c.device_id ? (
                        <Link to={`/devices/${c.device_id}`} className="font-medium text-teal-600 hover:underline">
                          {c.device_hostname || c.device_ip || c.device_id}
                        </Link>
                      ) : (
                        c.device_hostname || c.device_ip || 'Unknown device'
                      )}
                      {c.created_at ? ` · opened ${formatDateTime(c.created_at)}` : ''}
                    </p>
                  </div>
                  <span className="flex gap-2">
                    <Badge color={severityColor(c.severity)}>{c.severity || 'low'}</Badge>
                    <Badge color={c.status === 'open' ? 'amber' : 'slate'}>{c.status || 'open'}</Badge>
                  </span>
                </div>
                <div className="mt-3 overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                        <th scope="col" className="py-2 pr-2">Source</th>
                        <th scope="col" className="py-2 pr-2">Value</th>
                        <th scope="col" className="py-2 pr-2">Confidence</th>
                        <th scope="col" className="py-2 pr-2">Seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {sources.length === 0 && (
                        <tr>
                          <td colSpan={4} className="py-2 text-slate-500">No per-source values recorded for this conflict.</td>
                        </tr>
                      )}
                      {sources.map((s) => {
                        const v = values[s]
                        const detail = v && typeof v === 'object' ? (v as Record<string, unknown>) : null
                        return (
                          <tr key={s} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                            <td className="py-2 pr-2 font-medium">{s}</td>
                            <td className="py-2 pr-2 font-mono text-xs">
                              {detail ? String(detail.value ?? JSON.stringify(v)) : String(v ?? '—')}
                            </td>
                            <td className="py-2 pr-2">{detail ? String(detail.confidence ?? '—') : '—'}</td>
                            <td className="py-2 pr-2 text-xs text-slate-500">
                              {detail && typeof detail.last_seen_at === 'string' ? formatDateTime(detail.last_seen_at) : detail && typeof detail.timestamp === 'string' ? formatDateTime(detail.timestamp) : '—'}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
                {c.status === 'open' && (
                  <div className="mt-4 flex flex-wrap gap-2">
                    <Button disabled={!canReview || busyId === String(c.id)} onClick={() => void resolve(c, 'accept_new')}>
                      Accept new
                    </Button>
                    <Button variant="secondary" disabled={!canReview || busyId === String(c.id)} onClick={() => void resolve(c, 'keep_old')}>
                      Keep old
                    </Button>
                    {c.conflict_type === 'duplicate_device' && (
                      <Button variant="secondary" disabled={!canMerge || busyId === String(c.id)} onClick={() => setMergeTarget(c)}>
                        Merge devices…
                      </Button>
                    )}
                    <Button variant="secondary" disabled={!canReview || busyId === String(c.id)} onClick={() => setDismissTarget(c)}>
                      Dismiss…
                    </Button>
                  </div>
                )}
                {c.status !== 'open' && c.resolved_by && (
                  <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                    Resolved by {c.resolved_by}
                    {c.resolved_at ? ` on ${formatDateTime(c.resolved_at)}` : ''}
                  </p>
                )}
              </Card>
            )
          })}
        </div>
      )}
      <ConfirmDialog
        open={mergeTarget !== null}
        title="Merge these two devices?"
        message="Merging combines the two device rows into one and records the merge in the audit log. This cannot be undone from here — the old row is kept in the audit trail only."
        onClose={() => setMergeTarget(null)}
        onConfirm={() => {
          if (mergeTarget) void resolve(mergeTarget, 'merge')
        }}
        confirmLabel="Merge devices"
        requireType="MERGE"
      />
      <ConfirmDialog
        open={dismissTarget !== null}
        title="Dismiss this conflict?"
        message="Dismissing keeps both values in provenance — nothing is deleted. A reason is recorded in the audit log."
        onClose={() => { setDismissTarget(null); setReason('') }}
        onConfirm={() => {
          if (dismissTarget) void resolve(dismissTarget, 'dismiss', reason.trim() || undefined)
        }}
        confirmLabel="Dismiss conflict"
      >
        <label className="mt-3 block text-sm font-medium" htmlFor="corr-dismiss-reason">
          Reason
        </label>
        <input
          id="corr-dismiss-reason"
          className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="e.g. known DHCP churn on this host"
        />
      </ConfirmDialog>
    </div>
  )
}

import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, asArray, getErrorMessage } from '../api/client'
import type { Scan } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, formatDateTime, formatDuration, statusColor, useToast } from '../components/ui'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { liveOutputLines, useScanWebSocket, type ScanWsMessage } from '../components/useScanWebSocket'
import ScanStages from '../components/ScanStages'

const ACTIVE = ['running', 'pending', 'in_progress', 'scanning']

function isActive(s: Scan): boolean {
  return ACTIVE.includes((s.status || '').toLowerCase())
}

/** One running scan: live data comes from /ws/scans/{id}; if the socket
 *  fails we poll the scan detail every 5s instead and say so. The backend
 *  reports no percentage, so no progress bar is shown — only the honest
 *  stage, elapsed time and counters. */
function LiveScanCard({ scan: initial, onCancel, canCancel }: { scan: Scan; onCancel: (id: string | number) => void; canCancel: boolean }) {
  const [scan, setScan] = useState<Scan>(initial)
  const [lastLine, setLastLine] = useState('')
  const [lineCount, setLineCount] = useState(0)
  const [elapsed, setElapsed] = useState(initial.elapsed_seconds ?? 0)
  const [polling, setPolling] = useState(false)
  const running = isActive(scan)

  const applyWs = useCallback((msg: ScanWsMessage) => {
    setScan((prev) => ({
      ...prev,
      status: msg.status || prev.status,
      stage: msg.stage ?? prev.stage,
      progress_note: msg.progress_note ?? prev.progress_note,
      hosts_discovered: msg.hosts_discovered ?? prev.hosts_discovered,
      ports_found: msg.ports_found ?? prev.ports_found,
      elapsed_seconds: msg.elapsed_seconds ?? prev.elapsed_seconds,
    }))
    if (msg.elapsed_seconds !== undefined) setElapsed(msg.elapsed_seconds)
    const lines = liveOutputLines(msg.live_output)
    if (lines.length) {
      setLastLine(lines[lines.length - 1])
      setLineCount((c) => c + lines.length)
    }
  }, [])

  const { connected, failed } = useScanWebSocket(scan.id, running, applyWs)

  // Polling fallback: only while the socket has failed and the scan is live.
  useEffect(() => {
    if (!failed || !running) {
      setPolling(false)
      return
    }
    setPolling(true)
    let alive = true
    const tick = () => {
      api
        .get<Scan>(`/scans/${scan.id}`)
        .then((s) => {
          if (!alive) return
          setScan(s)
          if (s.elapsed_seconds !== undefined) setElapsed(s.elapsed_seconds)
        })
        .catch(() => undefined)
    }
    tick()
    const t = setInterval(tick, 5000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [failed, running, scan.id])

  // Local elapsed ticker while running (WS/polling correct it each update).
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => setElapsed((e) => e + 1), 1000)
    return () => clearInterval(t)
  }, [running])

  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <Link to={`/scans/${scan.id}`} className="text-base font-semibold hover:text-teal-600">
            {scan.name || (Array.isArray(scan.targets) ? scan.targets.join(', ') : scan.targets)}
          </Link>
          <p className="mt-1 font-mono text-sm text-slate-500 dark:text-slate-400">
            {Array.isArray(scan.targets) ? scan.targets.join(', ') : scan.targets}
          </p>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Started {formatDateTime(scan.started_at || scan.created_at)} · Elapsed {formatDuration(elapsed)}
            {scan.stage ? ` · Stage: ${scan.stage}` : ''}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Badge color={statusColor(scan.status)}>{scan.status}</Badge>
          {running && (
            <Badge color={connected ? 'green' : polling ? 'amber' : 'slate'}>
              {connected ? 'Live' : polling ? 'Polling — live feed unavailable' : 'Connecting…'}
            </Badge>
          )}
        </div>
      </div>
      <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
        {scan.hosts_discovered ?? 0} host(s) discovered · {scan.ports_found ?? 0} port(s) found
        {lineCount > 0 ? ` · ${lineCount} output line(s)` : ''}
      </p>
      <div className="mt-3 border-t border-slate-100 pt-3 dark:border-slate-800">
        <ScanStages scan={scan} compact />
      </div>
      {lastLine && (
        <p className="mt-2 truncate rounded bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-300" title={lastLine}>
          {lastLine}
        </p>
      )}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Link to={`/scans/${scan.id}`}>
          <Button variant="secondary">View live output</Button>
        </Link>
        {canCancel ? (
          <Button variant="danger" onClick={() => onCancel(scan.id)}>
            Cancel
          </Button>
        ) : (
          <PermissionNote permission="scans.cancel" action="cancelling scans" />
        )}
      </div>
    </Card>
  )
}

export default function LiveScans() {
  const [scans, setScans] = useState<Scan[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  const canCreateScan = hasPermission('scans.create')
  const canCancel = hasPermission('scans.cancel')

  const load = useCallback(() => {
    api
      .get('/scans?limit=100')
      .then((d) => {
        const all = asArray<Scan>(d)
        setScans(all.filter(isActive))
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])

  // Refresh the running-scan list (membership only) every 10s; per-scan
  // progress comes from each card's WebSocket, not this poll.
  useEffect(() => {
    load()
    const t = setInterval(load, 10000)
    return () => clearInterval(t)
  }, [load])

  async function cancel(id: string | number) {
    try {
      await api.post(`/scans/${id}/cancel`)
      push('success', 'Scan cancel requested')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Live Scans" sub="Scans currently running"
          actions={<HelpGuideLink guideId="live-scans" />}
        />
        <Skeleton className="h-40" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={load} />

  return (
    <div>
      <PageHeader
        title="Live Scans"
        sub="Scans currently running"
        actions={<><HelpGuideLink guideId="live-scans" />{
          canCreateScan ? (
            <Link to="/scans/new">
              <Button>New Scan</Button>
            </Link>
          ) : undefined
        }</>}
      />
      {scans.length === 0 ? (
        <Card>
          <EmptyState
            title="No scans running"
            sub="Start a scan to see live progress here."
            action={
              canCreateScan ? (
                <Link to="/scans/new">
                  <Button>New Scan</Button>
                </Link>
              ) : undefined
            }
          />
        </Card>
      ) : (
        <div className="grid gap-4">
          {scans.map((s) => (
            <LiveScanCard key={String(s.id)} scan={s} onCancel={cancel} canCancel={canCancel} />
          ))}
        </div>
      )}
    </div>
  )
}

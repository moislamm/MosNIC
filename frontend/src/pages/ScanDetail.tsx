import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, asArray, getErrorMessage } from '../api/client'
import type { Finding, FindingsSummary, Scan } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, formatDateTime, formatDuration, statusColor, useToast } from '../components/ui'
import { FindingsBySourceCounts, FindingsSummaryCards, FindingsTable } from '../components/Findings'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import ScanStages from '../components/ScanStages'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { liveOutputLines, useScanWebSocket, type ScanWsMessage } from '../components/useScanWebSocket'
import { usePoll } from '../components/usePoll'

const TERMINAL = ['completed', 'failed', 'cancelled', 'canceled', 'error']

/** GET /scans/{id}/output returns { live_output, xml_output, raw_output, error }.
 *  ScanOut itself carries no output, so terminal scans must fetch it here. */
interface ScanOutputResponse {
  live_output?: unknown
  raw_output?: unknown
  xml_output?: unknown
  error?: string | null
}

function outputText(d: ScanOutputResponse): string[] {
  const live = liveOutputLines(d.live_output)
  if (live.length) return live
  return liveOutputLines(d.raw_output)
}

export default function ScanDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  const canCancel = hasPermission('scans.cancel')
  const canRestart = hasPermission('scans.restart')
  const [scan, setScan] = useState<Scan | null>(null)
  const [error, setError] = useState('')
  const [output, setOutput] = useState<string[]>([])
  const [elapsed, setElapsed] = useState(0)
  const [polling, setPolling] = useState(false)
  const [findings, setFindings] = useState<Finding[]>([])
  const [findingsSummary, setFindingsSummary] = useState<FindingsSummary | null>(null)
  const [findingsError, setFindingsError] = useState('')
  const outputRef = useRef<HTMLDivElement>(null)
  /** The first WS message carries the FULL output so far — it replaces any
   *  REST-fetched output instead of appending to it (avoids duplicates). */
  const wsPrimedRef = useRef(false)

  const running = !!scan && !TERMINAL.includes((scan.status || '').toLowerCase())

  const loadOutput = useCallback(() => {
    if (!id) return Promise.resolve()
    return api
      .get<ScanOutputResponse>(`/scans/${id}/output`)
      .then((d) => {
        // Don't clobber live WS output that already arrived.
        if (!wsPrimedRef.current) setOutput(outputText(d))
      })
      .catch(() => undefined)
  }, [id])

  useEffect(() => {
    if (!id) return
    api
      .get<Scan>(`/scans/${id}`)
      .then((s) => {
        setScan(s)
        setElapsed(s.elapsed_seconds ?? 0)
      })
      .catch((e) => setError(getErrorMessage(e)))
    loadOutput()
    // Nuclei findings for this scan (empty until a vulnerability scan
    // has run against these targets — a 404/empty list is an honest
    // "none found", not an error, so failures here never block the page).
    // limit=500 so the by-source counts below (and the table) cover the
    // whole scan instead of silently stopping at the API default of 50.
    api
      .get(`/scans/${id}/findings?limit=500`)
      .then((d) => setFindings(asArray<Finding>(d)))
      .catch((e) => setFindingsError(getErrorMessage(e)))
    api
      .get<FindingsSummary>(`/findings/summary?scan_id=${id}`)
      .then((s) => setFindingsSummary(s))
      .catch(() => undefined)
  }, [id, loadOutput])

  const applyWs = useCallback((msg: ScanWsMessage) => {
    setScan((prev) => {
      if (!prev) return prev
      return {
        ...prev,
        status: msg.status || prev.status,
        stage: msg.stage ?? prev.stage,
        progress_note: msg.progress_note ?? prev.progress_note,
        hosts_discovered: msg.hosts_discovered ?? prev.hosts_discovered,
        ports_found: msg.ports_found ?? prev.ports_found,
        elapsed_seconds: msg.elapsed_seconds ?? prev.elapsed_seconds,
      }
    })
    if (msg.elapsed_seconds !== undefined) setElapsed(msg.elapsed_seconds)
    const lines = liveOutputLines(msg.live_output)
    if (!lines.length) return
    if (!wsPrimedRef.current) {
      wsPrimedRef.current = true
      setOutput(lines)
    } else {
      setOutput((prev) => [...prev, ...lines].slice(-2000))
    }
  }, [])

  const { connected: wsConnected, failed: wsFailed } = useScanWebSocket(id, running, applyWs)

  // Polling fallback while running if the live feed failed: refresh the scan
  // and its output every 5s, and say so in the UI.
  const pollTick = useCallback(
    () =>
      Promise.all([
        api
          .get<Scan>(`/scans/${id}`)
          .then((s) => {
            setScan(s)
            if (s.elapsed_seconds !== undefined) setElapsed(s.elapsed_seconds)
          })
          .catch(() => undefined),
        loadOutput(),
      ]),
    [id, loadOutput],
  )
  useEffect(() => {
    setPolling(wsFailed && running && !!id)
    if (wsFailed && running && id) void pollTick()
  }, [wsFailed, running, id, pollTick])
  usePoll(pollTick, 5000, wsFailed && running && !!id)

  // Elapsed timer while running (WS/polling correct it on each update).
  useEffect(() => {
    if (!running) return
    const t = setInterval(() => setElapsed((e) => e + 1), 1000)
    return () => clearInterval(t)
  }, [running])

  // When a running scan finishes, fetch the final output once.
  const wasRunningRef = useRef(false)
  useEffect(() => {
    if (scan && !running && wasRunningRef.current) {
      wsPrimedRef.current = false
      loadOutput()
    }
    wasRunningRef.current = running
  }, [running, scan, loadOutput])

  useEffect(() => {
    outputRef.current?.scrollTo({ top: outputRef.current.scrollHeight })
  }, [output])

  async function act(path: string, label: string) {
    try {
      await api.post(`/scans/${id}/${path}`)
      push('success', label)
      const s = await api.get<Scan>(`/scans/${id}`)
      setScan(s)
      if (path === 'restart') {
        wsPrimedRef.current = false
        setOutput([])
        loadOutput()
      }
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  if (error) return <ErrorBox message={error} onRetry={() => navigate(0)} />
  if (!scan) {
    return (
      <div>
        <PageHeader title="Scan" sub="Loading…"
          actions={<HelpGuideLink guideId="scan-detail" />}
        />
        <Card className="p-6">
          <p className="text-sm text-slate-500">Loading scan details…</p>
        </Card>
      </div>
    )
  }

  const targets = Array.isArray(scan.targets) ? scan.targets.join(', ') : scan.targets

  return (
    <div>
      <PageHeader
        title={scan.name || `Scan ${scan.id}`}
        sub={`${targets} · started ${formatDateTime(scan.started_at || scan.created_at)}`}
        actions={<><HelpGuideLink guideId="scan-detail" />{
          <>
            <Button variant="secondary" onClick={() => navigate('/history')}>
              All scans
            </Button>
            {running ? (
              canCancel ? (
                <Button variant="danger" onClick={() => act('cancel', 'Scan cancel requested')}>
                  Cancel scan
                </Button>
              ) : (
                <PermissionNote permission="scans.cancel" action="cancelling scans" />
              )
            ) : canRestart ? (
              <Button onClick={() => act('restart', 'Scan restarted')}>Restart scan</Button>
            ) : (
              <PermissionNote permission="scans.restart" action="restarting scans" />
            )}
          </>
        }</>}
      />

      <p className="mb-4 flex flex-wrap items-center gap-2 text-sm text-slate-500 dark:text-slate-400">
        <span>Targets:</span>
        <span className="font-mono text-xs">{targets}</span>
      </p>

      <div className="grid gap-4 md:grid-cols-4">
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Status</p>
          <p className="mt-1"><Badge color={statusColor(scan.status)}>{scan.status}</Badge></p>
          <p className="mt-2 text-xs text-slate-500">
            {running
              ? wsConnected
                ? 'Live feed connected'
                : polling
                  ? 'Live feed unavailable — polling every 5s'
                  : 'Live feed connecting…'
              : 'Scan finished'}
          </p>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Stage</p>
          <p className="mt-1 font-medium">{scan.stage || '—'}</p>
          <p className="mt-2 text-xs text-slate-500">Elapsed {formatDuration(elapsed)}</p>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Hosts discovered</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">{scan.hosts_discovered ?? 0}</p>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Ports found</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">{scan.ports_found ?? 0}</p>
        </Card>
      </div>

      <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
        Progress is shown from the scan stage reported by the backend; the backend reports no percentage, so no
        progress bar is shown.
      </p>

      <Card className="mt-4 p-5">
        <h2 className="text-base font-semibold">Scan stages</h2>
        <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
          What this scan is doing, in plain words. The raw scanner output is in “Live output” below.
        </p>
        <div className="mt-3">
          <ScanStages scan={scan} />
        </div>
      </Card>

      <Card className="mt-4">
        <CardHeader title="Live output" sub={wsConnected ? 'Streaming from the scanner' : running ? 'Buffered output' : 'Final output'} />
        <div ref={outputRef} className="terminal-scroll max-h-[480px] overflow-y-auto bg-slate-950 p-4 font-mono text-xs leading-relaxed text-emerald-300" aria-live="polite">
          {output.length ? (
            output.map((line, i) => <div key={i} className="whitespace-pre-wrap break-all">{line}</div>)
          ) : (
            <EmptyState title="No output yet" sub="Output will appear here as the scan progresses." />
          )}
        </div>
      </Card>

      <Card className="mt-4">
        <CardHeader
          title="Vulnerability findings"
          sub={
            findingsSummary
              ? `${findingsSummary.total} finding${findingsSummary.total === 1 ? '' : 's'} from Nuclei, ZAP and Metasploit checks`
              : 'Nuclei, ZAP and Metasploit findings for this scan'
          }
          actions={
            <Link to={`/vulnerabilities?scan_id=${id}`} className="text-sm font-medium text-teal-600 hover:underline">
              View all in Vulnerabilities
            </Link>
          }
        />
        {findingsError ? (
          <div className="p-5">
            <ErrorBox message={findingsError} onRetry={() => navigate(0)} />
          </div>
        ) : (
          <>
            {findingsSummary && findingsSummary.total > 0 && (
              <div className="space-y-3 border-b border-slate-200 p-5 dark:border-slate-800">
                <FindingsSummaryCards summary={findingsSummary} extraParams={{ scan_id: String(id) }} />
                <FindingsBySourceCounts findings={findings} extraParams={{ scan_id: String(id) }} />
              </div>
            )}
            {findings.length ? (
              <FindingsTable findings={findings} />
            ) : (
              <EmptyState
                title="No vulnerability findings"
                sub="This scan reported no vulnerabilities. Enable “Include vulnerability scan (Nuclei)”, the ZAP website check, or Metasploit exploit checks on a new scan to test for them."
              />
            )}
          </>
        )}
      </Card>

      {scan.error && (
        <Card className="mt-4 border-red-300 p-5 dark:border-red-800">
          <p className="text-sm font-medium text-red-700 dark:text-red-300">Error</p>
          <p className="mt-1 text-sm">{scan.error}</p>
        </Card>
      )}
    </div>
  )
}

/**
 * Flow listener (1.27.0, brief §2.7): NetFlow / sFlow / IPFIX.
 * A listener has sessions (start/stop), not runs. The collector
 * address shown here is the exact address to configure on exporters.
 * Flows ENRICH the topology; they NEVER replace SNMP/CDP/LLDP truth
 * — a flow edge is "observed traffic" (dotted) and never upgrades a
 * link, and a flow from an unknown IP never creates a device.
 * Retention is a bounded ring (default 7 days / 1,000,000 rows).
 */
import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, getErrorMessage } from '../api/client'
import { listFlowRecords, listFlowSessions, startFlowSession, stopFlowSession, getFlowStatus, type FlowRecord, type FlowSession, type FlowStatus } from '../api/discovery'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePermissions } from '../context/AuthContext'
import { PermissionNote } from '../components/Access'

export default function Flow() {
  const { hasPermission } = usePermissions()
  const { push } = useToast()
  const canRun = hasPermission('flow.run')
  const [sessions, setSessions] = useState<FlowSession[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  // 1.30.1 G19: GET /flow/status carries the listening session's
  // staleness (stale / last_record_at / threshold_minutes) plus
  // flows in the last hour — the warning below reads this.
  const [status, setStatus] = useState<FlowStatus | null>(null)
  // 1.30.1 D1: the 1.10.0 disabled-banner pattern — the read
  // endpoints do not 403 when flow is off (only starting does), so
  // the off state comes from GET /flow/status (`enabled`), checked
  // on load next to the settings fetch below.
  const [disabled, setDisabled] = useState(false)
  const [ports, setPorts] = useState('2055,6343,4739')
  const [busy, setBusy] = useState(false)
  const [collector, setCollector] = useState('')
  // 1.30.0 audit G13: retention rendered from Settings, not hardcoded
  // (defaults are the backend defaults in engines.py §390-391).
  const [retentionDays, setRetentionDays] = useState(7)
  const [maxRows, setMaxRows] = useState(1_000_000)
  // 1.30.0 audit G4: the flow records behind the session counts.
  const [records, setRecords] = useState<FlowRecord[]>([])
  const [recordsLoading, setRecordsLoading] = useState(true)
  const [recordsError, setRecordsError] = useState('')
  const [srcIp, setSrcIp] = useState('')
  const [dstIp, setDstIp] = useState('')
  const [exporterIp, setExporterIp] = useState('')
  const [page, setPage] = useState(0)
  const RECORDS_PAGE = 50

  const loadRecords = useCallback(async (nextPage = 0, filters?: { src_ip?: string; dst_ip?: string; exporter_ip?: string }) => {
    setRecordsLoading(true)
    try {
      const rows = await listFlowRecords({
        src_ip: filters?.src_ip || undefined,
        dst_ip: filters?.dst_ip || undefined,
        exporter_ip: filters?.exporter_ip || undefined,
        limit: RECORDS_PAGE,
        skip: nextPage * RECORDS_PAGE,
      })
      setRecords(rows)
      setPage(nextPage)
      setRecordsError('')
    } catch (e) {
      setRecordsError(getErrorMessage(e))
    } finally {
      setRecordsLoading(false)
    }
  }, [])

  function applyFilters() {
    void loadRecords(0, { src_ip: srcIp.trim(), dst_ip: dstIp.trim(), exporter_ip: exporterIp.trim() })
  }

  function clearFilters() {
    setSrcIp('')
    setDstIp('')
    setExporterIp('')
    void loadRecords(0, {})
  }

  const load = useCallback(async () => {
    try {
      const rows = await listFlowSessions()
      setSessions(rows)
      setError('')
    } catch (e) {
      const msg = getErrorMessage(e)
      if (/403|forbidden|disabled|off/i.test(msg)) setDisabled(true)
      else setError(msg)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
    void loadRecords(0, {})
    // 1.30.1 G19: one /flow/status fetch serves both the D1
    // disabled banner (enabled) and the staleness warning
    // (session.stale / last_record_at / threshold_minutes).
    getFlowStatus()
      .then((st) => {
        setStatus(st)
        if (st && st.enabled === false) setDisabled(true)
        else setDisabled(false)
      })
      .catch(() => undefined)
    api
      .get<Record<string, string>>('/settings')
      .then((s) => {
        if (typeof s.flow_ports === 'string' && s.flow_ports) setPorts(s.flow_ports)
        // 1.30.5: the raw ring is owned by the Traffic section now —
        // traffic_raw_retention_hours (168 = 7 days) replaces
        // flow_retention_days, traffic_raw_cap_rows replaces
        // flow_max_rows. The old keys are dormant history.
        const hours = Number(s.traffic_raw_retention_hours)
        if (Number.isFinite(hours) && hours > 0) setRetentionDays(Math.max(1, Math.round(hours / 24)))
        const rows = Number(s.traffic_raw_cap_rows)
        if (Number.isFinite(rows) && rows > 0) setMaxRows(rows)
      })
      .catch(() => undefined)
  }, [load, loadRecords])

  async function start() {
    setBusy(true)
    try {
      const s = await startFlowSession(ports.trim())
      setSessions((prev) => [s, ...prev])
      push('success', 'Flow listener started — point exporters at the collector address below.')
      void load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  async function stop(id: string) {
    setBusy(true)
    try {
      await stopFlowSession(id)
      push('success', 'Flow listener stopped — stored records remain until retention drops them.')
      void load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  async function resume() {
    // 1.30.1 G19: POST /flow/sessions with a stale "listening" row
    // resumes that same row in place (200, resumed=true) instead of
    // 409ing — no stop/start dance, no duplicate session. The
    // worker also auto-resumes on restart and every 5 minutes, so
    // this button is the manual path when the warning is showing
    // and the automatic resume has not landed yet.
    setBusy(true)
    try {
      const s = await startFlowSession()
      if (s.resumed) {
        push('success', 'Flow listener resumed on the same session — records should flow again.')
      } else {
        push('success', 'Flow listener started — point exporters at the collector address below.')
      }
      void load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const listening = sessions.find((s) => s.status === 'listening')
  // 1.30.1 G19: staleness comes from GET /flow/status (derived
  // server-side from the newest flow record in this session's
  // window). The session list alone cannot say it: a dead listener
  // leaves the row "listening" with a frozen records count.
  const statusSession = status?.session && status.session.status === 'listening' ? status.session : null
  const stale = statusSession?.stale === true
  const staleThreshold = statusSession?.threshold_minutes ?? 10
  const flowsLastHour = status?.flows_last_hour ?? listening?.flows_last_hour ?? null
  const collectorAddress =
    (typeof listening?.collector_address === 'string' && listening.collector_address) || collector || 'Point exporters at this MosNIC host — NetFlow 2055, sFlow 6343, IPFIX 4739 (ports from Settings → Traffic (NetFlow)).'

  if (loading) {
    return (
      <div>
        <PageHeader title="Flow" sub="NetFlow / sFlow / IPFIX listener"
          actions={<HelpGuideLink guideId="flow" />}
        />
        <Skeleton className="h-64" />
      </div>
    )
  }

  if (disabled) {
    return (
      <div>
        <PageHeader title="Flow" sub="NetFlow / sFlow / IPFIX listener"
          actions={<HelpGuideLink guideId="flow" />}
        />
        <Card>
          <EmptyState
            title="Flow is off"
            sub="Flow is off — enable it in Settings → Traffic (NetFlow). While it is off, the listener cannot start and no flows are collected."
            action={
              <Link to="/settings#section-traffic">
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
        title="Flow"
        sub="NetFlow / sFlow / IPFIX listener — observed traffic only"
        actions={<><HelpGuideLink guideId="flow" />{
          <span className="text-xs text-slate-500 dark:text-slate-400">
            {listening ? (stale ? `Listening — no records for ${staleThreshold} min` : 'Listening now') : 'Stopped'}
          </span>
        }</>}
      />
      {error && <ErrorBox message={error} onRetry={() => { setLoading(true); void load() }} />}
      {listening && stale && (
        <div className="mb-4 rounded-md border border-amber-300 bg-amber-50 p-4 text-sm text-amber-900 dark:border-amber-700 dark:bg-amber-950 dark:text-amber-100" role="alert">
          <p className="font-semibold">Flow listener looks stale — no records for {staleThreshold} minutes</p>
          <p className="mt-1">
            This session is still marked listening, but no flow records have arrived since{' '}
            {statusSession?.last_record_at ? formatDateTime(statusSession.last_record_at) : 'it started'}. The listener
            probably died — for example when the worker restarted — and the records it missed are gone. MosNIC
            re-binds a dead listener automatically when the worker restarts and every 5 minutes, so it may recover on
            its own; if it does not, resume it here, or stop the session and start a fresh one.
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            <Button disabled={!canRun || busy} onClick={() => void resume()}>
              {busy ? 'Resuming…' : 'Resume listener'}
            </Button>
            <Button variant="ghost" disabled={!canRun || busy} onClick={() => void stop(String(listening.id))}>
              Stop listening
            </Button>
          </div>
        </div>
      )}
      <Card className="mb-4">
        <CardHeader title="Collector" sub="The exact address to configure on your exporters (OPNsense softflowd, a switch, or any NetFlow/sFlow/IPFIX exporter)." />
        <p className="px-5 pb-5 font-mono text-sm">{collectorAddress}</p>
        <div className="flex flex-wrap gap-4 border-t border-slate-200 px-5 py-4 text-sm dark:border-slate-800">
          <span>
            Flows in the last hour: <strong>{flowsLastHour === null ? '—' : flowsLastHour.toLocaleString('en-GB')}</strong>
          </span>
          <span>
            Records received (current session): <strong>{listening?.records_received ?? '—'}</strong>
          </span>
          <span>
            Retention: <strong>{retentionDays.toLocaleString('en-GB')} days / {maxRows.toLocaleString('en-GB')} rows</strong> (oldest dropped first)
          </span>
        </div>
      </Card>
      <Card>
        <CardHeader
          title="Listener session"
          sub="Sessions, not runs — start to collect, stop to stop collecting. Stored records remain until retention drops them."
          actions={
            listening ? (
              <Button variant="danger" disabled={!canRun || busy} onClick={() => void stop(String(listening.id))}>
                {busy ? 'Stopping…' : 'Stop listening'}
              </Button>
            ) : (
              <Button disabled={!canRun || busy} onClick={() => void start()}>
                {busy ? 'Starting…' : 'Start listening'}
              </Button>
            )
          }
        />
        <div className="space-y-4 p-5">
          {!listening && (
            <Field dense label="Ports" htmlFor="flow-ports" hint="Comma-separated: NetFlow 2055, sFlow 6343, IPFIX 4739 by default. Change them in Settings → Traffic (NetFlow).">
              <input id="flow-ports" className={inputCls} value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="2055,6343,4739" />
            </Field>
          )}
          {!canRun && <PermissionNote permission="flow.run" action="starting or stopping the flow listener" />}
          {sessions.length === 0 ? (
            <EmptyState title="No flow sessions yet" sub="Start the listener and point an exporter at the collector address above." />
          ) : (
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  <th scope="col" className="py-2 pr-2">Status</th>
                  <th scope="col" className="py-2 pr-2">Ports</th>
                  <th scope="col" className="py-2 pr-2">Started</th>
                  <th scope="col" className="py-2 pr-2">Stopped</th>
                  <th scope="col" className="py-2 pr-2">Records</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={String(s.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                    <td className="py-2 pr-2">
                      <span className="inline-flex items-center gap-1">
                        <Badge color={s.status === 'listening' ? 'green' : 'slate'}>{s.status}</Badge>
                        {s.status === 'listening' && stale && <Badge color="amber">Stale</Badge>}
                      </span>
                    </td>
                    <td className="py-2 pr-2 font-mono">{Array.isArray(s.ports) ? s.ports.join(', ') : (s.ports ?? '—')}</td>
                    <td className="py-2 pr-2">{formatDateTime(s.started_at)}</td>
                    <td className="py-2 pr-2">{formatDateTime(s.stopped_at)}</td>
                    <td className="py-2 pr-2 tabular-nums">{s.records_received ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </Card>
      <Card className="mt-4">
        <CardHeader
          title="Flow records"
          sub="Newest first — the records behind the session counts above. Filters are exact IP matches."
        />
        <div className="space-y-4 p-5">
          <div className="flex flex-wrap items-end gap-3">
            <Field dense label="Source IP" htmlFor="flow-src-ip">
              <input id="flow-src-ip" className={inputCls} value={srcIp} onChange={(e) => setSrcIp(e.target.value)} placeholder="192.168.1.20" onKeyDown={(e) => { if (e.key === 'Enter') applyFilters() }} />
            </Field>
            <Field dense label="Destination IP" htmlFor="flow-dst-ip">
              <input id="flow-dst-ip" className={inputCls} value={dstIp} onChange={(e) => setDstIp(e.target.value)} placeholder="8.8.8.8" onKeyDown={(e) => { if (e.key === 'Enter') applyFilters() }} />
            </Field>
            <Field dense label="Exporter IP" htmlFor="flow-exporter-ip">
              <input id="flow-exporter-ip" className={inputCls} value={exporterIp} onChange={(e) => setExporterIp(e.target.value)} placeholder="192.168.1.1" onKeyDown={(e) => { if (e.key === 'Enter') applyFilters() }} />
            </Field>
            <Button onClick={applyFilters} disabled={recordsLoading}>Filter</Button>
            {(srcIp || dstIp || exporterIp) && <Button variant="ghost" onClick={clearFilters} disabled={recordsLoading}>Clear</Button>}
          </div>
          {recordsError && <ErrorBox message={recordsError} onRetry={() => void loadRecords(page, { src_ip: srcIp.trim(), dst_ip: dstIp.trim(), exporter_ip: exporterIp.trim() })} />}
          {recordsLoading ? (
            <Skeleton className="h-48" />
          ) : records.length === 0 ? (
            <EmptyState title="No flow records yet" sub="Start the listener and point an exporter at the collector address above." />
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                      <th scope="col" className="py-2 pr-2">Time</th>
                      <th scope="col" className="py-2 pr-2">Source IP</th>
                      <th scope="col" className="py-2 pr-2">Destination IP</th>
                      <th scope="col" className="py-2 pr-2">Src port</th>
                      <th scope="col" className="py-2 pr-2">Dst port</th>
                      <th scope="col" className="py-2 pr-2">Protocol</th>
                      <th scope="col" className="py-2 pr-2 text-right">Bytes</th>
                      <th scope="col" className="py-2 pr-2 text-right">Packets</th>
                      <th scope="col" className="py-2 pr-2">IOC verdict</th>
                      <th scope="col" className="py-2 pr-2">Exporter</th>
                      <th scope="col" className="py-2 pr-2">Version</th>
                    </tr>
                  </thead>
                  <tbody>
                    {records.map((r) => (
                      <tr key={r.id} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                        <td className="whitespace-nowrap py-2 pr-2">{formatDateTime(r.start_time || r.created_at)}</td>
                        <td className="py-2 pr-2 font-mono">
                          {r.src_device_id ? (
                            <Link to={`/devices/${r.src_device_id}`} className="font-medium text-teal-600 hover:underline dark:text-teal-400">{r.src_ip}</Link>
                          ) : r.src_ip}
                        </td>
                        <td className="py-2 pr-2 font-mono">
                          {r.dst_device_id ? (
                            <Link to={`/devices/${r.dst_device_id}`} className="font-medium text-teal-600 hover:underline dark:text-teal-400">{r.dst_ip}</Link>
                          ) : r.dst_ip}
                        </td>
                        <td className="py-2 pr-2 tabular-nums">{r.src_port ?? '—'}</td>
                        <td className="py-2 pr-2 tabular-nums">{r.dst_port ?? '—'}</td>
                        <td className="py-2 pr-2">{r.protocol === 6 ? 'TCP' : r.protocol === 17 ? 'UDP' : r.protocol === 1 ? 'ICMP' : (r.protocol ?? '—')}</td>
                        <td className="py-2 pr-2 text-right tabular-nums">{typeof r.bytes === 'number' ? r.bytes.toLocaleString('en-GB') : '—'}</td>
                        <td className="py-2 pr-2 text-right tabular-nums">{typeof r.packets === 'number' ? r.packets.toLocaleString('en-GB') : '—'}</td>
                        <td className="py-2 pr-2">
                          <Badge color={r.ioc_verdict === 'malicious' ? 'red' : r.ioc_verdict === 'clean' ? 'green' : 'slate'}>
                            {r.ioc_verdict === 'malicious' ? 'Malicious' : r.ioc_verdict === 'clean' ? 'Clean' : 'Not checked'}
                          </Badge>
                        </td>
                        <td className="py-2 pr-2 font-mono">{r.exporter_ip ?? '—'}</td>
                        <td className="py-2 pr-2">{r.flow_version ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="flex items-center gap-3 text-sm">
                <Button variant="ghost" disabled={page === 0 || recordsLoading} onClick={() => void loadRecords(page - 1, { src_ip: srcIp.trim(), dst_ip: dstIp.trim(), exporter_ip: exporterIp.trim() })}>← Previous</Button>
                <span className="text-slate-500 dark:text-slate-400">Page {page + 1}</span>
                <Button variant="ghost" disabled={records.length < RECORDS_PAGE || recordsLoading} onClick={() => void loadRecords(page + 1, { src_ip: srcIp.trim(), dst_ip: dstIp.trim(), exporter_ip: exporterIp.trim() })}>Next →</Button>
              </div>
            </>
          )}
        </div>
      </Card>
    </div>
  )
}

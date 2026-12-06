import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { api, asArray, getErrorMessage, importSyslogIngestFile, saveBlob } from '../api/client'
import type { SyslogIngestAlert, SyslogIngestOverview, SyslogIngestReview, SyslogIngestRollup, SyslogIngestSource, SyslogIngestStatus } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import DateRangePicker from '../components/DateRangePicker'
import { GenericBarChart, GenericLineChart } from '../components/Charts'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { useAuth } from '../context/AuthContext'

/** Syslog ingest (1.18.0): INBOUND log collection — your own devices
 *  send syslog TO MosNIC (514 UDP / 514 TCP / 6514 TLS), rsyslog
 *  writes straight to Postgres, and MosNIC keeps per-minute rollups
 *  — raw lines are never kept past 24 hours. This is the opposite
 *  direction from Syslog / SIEM (1.12.0), which streams MosNIC
 *  events OUT to a SIEM.
 *
 *  Plain-language notes (brief §5.2/§6.3):
 *  - Owned vs not-owned: a source IP is "owned" when it falls inside
 *    your owned networks (System settings, or the per-source
 *    override); anything else is external, and addresses that match
 *    neither are "unknown" — never shown as owned or external.
 *  - DNS: nothing on this page is resolved automatically. IPs are
 *    resolved only when you ask (click-to-resolve or Resolve top
 *    talkers), and the answer is cached for a day.
 *  - A source sends TO MosNIC, so there is no connection to open:
 *    Test checks the feature is on, the receiver is alive, the
 *    sender is in the allowlist and the source has been seen. */

const KIND_LABELS: Record<string, string> = {
  opnsense: 'OPNsense', generic: 'Generic', pfsense: 'pfSense',
  suricata: 'Suricata', aegis: 'AegisFW', unbound: 'Unbound',
  'cisco-ios': 'Cisco IOS', 'cisco-nxos': 'Cisco NX-OS',
  'cisco-asa': 'Cisco ASA/FTD', paloalto: 'Palo Alto',
  fortigate: 'FortiGate', juniper: 'Juniper',
  checkpoint: 'Check Point', sophos: 'Sophos', meraki: 'Meraki',
  aruba: 'Aruba', vmware: 'VMware', windows: 'Windows', linux: 'Linux',
}
const PROTOCOL_LABELS: Record<string, string> = { udp: 'UDP', tcp: 'TCP', tls: 'TLS' }
const FORMAT_LABELS: Record<string, string> = {
  auto: 'Auto-detect', rfc3164: 'RFC 3164 (BSD)', rfc5424: 'RFC 5424',
  cef: 'CEF', json: 'JSON',
}
const STATUS_COLORS: Record<string, 'green' | 'red' | 'amber' | 'slate'> = {
  ok: 'green', silent: 'amber', throttled: 'amber', quarantined: 'red', never: 'slate',
}
const OWNERSHIP_COLORS: Record<string, 'green' | 'amber' | 'slate' | 'red'> = {
  owned: 'green', external: 'amber', unknown: 'slate', blocked: 'red',
}
const REVIEW_LABELS: Record<string, string> = {
  owned_no_device: 'Owned address, no device in inventory',
  external_in_owned_range: 'External address inside an owned range',
  trusted_device_hammering: 'Trusted device sending far too much',
}
const ALERT_LABELS: Record<string, string> = {
  rate: 'Sending too fast', flood: 'Flooding', silent: 'Gone quiet',
  parse_failures: 'Lines could not be read', receiver_down: 'Receiver down',
}

type Tab = 'overview' | 'sources' | 'events' | 'alerts' | 'reviews'

export default function SyslogIngest() {
  const [tab, setTab] = useState<Tab>('overview')
  const [status, setStatus] = useState<SyslogIngestStatus | null>(null)
  const [overview, setOverview] = useState<SyslogIngestOverview | null>(null)
  const [alerts, setAlerts] = useState<SyslogIngestAlert[]>([])
  const [reviews, setReviews] = useState<SyslogIngestReview[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [hours, setHours] = useState(24)
  const { push } = useToast()
  const { hasPermission, isAdmin } = useAuth()
  const canManage = hasPermission('syslog_ingest.manage')
  const canRun = hasPermission('syslog_ingest.run')
  const canDelete = hasPermission('syslog_ingest.delete')
  const canExport = hasPermission('syslog_ingest.export')
  const canImport = hasPermission('syslog_ingest.import')
  const canArchive = hasPermission('syslog_ingest.archive')
  const canReview = hasPermission('syslog_ingest.review')

  const load = useCallback(() => {
    setLoading(true)
    Promise.all([
      api.getSyslogIngestStatus().then(setStatus),
      api.getSyslogIngestOverview(hours).then(setOverview),
      api.listSyslogIngestAlerts().then((r) => setAlerts(asArray<SyslogIngestAlert>(r))),
      api.listSyslogIngestReviews().then((r) => setReviews(asArray<SyslogIngestReview>(r))),
    ])
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [hours])
  useEffect(() => { load() }, [load])

  async function runAction(label: string, fn: () => Promise<unknown>, doneMsg?: string) {
    setBusy(true)
    try {
      await fn()
      push('success', doneMsg ?? `${label} done.`)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const pendingReviews = reviews.filter((r) => r.status === 'pending').length
  const activeAlerts = alerts.filter((a) => a.status === 'active').length

  return (
    <div className="space-y-4">
      <PageHeader title="Syslog ingest" sub="Logs from your own devices — collected here, rolled up by the minute, never kept raw past a day."
        actions={<HelpGuideLink guideId="syslog-ingest" />}
      />
      {error && <ErrorBox message={error} onRetry={load} />}
      {loading && !status ? (
        <Skeleton className="h-64" />
      ) : status && (
        <>
          {!status.enabled && (
            <div className="rounded-lg border border-amber-300 bg-amber-50 dark:border-amber-800 dark:bg-amber-950 px-4 py-3 text-sm text-amber-900 dark:text-amber-200">
              Syslog ingest is off. Turn it on in System settings (Syslog ingest section) — until then the receiver
              listens but drops everything, and nothing is kept.
            </div>
          )}
          {status.disk_guard && (status.disk_guard as Record<string, unknown>).level === 2 && (
            <div className="rounded-lg border border-red-300 bg-red-50 dark:border-red-800 dark:bg-red-950 px-4 py-3 text-sm text-red-900 dark:text-red-200">
              Intake is paused — disk is critically low (disk guard level 2). Free disk space, then resume the
              receiver from the Sources tab. Nothing is being collected right now.
            </div>
          )}
          <div className="grid gap-4 md:grid-cols-4">
            <Card><div className="text-sm text-slate-500 dark:text-slate-400">Receiver</div>
              <div className="mt-1 flex items-center gap-2">
                <Badge color={status.receiver.alive ? 'green' : 'red'}>{status.receiver.alive ? 'Alive' : 'Down'}</Badge>
                {status.receiver.at && <span className="text-xs text-slate-500">last heartbeat {formatDateTime(status.receiver.at)}</span>}
              </div>
              <div className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                Listeners: {(status.receiver.listeners || []).join(', ') || '—'} · received {status.receiver.received ?? '—'} ·
                dropped {status.receiver.dropped ?? '—'} · queue {status.receiver.queue_depth ?? '—'}
              </div>
            </Card>
            <Card><div className="text-sm text-slate-500 dark:text-slate-400">Sources</div>
              <div className="mt-1 text-2xl font-semibold">{status.sources.length}</div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                {status.sources.filter((s) => s.enabled).length} enabled · {status.sources.filter((s) => s.status !== 'ok').length} need attention
              </div>
            </Card>
            <Card><div className="text-sm text-slate-500 dark:text-slate-400">Pending reviews</div>
              <div className="mt-1 text-2xl font-semibold">{pendingReviews}</div>
              <div className="text-xs text-slate-500 dark:text-slate-400">Addresses that need your call — owned or not?</div>
            </Card>
            <Card><div className="text-sm text-slate-500 dark:text-slate-400">Active alerts</div>
              <div className="mt-1 text-2xl font-semibold">{activeAlerts}</div>
              <div className="text-xs text-slate-500 dark:text-slate-400">
                Last aggregation: {status.last_aggregation && (status.last_aggregation as Record<string, unknown>).at
                  ? formatDateTime(String((status.last_aggregation as Record<string, unknown>).at)) : 'never'}
              </div>
            </Card>
          </div>

          <div className="flex flex-wrap gap-2">
            {(['overview', 'sources', 'events', 'alerts', 'reviews'] as Tab[]).map((t) => (
              <Button key={t} variant={tab === t ? 'primary' : 'secondary'} onClick={() => setTab(t)}>
                {t === 'overview' ? 'Overview' : t === 'sources' ? `Sources (${status.sources.length})`
                  : t === 'events' ? 'Events' : t === 'alerts' ? `Alerts (${activeAlerts})` : `Reviews (${pendingReviews})`}
              </Button>
            ))}
            <span className="flex-1" />
            {canRun && <Button variant="secondary" disabled={busy} onClick={() => runAction('Aggregation', () => api.aggregateSyslogIngestNow(), 'Aggregation queued — it runs on the worker; the last-aggregation time updates when it finishes.')}>Aggregate now</Button>}
            {canRun && <Button variant="secondary" disabled={busy} onClick={() => runAction('Reclassification', () => api.reclassifySyslogIngest())}>Reclassify</Button>}
            {canManage && <Button variant="secondary" disabled={busy} onClick={() => runAction('Receiver reload', () => api.reloadSyslogIngest())}>Reload receiver</Button>}
          </div>

          {tab === 'overview' && (
            <OverviewTab overview={overview} hours={hours} setHours={setHours} onResolve={async (ip) => {
              try {
                const r = await api.resolveSyslogIngestIp(ip)
                push('success', r.reverse_dns ? `${ip} resolves to ${r.reverse_dns}${r.asn ? ` (${r.asn})` : ''}` : `${ip}: ${r.note || 'no reverse DNS'}`)
              } catch (e) { push('error', getErrorMessage(e)) }
            }} canRun={canRun} onResolveTop={() => runAction('Resolve top talkers', () => api.resolveSyslogIngestTop(20))} />
          )}
          {tab === 'sources' && (
            <SourcesTab sources={status.sources} onChanged={load} canManage={canManage} canDelete={canDelete} />
          )}
          {tab === 'events' && (
            <EventsTab sources={status.sources} onChanged={load} canExport={canExport} canImport={canImport} canDelete={canDelete} isAdmin={isAdmin} />
          )}
          {tab === 'alerts' && (
            <AlertsTab alerts={alerts} onChanged={load} canArchive={canArchive} canDelete={canDelete} />
          )}
          {tab === 'reviews' && (
            <ReviewsTab reviews={reviews} onChanged={load} canReview={canReview} />
          )}
        </>
      )}
    </div>
  )
}

function OverviewTab({ overview, hours, setHours, onResolve, canRun, onResolveTop }: {
  overview: SyslogIngestOverview | null
  hours: number
  setHours: (h: number) => void
  onResolve: (ip: string) => void
  canRun: boolean
  onResolveTop: () => void
}) {
  if (!overview) return <Skeleton className="h-64" />
  const series = overview.series.map((s) => ({ date: new Date(s.hour).toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' }), value: s.count }))
  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-base font-semibold">Messages per hour</h2>
          <span className="flex-1" />
          <select className={inputCls} value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Time range">
            <option value={24}>Last 24 hours</option>
            <option value={72}>Last 3 days</option>
            <option value={168}>Last 7 days</option>
          </select>
        </div>
        {series.length === 0
          ? <EmptyState title="No messages yet" sub="Nothing has arrived in this window — check a source is sending, or wait for the next aggregation (every minute)." />
          : <GenericLineChart data={series} name="Messages" />}
      </Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <h2 className="text-base font-semibold">Top talkers</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{overview.dns_note}</p>
          {overview.top_talkers.length === 0
            ? <EmptyState title="No talkers yet" sub="Top talkers appear once messages have been aggregated." />
            : (
              <table className="mt-2 w-full text-left text-sm">
                <thead><tr className="text-slate-500 dark:text-slate-400"><th className="py-1 pr-2">Source IP</th><th className="py-1 pr-2">Ownership</th><th className="py-1 pr-2">Device</th><th className="py-1 pr-2 text-right">Messages</th><th /></tr></thead>
                <tbody>
                  {overview.top_talkers.map((t) => (
                    <tr key={t.src_ip} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-1 pr-2 font-mono text-xs">{t.src_ip}</td>
                      <td className="py-1 pr-2"><Badge color={OWNERSHIP_COLORS[t.ownership] || 'slate'}>{t.ownership}</Badge></td>
                      <td className="py-1 pr-2">{t.device_hostname || '—'}</td>
                      <td className="py-1 pr-2 text-right">{t.count.toLocaleString('en-GB')}</td>
                      <td className="py-1 text-right">{canRun && <Button variant="secondary" onClick={() => onResolve(t.src_ip)}>Resolve</Button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          {canRun && overview.top_talkers.length > 0 && (
            <div className="mt-3"><Button variant="secondary" onClick={onResolveTop}>Resolve top talkers</Button></div>
          )}
        </Card>
        <div className="space-y-4">
          <Card>
            <h2 className="text-base font-semibold">Actions seen</h2>
            {overview.actions.length === 0
              ? <EmptyState title="No actions yet" sub="Firewall allow/deny and similar actions appear here once parsed." />
              : <GenericBarChart data={overview.actions.map((a) => ({ label: a.action, value: a.count }))} />}
          </Card>
          <Card>
            <h2 className="text-base font-semibold">Busiest destination ports</h2>
            {overview.dst_ports.length === 0
              ? <EmptyState title="No ports yet" sub="Destination ports appear here once parsed." />
              : <GenericBarChart data={overview.dst_ports.map((p) => ({ label: p.dst_port === null ? '—' : String(p.dst_port), value: p.count }))} />}
          </Card>
        </div>
      </div>
      <Card>
        <h2 className="text-base font-semibold">Ownership split</h2>
        {overview.ownership.length === 0
          ? <EmptyState title="No messages to split yet" sub="Owned / external / unknown counts appear once messages arrive." />
          : (
            <div className="mt-2 flex flex-wrap gap-2">
              {overview.ownership.map((o) => (
                <Badge key={o.ownership} color={OWNERSHIP_COLORS[o.ownership] || 'slate'}>{o.ownership}: {o.count.toLocaleString('en-GB')}</Badge>
              ))}
            </div>
          )}
      </Card>
    </div>
  )
}

function SourcesTab({ sources, onChanged, canManage, canDelete }: {
  sources: SyslogIngestSource[]
  onChanged: () => void
  canManage: boolean
  canDelete: boolean
}) {
  const [name, setName] = useState('')
  const [kind, setKind] = useState('generic')
  const [allowedSender, setAllowedSender] = useState('')
  const [protocol, setProtocol] = useState('udp')
  const [format, setFormat] = useState('auto')
  const [host, setHost] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  // 1.30.1 D5: the per-source rate cap was removed (Mo 2026-12-05)
  // — it was never enforced; only the global cap applies.
  const [busy, setBusy] = useState(false)
  const [testing, setTesting] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<Record<string, string>>({})
  const [deleting, setDeleting] = useState<SyslogIngestSource | null>(null)
  const { push } = useToast()

  async function create(e: FormEvent) {
    e.preventDefault()
    if (!name.trim()) { push('error', 'Give the source a name.'); return }
    if (!allowedSender.trim()) { push('error', 'Give the sender address — only that address (or range) may send to this source.'); return }
    setBusy(true)
    try {
      await api.createSyslogIngestSource({
        name: name.trim(), kind, allowed_sender: allowedSender.trim(), protocol, format,
        host: host.trim() || null,
        tls_client_fingerprint: fingerprint.trim() || null,
      })
      push('success', `Source ${name.trim()} added — point the device at ${window.location.hostname}:5514 (UDP/TCP) or :6514 (TLS).`)
      setName(''); setAllowedSender(''); setHost(''); setFingerprint('')
      onChanged()
    } catch (err) { push('error', getErrorMessage(err)) } finally { setBusy(false) }
  }

  async function test(id: string) {
    setTesting(id)
    try {
      const r = await api.testSyslogIngestSource(id)
      setTestResults((prev) => ({ ...prev, [id]: r.detail || r.status }))
    } catch (e) { setTestResults((prev) => ({ ...prev, [id]: getErrorMessage(e) })) } finally { setTesting(null) }
  }

  return (
    <div className="space-y-4">
      <Card>
        <h2 className="text-base font-semibold">Sources</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          A source is one device (or one kind of device) that sends logs to MosNIC. Only the sender address you list
          may send to it — anything else is dropped at the door and counted. Your devices send to port 5514 (UDP or
          TCP) or 6514 (TLS); the receiver listens on your home network only.
        </p>
        {sources.length === 0
          ? <EmptyState title="No sources yet" sub="Add your first source below — OPNsense, Suricata, Unbound, AegisFW, or anything that speaks syslog." />
          : (
            <div className="mt-2 overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-sm">
                <thead><tr className="text-slate-500 dark:text-slate-400">
                  <th className="py-1 pr-2">Name</th><th className="py-1 pr-2">Kind</th><th className="py-1 pr-2">Sender</th>
                  <th className="py-1 pr-2">Protocol</th><th className="py-1 pr-2">Status</th><th className="py-1 pr-2">Last seen</th>
                  <th className="py-1 pr-2 text-right">Messages</th><th />
                </tr></thead>
                <tbody>
                  {sources.map((s) => (
                    <tr key={s.id} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-2 pr-2 font-medium">{s.name}{!s.enabled && <span className="ml-2 text-xs text-slate-500">(off)</span>}</td>
                      <td className="py-2 pr-2">{KIND_LABELS[s.kind] || s.kind}</td>
                      <td className="py-2 pr-2 font-mono text-xs">{s.allowed_sender}</td>
                      <td className="py-2 pr-2">{PROTOCOL_LABELS[s.protocol]} · {FORMAT_LABELS[s.format]}</td>
                      <td className="py-2 pr-2"><Badge color={STATUS_COLORS[s.status] || 'slate'}>{s.status}</Badge>
                        {s.last_error && <div className="text-xs text-red-600 dark:text-red-400">{s.last_error}</div>}
                        {testResults[s.id] && <div className="text-xs text-slate-500">{testResults[s.id]}</div>}
                      </td>
                      <td className="py-2 pr-2">{s.last_seen_at ? formatDateTime(s.last_seen_at) : 'never'}</td>
                      <td className="py-2 pr-2 text-right">{s.messages_received.toLocaleString('en-GB')}</td>
                      <td className="py-2 text-right whitespace-nowrap">
                        {canManage && <Button variant="secondary" disabled={testing === s.id} onClick={() => test(s.id)}>Test</Button>}
                        {canManage && (s.status === 'throttled' || s.status === 'quarantined') && (
                          <Button variant="secondary" onClick={async () => { try { await api.resumeSyslogIngestSource(s.id); push('success', `${s.name} resumed.`); onChanged() } catch (e) { push('error', getErrorMessage(e)) } }}>Resume</Button>
                        )}
                        {canDelete && <Button variant="danger" onClick={() => setDeleting(s)}>Delete</Button>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Card>
      {canManage && (
        <Card>
          <h2 className="text-base font-semibold">Add a source</h2>
          <form onSubmit={create} className="mt-3 grid gap-3 md:grid-cols-2">
            <Field label="Name" hint="e.g. OPNsense firewall"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="OPNsense firewall" /></Field>
            <Field label="Kind"><select className={inputCls} value={kind} onChange={(e) => setKind(e.target.value)}>
              {Object.entries(KIND_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select></Field>
            <Field label="Sender address" hint="The device's IP, or a range like 192.168.1.0/24. Only this sender may use this source."><input className={inputCls} value={allowedSender} onChange={(e) => setAllowedSender(e.target.value)} placeholder="192.168.1.1" /></Field>
            <Field label="Protocol"><select className={inputCls} value={protocol} onChange={(e) => setProtocol(e.target.value)}>
              {Object.entries(PROTOCOL_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select></Field>
            <Field label="Format"><select className={inputCls} value={format} onChange={(e) => setFormat(e.target.value)}>
              {Object.entries(FORMAT_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select></Field>
            <Field label="Host (optional)" hint="Where the device lives — shown for your reference only."><input className={inputCls} value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.1" /></Field>
            <Field label="TLS client fingerprint (optional)" hint="For TLS sources: only a client certificate with this fingerprint is accepted. Leave empty to accept any certificate signed by MosNIC's CA."><input className={inputCls} value={fingerprint} onChange={(e) => setFingerprint(e.target.value)} placeholder="SHA256 fingerprint" /></Field>
            <div className="md:col-span-2"><Button type="submit" disabled={busy}>Add source</Button></div>
          </form>
        </Card>
      )}
      {deleting && (
        <ConfirmDialog
          open={deleting !== null}
          title={`Delete source ${deleting.name}?`}
          message={`This also deletes all of its rollups and alerts — ${deleting.messages_received.toLocaleString('en-GB')} messages' worth of history. This cannot be undone.`}
          confirmLabel="Delete source"
          onClose={() => setDeleting(null)}
          onConfirm={() => {
            const id = deleting.id
            const name = deleting.name
            void (async () => {
              try { await api.deleteSyslogIngestSource(id); push('success', `Source ${name} deleted.`); onChanged() }
              catch (e) { push('error', getErrorMessage(e)) } finally { setDeleting(null) }
            })()
          }}
        />
      )}
    </div>
  )
}

function EventsTab({ sources, onChanged, canExport, canImport, canDelete, isAdmin }: {
  sources: SyslogIngestSource[]
  onChanged: () => void
  canExport: boolean
  canImport: boolean
  canDelete: boolean
  isAdmin: boolean
}) {
  // 1.19.0: filtering is server-side now. Every control below is sent
  // to GET /syslog-ingest/rollups on load — the old client-side filter
  // over the newest 100 rows hid any rollup older than that.
  const [from, setFrom] = useState<string | undefined>(undefined)
  const [to, setTo] = useState<string | undefined>(undefined)
  const [srcIp, setSrcIp] = useState('')
  const [hostname, setHostname] = useState('')
  const [dstPort, setDstPort] = useState('')
  const [deviceId, setDeviceId] = useState('')
  const [ownership, setOwnership] = useState('')
  const [action, setAction] = useState('')
  const [sourceId, setSourceId] = useState('')
  const [q, setQ] = useState('')
  const [rollups, setRollups] = useState<SyslogIngestRollup[]>([])
  // Server total for the current filter (X-Total-Count via getPage —
  // the plain request helper does not expose the header). The delete
  // card's count is this total, not the page size.
  const [total, setTotal] = useState<number | null>(null)
  const [eventsLoading, setEventsLoading] = useState(false)
  const [eventsError, setEventsError] = useState('')
  const [busy, setBusy] = useState(false)
  const [importSource, setImportSource] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)
  // Devices seen in loaded rollups (no new endpoint): merged across
  // loads so a picked device stays in the dropdown even when a later
  // filter narrows the page away from it.
  const [knownDevices, setKnownDevices] = useState<Map<string, string>>(new Map())
  const { push } = useToast()

  const filterParams = useCallback((): Record<string, string | number | undefined> => {
    const port = dstPort.trim() === '' ? undefined : Number(dstPort)
    return {
      from: from || undefined,
      to: to || undefined,
      source_id: sourceId || undefined,
      // DECISION (1.19.0): the "Source IP contains…" box keeps its
      // substring behaviour server-side via src_ip_contains — the
      // page must not silently change it to the exact-match src_ip.
      src_ip_contains: srcIp.trim() || undefined,
      hostname: hostname.trim() || undefined,
      dst_port: port !== undefined && Number.isFinite(port) ? Math.trunc(port) : undefined,
      device_id: deviceId || undefined,
      ownership: ownership || undefined,
      action: action.trim() || undefined,
      q: q.trim() || undefined,
    }
  }, [from, to, sourceId, srcIp, hostname, dstPort, deviceId, ownership, action, q])

  const loadEvents = useCallback(async () => {
    setEventsLoading(true)
    setEventsError('')
    try {
      const page = await api.listSyslogIngestRollupsPage({ ...filterParams(), limit: 100 })
      setRollups(page.items)
      setTotal(page.total)
      setKnownDevices((prev) => {
        const next = new Map(prev)
        for (const r of page.items) {
          if (r.device_id && r.device_hostname && !next.has(r.device_id)) next.set(r.device_id, r.device_hostname)
        }
        return next
      })
    } catch (e) {
      setEventsError(getErrorMessage(e))
    } finally {
      setEventsLoading(false)
    }
  }, [filterParams])

  // Reload (debounced so typing in a box does not fire a request per
  // keystroke) whenever any filter changes.
  useEffect(() => {
    const t = window.setTimeout(() => void loadEvents(), 300)
    return () => window.clearTimeout(t)
  }, [loadEvents])

  const devices = useMemo(
    () => [...knownDevices.entries()].map(([id, name]) => ({ id, hostname: name })),
    [knownDevices],
  )

  function clearAll() {
    setFrom(undefined)
    setTo(undefined)
    setSrcIp('')
    setHostname('')
    setDstPort('')
    setDeviceId('')
    setOwnership('')
    setAction('')
    setSourceId('')
    setQ('')
  }

  const shownCount = total ?? rollups.length

  async function doExport(format: 'csv' | 'json') {
    setBusy(true)
    try {
      const { blob, filename } = await api.exportSyslogIngestRollups(filterParams(), format)
      saveBlob(blob, filename)
      push('success', `Exported ${shownCount} rollup(s) as ${format.toUpperCase()}.`)
    } catch (e) { push('error', getErrorMessage(e)) } finally { setBusy(false) }
  }

  async function doImport(file: File) {
    if (!importSource) { push('error', 'Pick the source this file belongs to first.'); return }
    setBusy(true)
    try {
      const r = await importSyslogIngestFile(importSource, file)
      push('success', `Imported ${r.lines} lines into ${r.rollups} rollup(s) (${r.parse_failures} lines could not be read).`)
      onChanged()
      void loadEvents()
    } catch (e) { push('error', getErrorMessage(e)) } finally { setBusy(false) }
  }

  async function doDelete() {
    // Ids are fetched for the current filter (limit 1,000, as before)
    // and deleted by id; the count shown is the server total.
    setBusy(true)
    try {
      const page = await api.listSyslogIngestRollupsPage({ ...filterParams(), limit: 1000 })
      const ids = page.items.map((r) => r.id)
      if (ids.length === 0) { push('error', 'Nothing to delete for these filters.'); return }
      const r = await api.post<{ deleted: number }>('/syslog-ingest/rollups/bulk-delete', { ids, confirmation: 'DELETE' })
      push('success', `Deleted ${r.deleted} rollup(s).`)
      onChanged()
      void loadEvents()
    } catch (e) { push('error', getErrorMessage(e)) } finally { setBusy(false); setConfirmDelete(false) }
  }

  return (
    <div className="space-y-4">
      <Card>
        <h2 className="text-base font-semibold">Events (per-minute rollups)</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          One row per source IP, destination and minute — not raw lines. Raw lines are kept at most 24 hours and
          then dropped; the rollups are the record. Exported rows match the rows you see here, for the same filters.
          The date filter matches the rollup minute.
        </p>
        <div className="mt-3 flex flex-wrap gap-2">
          <DateRangePicker
            label="Events in this range"
            from={from ?? null}
            to={to ?? null}
            onChange={({ from: f, to: t }) => { setFrom(f); setTo(t) }}
          />
          <select className={inputCls} value={sourceId} onChange={(e) => setSourceId(e.target.value)} aria-label="Source">
            <option value="">All sources</option>
            {sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
          <input className={inputCls} value={srcIp} onChange={(e) => setSrcIp(e.target.value)} placeholder="Source IP contains…" aria-label="Source IP" />
          <input className={inputCls} value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="Hostname — devices and names already looked up" aria-label="Hostname" />
          <input className={inputCls} type="number" min={0} value={dstPort} onChange={(e) => setDstPort(e.target.value)} placeholder="Destination port" aria-label="Destination port" />
          <select className={inputCls} value={deviceId} onChange={(e) => setDeviceId(e.target.value)} aria-label="Device">
            <option value="">All devices</option>
            {devices.map((d) => <option key={d.id} value={d.id}>{d.hostname}</option>)}
          </select>
          <select className={inputCls} value={ownership} onChange={(e) => setOwnership(e.target.value)} aria-label="Ownership">
            <option value="">Any ownership</option>
            <option value="owned">Owned</option>
            <option value="external">External</option>
            <option value="unknown">Unknown</option>
            <option value="blocked">Blocked</option>
          </select>
          <input className={inputCls} value={action} onChange={(e) => setAction(e.target.value)} placeholder="Action (e.g. pass)" aria-label="Action" />
          <input className={inputCls} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search the sample message…" aria-label="Search the sample message" />
          <Button variant="secondary" onClick={clearAll}>Clear all</Button>
          <span className="flex-1" />
          {canExport && <Button variant="secondary" disabled={busy} onClick={() => doExport('csv')}>Export CSV</Button>}
          {canExport && <Button variant="secondary" disabled={busy} onClick={() => doExport('json')}>Export JSON</Button>}
        </div>
        {eventsError && <div className="mt-3"><ErrorBox message={eventsError} onRetry={() => void loadEvents()} /></div>}
        {rollups.length === 0 && !eventsLoading
          ? <EmptyState title="No events yet" sub="Rollups appear here once a source has sent logs and the minute aggregation has run (every minute)." />
          : (
            <div className="mt-2 overflow-x-auto">
              <table className="w-full min-w-[860px] text-left text-sm">
                <thead><tr className="text-slate-500 dark:text-slate-400">
                  <th className="py-1 pr-2">Minute</th><th className="py-1 pr-2">Source IP</th><th className="py-1 pr-2">Destination</th>
                  <th className="py-1 pr-2">Action</th><th className="py-1 pr-2">Ownership</th><th className="py-1 pr-2">Device</th>
                  <th className="py-1 pr-2 text-right">Count</th><th className="py-1 pr-2">Sample</th>
                </tr></thead>
                <tbody>
                  {rollups.map((r) => (
                    <tr key={r.id} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-1 pr-2 whitespace-nowrap">{formatDateTime(r.minute)}</td>
                      <td className="py-1 pr-2 font-mono text-xs">{r.src_ip}</td>
                      <td className="py-1 pr-2 font-mono text-xs">{r.dst_ip ? `${r.dst_ip}${r.dst_port ? `:${r.dst_port}` : ''}` : '—'}</td>
                      <td className="py-1 pr-2">{r.action || '—'}</td>
                      <td className="py-1 pr-2"><Badge color={OWNERSHIP_COLORS[r.ownership] || 'slate'}>{r.ownership}</Badge></td>
                      <td className="py-1 pr-2">{r.device_hostname || '—'}</td>
                      <td className="py-1 pr-2 text-right">{r.count.toLocaleString('en-GB')}</td>
                      <td className="py-1 pr-2 max-w-[280px] truncate text-xs text-slate-500" title={r.sample_msg || ''}>{r.sample_msg || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {total !== null && total > rollups.length && <p className="mt-2 text-xs text-slate-500">Showing {rollups.length} of {total} — narrow the filters or export for the full set.</p>}
              {total === null && rollups.length >= 100 && <p className="mt-2 text-xs text-slate-500">Showing {rollups.length} rollup(s) — narrow the filters or export for the full set.</p>}
            </div>
          )}
      </Card>
      {canImport && (
        <Card>
          <h2 className="text-base font-semibold">Import a saved syslog file</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Parsed with the same parsers as live ingestion and rolled up with the file marked as imported (max 50 MB).
            Useful for a log file you saved before MosNIC was listening.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <select className={inputCls} value={importSource} onChange={(e) => setImportSource(e.target.value)} aria-label="Import into source">
              <option value="">Pick a source…</option>
              {sources.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
            </select>
            <label className="cursor-pointer rounded-md border border-slate-300 dark:border-slate-600 px-3 py-2 text-sm hover:bg-slate-100 dark:hover:bg-slate-800">
              Choose file…
              <input type="file" className="hidden" disabled={busy} onChange={(e) => { const f = e.target.files?.[0]; if (f) void doImport(f); e.target.value = '' }} />
            </label>
          </div>
        </Card>
      )}
      {canDelete && isAdmin && (
        <Card>
          <h2 className="text-base font-semibold">Delete rollups</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            Deletes the rollups matching the filters above (up to 1,000 at a time). Superadmin only, and
            it asks you to type DELETE — this is the A1 delete pattern, one action at a time, never a bulk purge.
          </p>
          <div className="mt-3"><Button variant="danger" disabled={busy || shownCount === 0} onClick={() => setConfirmDelete(true)}>Delete {shownCount} shown rollup(s)</Button></div>
        </Card>
      )}
      {confirmDelete && (
        <ConfirmDialog
          open={confirmDelete}
          title={`Delete ${shownCount} rollup(s)?`}
          message="This deletes the rollups matching the current filters (up to 1,000). Raw lines are unaffected — they age out on their own. This cannot be undone."
          confirmLabel="Delete rollups"
          requireType="DELETE"
          onClose={() => setConfirmDelete(false)}
          onConfirm={() => void doDelete()}
        />
      )}
    </div>
  )
}

function AlertsTab({ alerts, onChanged, canArchive, canDelete }: {
  alerts: SyslogIngestAlert[]
  onChanged: () => void
  canArchive: boolean
  canDelete: boolean
}) {
  const { push } = useToast()
  const active = alerts.filter((a) => a.status === 'active')
  const acked = alerts.filter((a) => a.status !== 'active')
  return (
    <div className="space-y-4">
      <Card>
        <h2 className="text-base font-semibold">Alerts</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          Raised when a source sends too fast, floods, goes quiet, sends lines that cannot be read, or the receiver
          stops reporting. One notification per cooldown period — a noisy source does not spam you.
        </p>
        {alerts.length === 0
          ? <EmptyState title="No alerts" sub="Alerts appear here when something needs your attention." />
          : (
            <div className="mt-2 overflow-x-auto">
              <table className="w-full min-w-[680px] text-left text-sm">
                <thead><tr className="text-slate-500 dark:text-slate-400">
                  <th className="py-1 pr-2">What</th><th className="py-1 pr-2">Source IP</th><th className="py-1 pr-2">Observed</th>
                  <th className="py-1 pr-2">Threshold</th><th className="py-1 pr-2">Started</th><th className="py-1 pr-2">Status</th><th />
                </tr></thead>
                <tbody>
                  {[...active, ...acked].map((a) => (
                    <tr key={a.id} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-2 pr-2">{ALERT_LABELS[a.kind] || a.kind}</td>
                      <td className="py-2 pr-2 font-mono text-xs">{a.src_ip || '—'}</td>
                      <td className="py-2 pr-2">{a.observed ?? '—'}</td>
                      <td className="py-2 pr-2">{a.threshold ?? '—'}</td>
                      <td className="py-2 pr-2">{a.started_at ? formatDateTime(a.started_at) : '—'}</td>
                      <td className="py-2 pr-2"><Badge color={a.status === 'active' ? 'red' : 'slate'}>{a.status}</Badge></td>
                      <td className="py-2 text-right whitespace-nowrap">
                        {canArchive && a.status === 'active' && (
                          <Button variant="secondary" onClick={async () => { try { await api.acknowledgeSyslogIngestAlert(a.id); push('success', 'Alert acknowledged.'); onChanged() } catch (e) { push('error', getErrorMessage(e)) } }}>Acknowledge</Button>
                        )}
                        {canDelete && (
                          <Button variant="danger" onClick={async () => { try { await api.deleteSyslogIngestAlert(a.id); push('success', 'Alert deleted.'); onChanged() } catch (e) { push('error', getErrorMessage(e)) } }}>Delete</Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Card>
    </div>
  )
}

function ReviewsTab({ reviews, onChanged, canReview }: {
  reviews: SyslogIngestReview[]
  onChanged: () => void
  canReview: boolean
}) {
  const [note, setNote] = useState<Record<string, string>>({})
  const { push } = useToast()
  const pending = reviews.filter((r) => r.status === 'pending')
  const decided = reviews.filter((r) => r.status !== 'pending')
  return (
    <div className="space-y-4">
      <Card>
        <h2 className="text-base font-semibold">Review list</h2>
        <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
          MosNIC asks you instead of guessing: an owned address with no device in inventory, an external address
          inside an owned range, or a trusted device sending far too much. Accepting or dismissing never rewrites
          the rollups or your owned networks — it only records your call, with a note.
        </p>
        {reviews.length === 0
          ? <EmptyState title="No reviews yet" sub="When the classifier is unsure about an address, it lands here for your call." />
          : (
            <div className="mt-2 overflow-x-auto">
              <table className="w-full min-w-[680px] text-left text-sm">
                <thead><tr className="text-slate-500 dark:text-slate-400">
                  <th className="py-1 pr-2">What</th><th className="py-1 pr-2">Source IP</th><th className="py-1 pr-2">Detail</th>
                  <th className="py-1 pr-2">Status</th><th className="py-1 pr-2">Decided</th><th />
                </tr></thead>
                <tbody>
                  {[...pending, ...decided].map((r) => (
                    <tr key={r.id} className="border-t border-slate-200 dark:border-slate-700">
                      <td className="py-2 pr-2">{REVIEW_LABELS[r.kind] || r.kind}</td>
                      <td className="py-2 pr-2 font-mono text-xs">{r.src_ip}</td>
                      <td className="py-2 pr-2 text-xs text-slate-500">{r.detail ? JSON.stringify(r.detail) : '—'}</td>
                      <td className="py-2 pr-2"><Badge color={r.status === 'pending' ? 'amber' : r.status === 'accepted' ? 'green' : 'slate'}>{r.status}</Badge></td>
                      <td className="py-2 pr-2 text-xs">{r.decided_by ? `${r.decided_by}${r.decided_at ? ` · ${formatDateTime(r.decided_at)}` : ''}` : '—'}</td>
                      <td className="py-2 text-right whitespace-nowrap">
                        {canReview && r.status === 'pending' && (
                          <>
                            <input className={inputCls} style={{ width: 160 }} value={note[r.id] || ''} onChange={(e) => setNote((prev) => ({ ...prev, [r.id]: e.target.value }))} placeholder="Note (optional)" aria-label="Review note" />
                            <Button variant="secondary" onClick={async () => { try { await api.resolveSyslogIngestReview(r.id, { decision: 'accepted', note: note[r.id] || undefined }); push('success', 'Review accepted.'); onChanged() } catch (e) { push('error', getErrorMessage(e)) } }}>Accept</Button>
                            <Button variant="secondary" onClick={async () => { try { await api.resolveSyslogIngestReview(r.id, { decision: 'dismissed', note: note[r.id] || undefined }); push('success', 'Review dismissed.'); onChanged() } catch (e) { push('error', getErrorMessage(e)) } }}>Dismiss</Button>
                          </>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
      </Card>
    </div>
  )
}

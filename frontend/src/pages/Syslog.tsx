import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api, asArray, getErrorMessage } from '../api/client'
import { SYSLOG_CATEGORIES, SYSLOG_CHANNELS, SYSLOG_FORMATS, SYSLOG_PROTOCOLS } from '../api/types'
import type { SyslogDelivery, SyslogDestination, SyslogStatus } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { useAuth } from '../context/AuthContext'

/** Syslog / SIEM streaming (1.12.0): MosNIC events stream to a SIEM
 *  as syslog. Destinations are rows (like webhooks): one SIEM per
 *  row, each with its own host, port, protocol, format and facility.
 *  Two channels — events (scans, findings, rogue devices) and audit
 *  (who did what in MosNIC) — and a category list; empty categories
 *  means all. The global kill-switch lives in System Settings: when
 *  syslog is off, no destination receives anything.
 *
 *  Plain-language notes (brief §5.2): UDP can lose messages — use
 *  TCP or TLS if every event matters. Syslog sends MosNIC events,
 *  not container logs. A SIEM being down never stops scans. */

const PROTOCOL_LABELS: Record<string, string> = { udp: 'UDP', tcp: 'TCP', tls: 'TLS' }
const FORMAT_LABELS: Record<string, string> = {
  rfc3164: 'RFC 3164 (BSD)',
  rfc5424: 'RFC 5424',
  cef: 'CEF',
  json: 'JSON over 5424',
}
const CHANNEL_LABELS: Record<string, string> = { events: 'Events', audit: 'Audit' }
const CATEGORY_LABELS: Record<string, string> = {
  event: 'Events', audit: 'Audit', auth: 'Auth', config: 'Config',
  scans: 'Scans', inventory: 'Inventory', users: 'Users', system: 'System',
}
const STATE_COLORS: Record<string, 'green' | 'red' | 'amber' | 'slate'> = {
  ok: 'green', failing: 'red', degraded: 'amber', disabled: 'slate',
}

export default function Syslog() {
  const [destinations, setDestinations] = useState<SyslogDestination[]>([])
  const [status, setStatus] = useState<SyslogStatus | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [name, setName] = useState('')
  const [host, setHost] = useState('')
  const [port, setPort] = useState(514)
  const [protocol, setProtocol] = useState('tcp')
  const [format, setFormat] = useState('rfc5424')
  const [facility, setFacility] = useState(16)
  const [tlsVerify, setTlsVerify] = useState('verify')
  const [tlsCaCert, setTlsCaCert] = useState('')
  const [channels, setChannels] = useState<string[]>(['events', 'audit'])
  const [categories, setCategories] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [testing, setTesting] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<Record<string, string>>({})
  const [expanded, setExpanded] = useState<string | null>(null)
  const [deliveries, setDeliveries] = useState<Record<string, SyslogDelivery[]>>({})
  const [deleting, setDeleting] = useState<SyslogDestination | null>(null)
  const { push } = useToast()
  const { hasPermission } = useAuth()
  const canManage = hasPermission('syslog.manage')

  const load = useCallback(() => {
    setLoading(true)
    Promise.all([
      api.listSyslogDestinations().then((d) => setDestinations(asArray<SyslogDestination>(d))),
      api.getSyslogStatus().then((s) => setStatus(s)),
    ])
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])
  useEffect(() => { load() }, [load])

  function toggle(list: string[], value: string, set: (v: string[]) => void) {
    set(list.includes(value) ? list.filter((v) => v !== value) : [...list, value])
  }

  async function create(e: FormEvent) {
    e.preventDefault()
    if (!name.trim()) { push('error', 'Give the destination a name.'); return }
    if (!host.trim()) { push('error', 'Give the SIEM host (hostname or IP).'); return }
    setBusy(true)
    try {
      await api.createSyslogDestination({
        name: name.trim(), host: host.trim(), port,
        protocol, format, facility, tls_verify: tlsVerify,
        tls_ca_cert: tlsCaCert.trim() || null,
        channels, categories, enabled: true,
      })
      setName(''); setHost(''); setPort(514); setProtocol('tcp')
      setFormat('rfc5424'); setFacility(16); setTlsVerify('verify')
      setTlsCaCert(''); setChannels(['events', 'audit']); setCategories([])
      push('success', 'Syslog destination created.')
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  async function test(dest: SyslogDestination) {
    setTesting(String(dest.id))
    try {
      const res = await api.testSyslogDestination(dest.id)
      setTestResults((prev) => ({ ...prev, [String(dest.id)]: `Sent (${res.bytes ?? '?'} bytes)` }))
      load()
    } catch (err) {
      setTestResults((prev) => ({ ...prev, [String(dest.id)]: getErrorMessage(err) }))
    } finally {
      setTesting(null)
    }
  }

  async function loadDeliveries(id: string | number) {
    try {
      const rows = await api.listSyslogDeliveries(id)
      setDeliveries((prev) => ({ ...prev, [String(id)]: asArray<SyslogDelivery>(rows) }))
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  function toggleExpanded(id: string | number) {
    const key = String(id)
    if (expanded === key) {
      setExpanded(null)
    } else {
      setExpanded(key)
      if (!deliveries[key]) void loadDeliveries(id)
    }
  }

  async function confirmDelete() {
    if (!deleting) return
    try {
      await api.deleteSyslogDestination(deleting.id)
      push('success', `Destination “${deleting.name}” deleted.`)
      setDeleting(null)
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  if (loading) return <Skeleton className="h-64" />
  if (error) return <ErrorBox message={error} onRetry={load} />

  return (
    <div>
      <PageHeader title="Syslog / SIEM" sub="Stream MosNIC events to a SIEM as syslog"
        actions={<HelpGuideLink guideId="syslog" />}
      />

      {status && !status.enabled && (
        <Card className="mb-4 border-amber-300 bg-amber-50 p-6 dark:border-amber-800 dark:bg-amber-950">
          <h2 className="mb-2 text-base font-semibold">Syslog streaming is off</h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Turn it on in <a href="/settings" className="font-medium text-teal-600 hover:underline">System Settings</a> (Syslog
            / SIEM section) before destinations receive anything — off means nothing is sent, including test events.
          </p>
        </Card>
      )}

      <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
        Syslog sends MosNIC events, not container logs. UDP can lose messages — use TCP or TLS if every event matters.
        A SIEM being down never stops scans: deliveries retry 3 times, then the failure shows below.
      </p>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="p-6">
          <h2 className="mb-4 text-base font-semibold">New destination</h2>
          {!canManage && (
            <p className="mb-4 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
              Managing destinations needs the “Manage syslog destinations” permission.
            </p>
          )}
          <form onSubmit={create}>
            <fieldset disabled={!canManage} className="border-0 p-0">
              <Field label="Name" htmlFor="syslog-name" hint="e.g. “Splunk — home lab”.">
                <input id="syslog-name" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="Splunk — home lab" />
              </Field>
              <Field label="Host" htmlFor="syslog-host" hint="Hostname or IP of the SIEM — never a URL, syslog has no scheme.">
                <input id="syslog-host" className={inputCls} value={host} onChange={(e) => setHost(e.target.value)} placeholder="192.168.1.5" />
              </Field>
              <div className="grid grid-cols-2 gap-4">
                <Field label="Port" htmlFor="syslog-port" hint="514 for UDP/TCP, 6514 for TLS.">
                  <input id="syslog-port" type="number" min={1} max={65535} className={inputCls} value={port} onChange={(e) => setPort(Number(e.target.value))} />
                </Field>
                <Field label="Facility" htmlFor="syslog-facility" hint="local0–local7 (16–23).">
                  <input id="syslog-facility" type="number" min={16} max={23} className={inputCls} value={facility} onChange={(e) => setFacility(Number(e.target.value))} />
                </Field>
              </div>
              <Field label="Protocol" htmlFor="syslog-protocol">
                <select id="syslog-protocol" className={inputCls} value={protocol}
                  onChange={(e) => { setProtocol(e.target.value); if (e.target.value === 'tls') setPort(6514); else if (port === 6514) setPort(514) }}>
                  {SYSLOG_PROTOCOLS.map((p) => <option key={p} value={p}>{PROTOCOL_LABELS[p] ?? p}</option>)}
                </select>
              </Field>
              <Field label="Format" htmlFor="syslog-format" hint="RFC 5424 structured data needs a PEN in Settings; without one the envelope carries JSON.">
                <select id="syslog-format" className={inputCls} value={format} onChange={(e) => setFormat(e.target.value)}>
                  {SYSLOG_FORMATS.map((f) => <option key={f} value={f}>{FORMAT_LABELS[f] ?? f}</option>)}
                </select>
              </Field>
              {protocol === 'tls' && (
                <>
                  <Field label="TLS verification" htmlFor="syslog-tls" hint="“Not verified” means anyone on the path can read or impersonate the SIEM.">
                    <select id="syslog-tls" className={inputCls} value={tlsVerify} onChange={(e) => setTlsVerify(e.target.value)}>
                      <option value="verify">Verify (system CAs)</option>
                      <option value="verify_custom_ca">Verify with my CA</option>
                      <option value="insecure">Not verified (insecure)</option>
                    </select>
                  </Field>
                  {tlsVerify === 'verify_custom_ca' && (
                    <Field label="CA certificate (PEM)" htmlFor="syslog-ca" hint="Paste the PEM bundle for your SIEM's CA. Stored masked, never shown again.">
                      <textarea id="syslog-ca" className={inputCls} rows={4} value={tlsCaCert} onChange={(e) => setTlsCaCert(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
                    </Field>
                  )}
                </>
              )}
              <div className="mb-4">
                <span className="mb-2 block text-sm font-medium text-slate-700 dark:text-slate-300">Channels</span>
                <div className="space-y-1">
                  {SYSLOG_CHANNELS.map((c) => (
                    <label key={c} className="flex items-center gap-2 text-sm">
                      <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={channels.includes(c)} onChange={() => toggle(channels, c, setChannels)} />
                      {CHANNEL_LABELS[c] ?? c}
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        {c === 'events' ? '— scans, findings, rogue devices' : '— who did what in MosNIC'}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
              <div className="mb-4">
                <span className="mb-2 block text-sm font-medium text-slate-700 dark:text-slate-300">Categories (optional)</span>
                <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
                  Nothing ticked means all categories. Tick to narrow what this destination receives.
                </p>
                <div className="space-y-1">
                  {SYSLOG_CATEGORIES.map((c) => (
                    <label key={c} className="flex items-center gap-2 text-sm">
                      <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={categories.includes(c)} onChange={() => toggle(categories, c, setCategories)} />
                      {CATEGORY_LABELS[c] ?? c}
                      <span className="font-mono text-xs text-slate-500">{c}</span>
                    </label>
                  ))}
                </div>
              </div>
              <Button type="submit" disabled={busy} className="w-full">
                {busy ? 'Creating…' : 'Create destination'}
              </Button>
            </fieldset>
          </form>
        </Card>

        <div className="lg:col-span-2">
          <Card>
            <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <h3 className="text-base font-semibold">Destinations</h3>
              <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
                {`${destinations.length} destination${destinations.length === 1 ? '' : 's'} — each delivery is retried up to 3 times.`}
              </p>
            </div>
            {destinations.length === 0 ? (
              <EmptyState title="No syslog destinations yet" sub="Create one with the form — MosNIC will stream events to it as syslog." />
            ) : (
              <div className="divide-y divide-slate-100 dark:divide-slate-800">
                {destinations.map((d) => {
                  const st = d.status
                  const state = st?.state ?? (d.enabled ? 'ok' : 'disabled')
                  const testResult = testResults[String(d.id)]
                  const rows = deliveries[String(d.id)] ?? []
                  return (
                    <div key={String(d.id)} className="px-5 py-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                            <span>{d.name}</span>
                            <Badge color={d.enabled ? 'green' : 'slate'}>{d.enabled ? 'Enabled' : 'Disabled'}</Badge>
                            <Badge color={STATE_COLORS[state] ?? 'slate'}>{state}</Badge>
                            <span className="font-normal text-slate-500 dark:text-slate-400">
                              {PROTOCOL_LABELS[d.protocol] ?? d.protocol} · {FORMAT_LABELS[d.format] ?? d.format} · {d.host}:{d.port} · local{d.facility - 16}
                            </span>
                          </p>
                          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                            {d.channels.map((c) => CHANNEL_LABELS[c] ?? c).join(' + ')}
                            {d.categories.length ? ` · ${d.categories.map((c) => CATEGORY_LABELS[c] ?? c).join(', ')}` : ' · all categories'}
                            {st && (
                              <>
                                {st.last_sent_at ? ` · last sent ${formatDateTime(st.last_sent_at)}` : ' · never sent'}
                                {` · sent ${st.sent_24h} / failed ${st.failed_24h} (24 h)`}
                                {st.pending ? ` · ${st.pending} queued` : ''}
                              </>
                            )}
                          </p>
                          {st?.last_error && (
                            <p className="mt-1 font-mono text-xs text-red-600 dark:text-red-400">{st.last_error}</p>
                          )}
                          {testResult && (
                            <p className="mt-1 text-xs text-slate-600 dark:text-slate-300" role="status">{testResult}</p>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-2">
                          <Button variant="secondary" disabled={!canManage || testing === String(d.id) || !status?.enabled}
                            title={!status?.enabled ? 'Turn syslog on in Settings first' : undefined}
                            onClick={() => void test(d)}>
                            {testing === String(d.id) ? 'Testing…' : 'Send test event'}
                          </Button>
                          <Button variant="secondary" onClick={() => toggleExpanded(d.id)}>
                            {expanded === String(d.id) ? 'Hide deliveries' : 'Deliveries'}
                          </Button>
                          {canManage && (
                            <Button variant="danger" onClick={() => setDeleting(d)}>Delete</Button>
                          )}
                        </div>
                      </div>
                      {expanded === String(d.id) && (
                        <div className="mt-3 overflow-x-auto">
                          {rows.length === 0 ? (
                            <p className="text-sm text-slate-500 dark:text-slate-400">No deliveries yet.</p>
                          ) : (
                            <table className="w-full text-sm">
                              <thead>
                                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                                  <th className="px-2 py-2">Event</th>
                                  <th className="px-2 py-2">Format</th>
                                  <th className="px-2 py-2">Status</th>
                                  <th className="px-2 py-2">Attempts</th>
                                  <th className="px-2 py-2">Error</th>
                                  <th className="px-2 py-2">At</th>
                                </tr>
                              </thead>
                              <tbody>
                                {rows.map((r) => (
                                  <tr key={String(r.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                                    <td className="px-2 py-2 font-mono text-xs">{r.event}</td>
                                    <td className="px-2 py-2 text-xs">{r.format} / {r.transport}</td>
                                    <td className="px-2 py-2">
                                      <Badge color={r.status === 'sent' ? 'green' : r.status === 'failed' ? 'red' : 'amber'}>{r.status}</Badge>
                                    </td>
                                    <td className="px-2 py-2 text-xs">{r.attempts}</td>
                                    <td className="px-2 py-2 font-mono text-xs text-red-600 dark:text-red-400">{r.error ?? ''}</td>
                                    <td className="px-2 py-2 text-xs text-slate-500">{r.created_at ? formatDateTime(r.created_at) : ''}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          )}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            )}
          </Card>
        </div>
      </div>

      <ConfirmDialog
        open={deleting !== null}
        title={deleting ? `Delete destination “${deleting.name}”?` : 'Delete destination?'}
        message="Its delivery history is deleted too. Events already sent to the SIEM are unaffected."
        confirmLabel="Delete"
        onClose={() => setDeleting(null)}
        onConfirm={() => void confirmDelete()}
      />
    </div>
  )
}

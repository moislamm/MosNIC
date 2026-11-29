import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { api, asArray, getErrorMessage } from '../api/client'
import type { NotificationSetting, ScheduledReport } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, inputCls, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { useAuth } from '../context/AuthContext'

/** "My settings" — the logged-in user's OWN settings (Alembic 0025).
 *  Everything on this page is per-user: notification preferences and
 *  rules, the user's own Telegram chat id, their report-delivery
 *  email and report defaults, their own NetBox connection, and their
 *  own scheduled reports. Nothing here shows or edits another user's
 *  settings (the backend 403s any such attempt, even for a
 *  superadmin). System-wide settings (SMTP server, Telegram bot
 *  token, scanning scope, RADIUS, roles, backups) live under System
 *  settings instead and are superadmin-only. */

const CHANNELS = ['email', 'telegram', 'webhook'] as const

const EVENT_TYPES = [
  { value: 'scan_completed', label: 'Scan completed' },
  { value: 'scan_failed', label: 'Scan failed' },
  { value: 'vulnerability_found', label: 'Vulnerability found (critical/high)' },
  { value: 'scheduled_scan_failed', label: 'Scheduled scan failed' },
  { value: 'new_host', label: 'New host discovered' },
  { value: 'rogue_device', label: 'Unknown device discovered (rogue)' },
  { value: 'host_lost', label: 'Host lost' },
  { value: 'port_opened', label: 'Port opened' },
  { value: 'port_closed', label: 'Port closed' },
  { value: 'service_changed', label: 'Service changed' },
  { value: 'os_changed', label: 'OS changed' },
]

const ALL_SECTIONS = [
  { value: 'summary', label: 'Summary' },
  { value: 'devices', label: 'Devices' },
  { value: 'ports', label: 'Ports' },
  { value: 'services', label: 'Services' },
  { value: 'vulnerabilities', label: 'Vulnerabilities' },
  { value: 'port_changes', label: 'Port changes' },
  { value: 'recommendations', label: 'Recommendations' },
  { value: 'risks', label: 'Risks' },
  { value: 'changes', label: 'Changes' },
  { value: 'trends', label: 'Trends' },
] as const

const MASKED = '********'

type MySettings = Record<string, string>

function configString(config: Record<string, unknown> | null | undefined, key: string): string {
  if (!config) return ''
  const v = config[key]
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v)
}

function parseSections(raw: string | undefined): string[] {
  if (!raw) return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.map(String) : []
  } catch {
    return []
  }
}

export default function MySettings() {
  const { push } = useToast()
  const { user } = useAuth()
  const [settings, setSettings] = useState<MySettings | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState<string | null>(null)

  // Notifications section
  const [notificationsEnabled, setNotificationsEnabled] = useState(true)
  const [telegramEnabled, setTelegramEnabled] = useState(true)
  const [rows, setRows] = useState<NotificationSetting[]>([])
  const [newChannel, setNewChannel] = useState<string>('telegram')
  const [newEvent, setNewEvent] = useState('scan_completed')
  const [cfgChatId, setCfgChatId] = useState('')
  const [cfgRecipients, setCfgRecipients] = useState('')
  const [cfgUrl, setCfgUrl] = useState('')
  const [rowBusy, setRowBusy] = useState(false)

  // Telegram section
  const [telegramChatId, setTelegramChatId] = useState('')
  const [telegramTestResult, setTelegramTestResult] = useState('')
  const [telegramTesting, setTelegramTesting] = useState(false)

  // Reports section
  const [reportEmail, setReportEmail] = useState('')
  const [reportTier, setReportTier] = useState('senior')
  const [reportSections, setReportSections] = useState<string[]>([])
  const [scheduled, setScheduled] = useState<ScheduledReport[]>([])

  // Integrations section (own NetBox)
  const [netboxUrl, setNetboxUrl] = useState('')
  const [netboxToken, setNetboxToken] = useState('')
  const [netboxTokenSaved, setNetboxTokenSaved] = useState(false)
  const [netboxSource, setNetboxSource] = useState<string>('none')
  const [netboxTesting, setNetboxTesting] = useState(false)
  const [netboxTestResult, setNetboxTestResult] = useState('')

  const loadRows = useCallback(() => {
    api
      .get('/notifications/settings')
      .then((d) => setRows(asArray<NotificationSetting>(d)))
      .catch(() => undefined)
  }, [])

  const loadScheduled = useCallback(() => {
    api
      .get<ScheduledReport[]>('/scheduled-reports')
      .then((d) => setScheduled(asArray<ScheduledReport>(d)))
      .catch(() => undefined)
  }, [])

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    api
      .get<MySettings>('/my-settings')
      .then((s) => {
        setSettings(s)
        setNotificationsEnabled(s.notifications_enabled !== 'false')
        setTelegramEnabled(s.telegram_enabled !== 'false')
        setTelegramChatId(s.telegram_chat_id ?? '')
        setReportEmail(s.report_email ?? '')
        setReportTier(s.report_default_tier ?? 'senior')
        setReportSections(parseSections(s.report_default_sections))
        setNetboxUrl(s.netbox_url ?? '')
        if (s.netbox_token) {
          setNetboxToken(MASKED)
          setNetboxTokenSaved(true)
        }
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    api
      .get<{ source?: string }>('/netbox/status')
      .then((s) => setNetboxSource(s.source ?? 'none'))
      .catch(() => undefined)
    loadRows()
    loadScheduled()
  }, [loadRows, loadScheduled])
  useEffect(load, [load])

  async function save(section: string, body: Record<string, unknown>): Promise<boolean> {
    setSaving(section)
    try {
      const saved = await api.put<MySettings>('/my-settings', body)
      setSettings(saved)
      push('success', 'Your settings saved')
      return true
    } catch (e) {
      push('error', getErrorMessage(e))
      return false
    } finally {
      setSaving(null)
    }
  }

  function buildRowConfig(): Record<string, unknown> {
    if (newChannel === 'webhook') return { url: cfgUrl.trim() }
    if (newChannel === 'telegram') return { chat_id: cfgChatId.trim() }
    return { recipients: cfgRecipients.trim() }
  }

  async function createRow(e: FormEvent) {
    e.preventDefault()
    setRowBusy(true)
    try {
      await api.post('/notifications/settings', {
        channel: newChannel,
        event_type: newEvent,
        enabled: true,
        config: buildRowConfig(),
      })
      push('success', 'Notification rule saved')
      setCfgChatId('')
      setCfgRecipients('')
      setCfgUrl('')
      loadRows()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setRowBusy(false)
    }
  }

  async function toggleRow(row: NotificationSetting) {
    if (row.id === undefined || row.id === null) return
    try {
      await api.put(`/notifications/settings/${row.id}`, { enabled: !row.enabled })
      loadRows()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function deleteRow(row: NotificationSetting) {
    if (row.id === undefined || row.id === null) return
    try {
      await api.deleteNotificationSetting(row.id)
      push('success', 'Notification rule deleted')
      loadRows()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function testTelegram() {
    setTelegramTesting(true)
    setTelegramTestResult('')
    try {
      await api.post('/my-settings/telegram/test', {})
      setTelegramTestResult('Test message sent — check Telegram.')
      push('success', 'Telegram test sent')
    } catch (e) {
      setTelegramTestResult(getErrorMessage(e))
    } finally {
      setTelegramTesting(false)
    }
  }

  async function testNetbox() {
    setNetboxTesting(true)
    setNetboxTestResult('')
    try {
      const r = await api.post<{ ok: boolean; detail?: string; sections?: string[] }>('/netbox/test', {})
      setNetboxTestResult(
        r.ok
          ? `Connected to NetBox — API sections: ${(r.sections ?? []).join(', ') || 'none listed'}.`
          : (r.detail ?? 'NetBox connection failed.'),
      )
    } catch (e) {
      setNetboxTestResult(getErrorMessage(e))
    } finally {
      setNetboxTesting(false)
    }
  }

  function toggleSection(section: string) {
    setReportSections((prev) =>
      prev.includes(section) ? prev.filter((s) => s !== section) : [...prev, section],
    )
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="My settings" sub="Your own notification, Telegram, report and integration settings" />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={load} />

  return (
    <div>
      <PageHeader
        title="My settings"
        sub={`Signed in as ${user?.username ?? ''} — these are your own settings. Nobody else sees them, and changing them never affects another user.`}
      />

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Notifications */}
        <Card className="p-5">
          <CardHeader title="Notifications" sub="Which events alert you, and how. Turn everything off here to silence your own alerts without affecting anyone else." />
          <div className="space-y-3 p-5">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={notificationsEnabled} onChange={(e) => setNotificationsEnabled(e.target.checked)} />
              All notifications for me
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={telegramEnabled} onChange={(e) => setTelegramEnabled(e.target.checked)} />
              Telegram alerts for me
            </label>
            <Button
              disabled={saving === 'notifications'}
              onClick={() =>
                void save('notifications', {
                  notifications_enabled: notificationsEnabled,
                  telegram_enabled: telegramEnabled,
                })
              }
            >
              {saving === 'notifications' ? 'Saving…' : 'Save notification preferences'}
            </Button>
          </div>

          <div className="border-t border-slate-200 px-5 py-4 dark:border-slate-800">
            <h3 className="mb-2 text-sm font-semibold">My notification rules ({rows.length})</h3>
            {rows.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">No rules yet — add one below. Each rule is yours only.</p>
            ) : (
              <ul className="space-y-2">
                {rows.map((row) => (
                  <li key={String(row.id)} className="flex flex-wrap items-center gap-2 text-sm">
                    <Badge color={row.enabled ? 'green' : 'slate'}>{row.enabled ? 'on' : 'off'}</Badge>
                    <span className="font-medium">{row.channel}</span>
                    <span className="text-slate-500">{row.event_type}</span>
                    <span className="text-xs text-slate-500">
                      {row.channel === 'telegram'
                        ? (configString(row.config, 'chat_id') || 'my chat id from below')
                        : row.channel === 'email'
                          ? configString(row.config, 'recipients')
                          : configString(row.config, 'url')}
                    </span>
                    <span className="ml-auto flex gap-1">
                      <Button variant="secondary" onClick={() => void toggleRow(row)}>
                        {row.enabled ? 'Disable' : 'Enable'}
                      </Button>
                      <Button variant="danger" onClick={() => void deleteRow(row)}>
                        Delete
                      </Button>
                    </span>
                  </li>
                ))}
              </ul>
            )}
            <form onSubmit={createRow} className="mt-4 grid gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="grid gap-3 md:grid-cols-2">
                <Field label="Channel" htmlFor="ms-channel">
                  <select id="ms-channel" className={inputCls} value={newChannel} onChange={(e) => setNewChannel(e.target.value)}>
                    {CHANNELS.map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                </Field>
                <Field label="Event" htmlFor="ms-event">
                  <select id="ms-event" className={inputCls} value={newEvent} onChange={(e) => setNewEvent(e.target.value)}>
                    {EVENT_TYPES.map((t) => (
                      <option key={t.value} value={t.value}>{t.label}</option>
                    ))}
                  </select>
                </Field>
              </div>
              {newChannel === 'telegram' && (
                <Field label="Chat ID" htmlFor="ms-chat" hint="Leave blank to use your chat id from the Telegram section below.">
                  <input id="ms-chat" className={inputCls} value={cfgChatId} onChange={(e) => setCfgChatId(e.target.value)} placeholder="e.g. 1537591525" />
                </Field>
              )}
              {newChannel === 'email' && (
                <Field label="Recipients" htmlFor="ms-email" hint="Comma-separated email addresses.">
                  <input id="ms-email" className={inputCls} value={cfgRecipients} onChange={(e) => setCfgRecipients(e.target.value)} placeholder="noc@example.com" />
                </Field>
              )}
              {newChannel === 'webhook' && (
                <Field label="Webhook URL" htmlFor="ms-url" hint="Events are POSTed here as JSON.">
                  <input id="ms-url" type="url" className={inputCls} value={cfgUrl} onChange={(e) => setCfgUrl(e.target.value)} placeholder="https://example.com/mosnic-events" required />
                </Field>
              )}
              <div>
                <Button type="submit" disabled={rowBusy}>
                  {rowBusy ? 'Saving…' : 'Add notification rule'}
                </Button>
              </div>
            </form>
          </div>
        </Card>

        {/* Telegram */}
        <Card className="p-5">
          <CardHeader title="Telegram" sub="Your own Telegram chat. Messages are sent via the shared bot — the bot token itself is a system setting, set by a superadmin in System settings." />
          <div className="space-y-4 p-5">
            <Field label="My Telegram chat ID" htmlFor="ms-telegram-chat" hint="Your personal or group chat id (e.g. 1537591525). Find it by messaging the bot and asking for your chat id, or from a message you already received.">
              <input id="ms-telegram-chat" className={inputCls} value={telegramChatId} onChange={(e) => setTelegramChatId(e.target.value)} placeholder="e.g. 1537591525" inputMode="numeric" />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button disabled={saving === 'telegram'} onClick={() => void save('telegram', { telegram_chat_id: telegramChatId.trim() })}>
                {saving === 'telegram' ? 'Saving…' : 'Save chat ID'}
              </Button>
              <Button variant="secondary" disabled={telegramTesting || !telegramChatId.trim()} onClick={() => void testTelegram()}>
                {telegramTesting ? 'Testing…' : 'Send test message'}
              </Button>
            </div>
            {telegramTestResult && <p className="text-sm text-slate-600 dark:text-slate-300">{telegramTestResult}</p>}
          </div>
        </Card>

        {/* Reports */}
        <Card className="p-5">
          <CardHeader title="Reports" sub="Where your scheduled reports go, and how detailed they are by default. The organisation's logo and name are set by an admin in Report Branding, not here." />
          <div className="space-y-4 p-5">
            <Field label="My report email" htmlFor="ms-report-email" hint="Scheduled reports you create are emailed here unless you give different recipients. Blank means your account email.">
              <input id="ms-report-email" type="email" className={inputCls} value={reportEmail} onChange={(e) => setReportEmail(e.target.value)} placeholder={user?.email ?? 'you@example.com'} />
            </Field>
            <Field label="My default detail level" htmlFor="ms-report-tier" hint="Used when you schedule a report without picking a level.">
              <select id="ms-report-tier" className={inputCls} value={reportTier} onChange={(e) => setReportTier(e.target.value)}>
                <option value="executive">For leadership (Executive)</option>
                <option value="senior">For team leads (Senior)</option>
                <option value="junior">For engineers (Junior)</option>
              </select>
            </Field>
            <div>
              <p className="mb-2 text-sm font-medium">My default report sections</p>
              <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">Used when you schedule a report without picking sections. Tick none to use the usual sections for the report type.</p>
              <div className="flex flex-wrap gap-2">
                {ALL_SECTIONS.map((s) => (
                  <label key={s.value} className="flex items-center gap-1.5 rounded-full border border-slate-200 px-3 py-1 text-sm dark:border-slate-700">
                    <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={reportSections.includes(s.value)} onChange={() => toggleSection(s.value)} />
                    {s.label}
                  </label>
                ))}
              </div>
            </div>
            <Button
              disabled={saving === 'reports'}
              onClick={() =>
                void save('reports', {
                  report_email: reportEmail.trim(),
                  report_default_tier: reportTier,
                  report_default_sections: reportSections,
                })
              }
            >
              {saving === 'reports' ? 'Saving…' : 'Save report preferences'}
            </Button>
            <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
              <h3 className="mb-2 text-sm font-semibold">My scheduled reports ({scheduled.length})</h3>
              {scheduled.length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  None yet — <Link className="text-teal-600 hover:underline" to="/reports/scheduled">schedule one</Link>.
                </p>
              ) : (
                <ul className="space-y-1 text-sm">
                  {scheduled.map((r) => (
                    <li key={String(r.id)} className="flex flex-wrap gap-2">
                      <span className="font-medium">{r.name}</span>
                      <span className="text-slate-500">
                        {r.report_type} · {r.tier} · {r.schedule_type} · {(r.recipients ?? []).join(', ')}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </Card>

        {/* Integrations — own NetBox */}
        <Card className="p-5">
          <CardHeader
            title="Integrations — NetBox"
            sub={
              netboxSource === 'mine'
                ? 'You are using your own NetBox connection (set below).'
                : netboxSource === 'system_default'
                  ? 'You are using the shared system NetBox connection. Set your own URL and token below to use a different instance instead.'
                  : 'Connect your own NetBox instance. The API token is stored server-side and never shown here.'
            }
          />
          <div className="space-y-4 p-5">
            <Field label="NetBox URL" htmlFor="ms-netbox-url" hint="Base URL of your NetBox, e.g. http://netbox.example.com:8000">
              <input id="ms-netbox-url" className={inputCls} value={netboxUrl} onChange={(e) => setNetboxUrl(e.target.value)} placeholder="http://netbox.example.com:8000" />
            </Field>
            <Field
              label="API token"
              htmlFor="ms-netbox-token"
              hint={
                netboxTokenSaved
                  ? 'A token is saved (shown as ********). Leave it as-is to keep it, or paste a new one to replace it. The token needs read access to devices.'
                  : 'Create one in NetBox: Admin → API Tokens, with read access to devices.'
              }
            >
              <input
                id="ms-netbox-token"
                className={inputCls}
                type="password"
                value={netboxToken}
                onChange={(e) => {
                  setNetboxToken(e.target.value)
                  setNetboxTokenSaved(false)
                }}
                placeholder="NetBox API token"
                autoComplete="off"
              />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button
                disabled={saving === 'netbox'}
                onClick={() => {
                  const body: Record<string, unknown> = { netbox_url: netboxUrl.trim() }
                  if (netboxToken && netboxToken !== MASKED) body.netbox_token = netboxToken
                  void save('netbox', body).then((ok) => {
                    if (ok && body.netbox_token) {
                      setNetboxToken(MASKED)
                      setNetboxTokenSaved(true)
                    }
                  })
                }}
              >
                {saving === 'netbox' ? 'Saving…' : 'Save my NetBox connection'}
              </Button>
              <Button variant="secondary" disabled={netboxTesting} onClick={() => void testNetbox()}>
                {netboxTesting ? 'Testing…' : 'Test connection'}
              </Button>
            </div>
            {netboxTestResult && <p className="text-sm text-slate-600 dark:text-slate-300">{netboxTestResult}</p>}
            <p className="text-xs text-slate-500 dark:text-slate-400">
              You can also browse NetBox on the <Link className="text-teal-600 hover:underline" to="/netbox">NetBox page</Link> — it uses this connection.
            </p>
          </div>
        </Card>
      </div>

      {settings !== null && (
        <p className="mt-4 text-xs text-slate-500 dark:text-slate-400">
          System settings — the SMTP server, the Telegram bot token, scanning scope, RADIUS, roles and backups — are not here. A superadmin manages them in{' '}
          <Link className="text-teal-600 hover:underline" to="/settings">System settings</Link>.
        </p>
      )}
    </div>
  )
}

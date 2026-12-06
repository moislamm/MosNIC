import { useEffect, useState, type FormEvent } from 'react'
import { api, asArray, buildQuery, getErrorMessage } from '../api/client'
import type { NotificationSetting } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Skeleton, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { LifecycleBar } from '../components/LifecycleBar'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

const CHANNELS = ['email', 'telegram', 'webhook'] as const

const EVENT_TYPES = [
  { value: 'scan_completed', label: 'Scan completed' },
  { value: 'scan_failed', label: 'Scan failed' },
  { value: 'vulnerability_found', label: 'Vulnerability found (critical/high)' },
  // 1.23.0 MISP light IOC feeds: the nightly CVE-watch step alerts
  // through deliver_event_notifications ("cve_watch") when a watched
  // vendor/product gains a new CVE.
  { value: 'cve_watch', label: 'CVE watch: new CVE for a watched product' },
  { value: 'scheduled_scan_failed', label: 'Scheduled scan failed' },
  { value: 'new_host', label: 'New host discovered' },
  { value: 'rogue_device', label: 'Unknown device discovered (rogue)' },
  { value: 'host_lost', label: 'Host lost' },
  { value: 'port_opened', label: 'Port opened' },
  { value: 'port_closed', label: 'Port closed' },
  { value: 'service_changed', label: 'Service changed' },
  { value: 'os_changed', label: 'OS changed' },
  // 1.18.0 syslog ingest: the receiver raises these via
  // deliver_event_notifications (email copy in notifications.py) —
  // they are notification rules, NOT webhook subscriptions
  // (WEBHOOK_EVENTS in types.ts only fires the four backend events).
  { value: 'syslog_rate_alert', label: 'Syslog: a source is sending too fast' },
  { value: 'syslog_flood_alert', label: 'Syslog: a source is flooding' },
  { value: 'syslog_source_silent', label: 'Syslog: a source has gone quiet' },
  { value: 'syslog_parse_failures', label: 'Syslog: many lines could not be read' },
  { value: 'syslog_receiver_down', label: 'Syslog: the receiver is down' },
  { value: 'syslog_disk_guard', label: 'Syslog: intake paused — disk low' },
  // 1.29.0 Config drift: one nightly summary for NEW High/Critical
  // drift findings (fire-once per drift, patch_alerts pattern).
  // Low/Medium/Info findings never notify.
  { value: 'config_drift', label: 'Config drift: new high/critical drift (nightly summary)' },
]

function configString(config: Record<string, unknown> | null | undefined, key: string): string {
  if (!config) return ''
  const v = config[key]
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v)
}

function channelHint(channel: string): string {
  if (channel === 'webhook') return 'POSTed to this URL on each event.'
  if (channel === 'telegram') return 'Messages are sent via the Telegram bot (the bot token is a system setting — a superadmin sets it in System settings).'
  return 'Scan-event emails (SMTP must be configured on the server).'
}

export default function Notifications() {
  const [rows, setRows] = useState<NotificationSetting[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [testBusy, setTestBusy] = useState<string | null>(null)
  const [testResult, setTestResult] = useState<Record<string, string>>({})
  const [deleting, setDeleting] = useState<NotificationSetting | null>(null)
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  // 'notifications.manage' covers create/edit/delete of settings, so it
  // gates both archive and delete (no dedicated archive/delete keys).
  const canArchive = hasPermission('notifications.manage')
  const canDelete = hasPermission('notifications.manage')
  // Selection checkboxes and the bulk bar only make sense when the user
  // can archive or delete.
  const canManage = canArchive || canDelete
  // Active / Archived tab. `archived=true` lists archived rows only;
  // the default (no param) lists active rows only.
  const [tab, setTab] = useState<'active' | 'archived'>('active')
  const [counts, setCounts] = useState<{ active: number | null; archived: number | null }>({ active: null, archived: null })
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)

  // New-row form. Telegram rows carry only a chat id now (Alembic
  // 0025): the bot token is a system setting, and leaving the chat id
  // blank uses the user's own chat id from My settings instead.
  const [newChannel, setNewChannel] = useState<string>('webhook')
  const [newEvent, setNewEvent] = useState('scan_completed')
  const [newEnabled, setNewEnabled] = useState(true)
  const [cfgUrl, setCfgUrl] = useState('')
  const [cfgChatId, setCfgChatId] = useState('')
  const [cfgRecipients, setCfgRecipients] = useState('')

  function load() {
    setLoading(true)
    setError('')
    api
      .get(`/notifications/settings${buildQuery({ archived: tab === 'archived' ? true : undefined })}`)
      .then((d) => setRows(asArray<NotificationSetting>(d)))
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    // Tab counts (X-Total-Count via a 1-row fetch; null when the backend
    // does not send the header — the tabs then show without counts).
    for (const archived of [false, true]) {
      api
        .getPage<NotificationSetting>(`/notifications/settings${buildQuery({ archived: archived ? true : undefined, limit: 1 })}`)
        .then(({ total }) => setCounts((prev) => ({ ...prev, [archived ? 'archived' : 'active']: total })))
        .catch(() => undefined)
    }
  }
  useEffect(load, [tab])

  async function archiveOne(row: NotificationSetting) {
    if (row.id === undefined || row.id === null) return
    try {
      if (tab === 'archived') {
        await api.restoreNotificationSetting(row.id)
        push('success', 'Notification setting restored')
      } else {
        await api.archiveNotificationSetting(row.id)
        push('success', 'Notification setting archived')
      }
      setSelectedIds((prev) => {
        const next = new Set(prev)
        next.delete(String(row.id))
        return next
      })
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  function toggleSelect(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function toggleSelectPage() {
    setSelectedIds((prev) => {
      const pageIds = rows.filter((r) => r.id !== undefined && r.id !== null).map((r) => String(r.id))
      const allSelected = pageIds.length > 0 && pageIds.every((id) => prev.has(id))
      if (allSelected) {
        const next = new Set(prev)
        pageIds.forEach((id) => next.delete(id))
        return next
      }
      return new Set([...prev, ...pageIds])
    })
  }

  async function bulkArchive() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      // No bulk-restore endpoint exists in the contract, so the bulk bar
      // only offers Archive on the Active tab; archived rows are
      // restored one at a time from their row button.
      const res = await api.bulkArchiveNotificationSettings(ids)
      const done = res.archived ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Archived ${done} notification setting${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBulkBusy(false)
    }
  }

  async function bulkDelete() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      const res = await api.bulkDeleteNotificationSettings(ids)
      const done = res.deleted ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Deleted ${done} notification setting${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setBulkDeleting(false)
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBulkBusy(false)
    }
  }

  const rowIds = rows.filter((r) => r.id !== undefined && r.id !== null).map((r) => String(r.id))
  const allPageSelected = rowIds.length > 0 && rowIds.every((id) => selectedIds.has(id))
  const tabLabel = (t: 'active' | 'archived', label: string) => {
    const n = counts[t]
    return n === null ? label : `${label} (${n})`
  }

  function buildConfig(): Record<string, unknown> {
    if (newChannel === 'webhook') return { url: cfgUrl.trim() }
    if (newChannel === 'telegram') return { chat_id: cfgChatId.trim() }
    return { recipients: cfgRecipients.trim() }
  }

  async function createRow(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    try {
      await api.post('/notifications/settings', {
        channel: newChannel,
        event_type: newEvent,
        enabled: newEnabled,
        config: buildConfig(),
      })
      push('success', 'Notification setting saved')
      setCfgUrl('')
      setCfgChatId('')
      setCfgRecipients('')
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  async function toggleRow(row: NotificationSetting) {
    if (row.id === undefined || row.id === null) return
    try {
      await api.put(`/notifications/settings/${row.id}`, { enabled: !row.enabled })
      push('success', row.enabled ? 'Notification disabled' : 'Notification enabled')
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function removeRow() {
    if (!deleting || deleting.id === undefined || deleting.id === null) return
    try {
      await api.deleteNotificationSetting(deleting.id)
      push('success', 'Notification setting deleted')
      setDeleting(null)
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function testRow(row: NotificationSetting) {
    const key = row.id !== undefined && row.id !== null ? String(row.id) : `${row.channel}:${row.event_type}`
    setTestBusy(key)
    try {
      const res = await api.post<Record<string, unknown>>('/notifications/test', {
        channel: row.channel,
        config: row.config || {},
      })
      const detail = [
        res.status ? `status: ${String(res.status)}` : '',
        res.http_status !== undefined ? `HTTP ${String(res.http_status)}` : '',
        typeof res.detail === 'string' ? res.detail : '',
      ]
        .filter(Boolean)
        .join(' · ')
      const msg = detail || 'Test sent'
      setTestResult((prev) => ({ ...prev, [key]: msg }))
      push('success', `Test ${msg}`)
    } catch (err) {
      const msg = getErrorMessage(err)
      setTestResult((prev) => ({ ...prev, [key]: msg }))
      push('error', msg)
    } finally {
      setTestBusy(null)
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Notifications" sub="How MosNIC alerts you"
          actions={<HelpGuideLink guideId="notifications" />}
        />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={load} />

  return (
    <div>
      <PageHeader title="Notifications" sub="How MosNIC alerts you"
        actions={<HelpGuideLink guideId="notifications" />}
      />
      {!canManage && (
        <div className="mb-4 space-y-1">
          <PermissionNote permission="notifications.manage" action="managing notification settings" />
        </div>
      )}
      {/* 1.20.0 small UI fixes: the Active/Archived tabs and the bulk-action
          bar sit at page level above the grid (spanning both columns) so
          they are not squeezed into half the width; the grid holds only
          the two cards, side by side on wide screens. */}
      <div className="mb-4 flex rounded-lg border border-slate-300 dark:border-slate-600" role="tablist" aria-label="Active or archived notification settings">
        {(['active', 'archived'] as const).map((t) => (
          <button
            key={t}
            type="button"
            role="tab"
            aria-selected={tab === t}
            onClick={() => {
              setTab(t)
              setSelectedIds(new Set())
            }}
            className={`px-3 py-2 text-sm font-medium ${tab === t ? 'bg-teal-600 text-white' : 'bg-white text-slate-700 hover:bg-slate-100 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'} ${t === 'active' ? 'rounded-l-lg' : 'rounded-r-lg'}`}
          >
            {tabLabel(t, t === 'active' ? 'Active' : 'Archived')}
          </button>
        ))}
      </div>
      {canManage && (
        <LifecycleBar
          count={selectedIds.size}
          onArchive={canArchive && tab === 'active' ? bulkArchive : undefined}
          archiveLabel="Archive"
          onDelete={canDelete ? () => setBulkDeleting(true) : undefined}
          onClear={() => setSelectedIds(new Set())}
          busy={bulkBusy}
        />
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card className="min-w-0 p-6">
          <h2 className="mb-1 text-base font-semibold">Your notification settings</h2>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Each row sends one event type over one channel. Use Test to verify a channel before relying on it.
          </p>
          {rows.length === 0 ? (
            <EmptyState title={tab === 'archived' ? 'No archived notification settings' : 'No notification settings yet'} sub={tab === 'archived' ? 'Archived settings will appear here.' : 'Add one below to start receiving alerts.'} />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                    {canManage && (
                      <th className="px-2 py-2">
                        <input type="checkbox" aria-label="Select all notification settings" checked={allPageSelected} onChange={toggleSelectPage} />
                      </th>
                    )}
                    <th className="px-2 py-2">Channel</th>
                    <th className="px-2 py-2">Event</th>
                    <th className="px-2 py-2">Destination</th>
                    <th className="px-2 py-2">Enabled</th>
                    <th className="px-2 py-2">Test</th>
                    <th className="px-2 py-2">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => {
                    const key = row.id !== undefined && row.id !== null ? String(row.id) : `${row.channel}:${row.event_type}`
                    const dest =
                      row.channel === 'webhook'
                        ? configString(row.config, 'url')
                        : row.channel === 'telegram'
                          ? configString(row.config, 'chat_id')
                          : configString(row.config, 'recipients') ||
                            configString(row.config, 'to') ||
                            configString(row.config, 'email')
                    return (
                      <tr key={key} className="border-b border-slate-100 align-top last:border-0 dark:border-slate-800">
                        {canManage && (
                          <td className="px-2 py-3">
                            <input
                              type="checkbox"
                              aria-label={`Select ${row.channel} ${row.event_type} setting`}
                              checked={row.id !== undefined && row.id !== null ? selectedIds.has(String(row.id)) : false}
                              disabled={row.id === undefined || row.id === null}
                              onChange={() => row.id !== undefined && row.id !== null && toggleSelect(String(row.id))}
                            />
                          </td>
                        )}
                        <td className="px-2 py-3 font-medium capitalize">{row.channel}</td>
                        <td className="px-2 py-3">{EVENT_TYPES.find((e) => e.value === row.event_type)?.label || row.event_type}</td>
                        <td className="px-2 py-3 font-mono text-xs break-all">{dest || '—'}</td>
                        <td className="px-2 py-3">
                          <Badge color={row.enabled ? 'green' : 'slate'}>{row.enabled ? 'Enabled' : 'Disabled'}</Badge>
                        </td>
                        <td className="px-2 py-3">
                          <div className="flex flex-col gap-1">
                            <Button variant="secondary" disabled={testBusy === key} onClick={() => testRow(row)}>
                              {testBusy === key ? 'Testing…' : 'Test'}
                            </Button>
                            {testResult[key] && <span className="text-xs text-slate-500">{testResult[key]}</span>}
                          </div>
                        </td>
                        <td className="px-2 py-3">
                          <div className="flex flex-col gap-1">
                            <Button variant="secondary" onClick={() => toggleRow(row)}>
                              {row.enabled ? 'Disable' : 'Enable'}
                            </Button>
                            {canArchive && (
                              <Button variant="secondary" onClick={() => archiveOne(row)}>
                                {tab === 'archived' ? 'Restore' : 'Archive'}
                              </Button>
                            )}
                            {canDelete && <Button variant="danger" onClick={() => setDeleting(row)}>Delete</Button>}
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Adding a second row for the same channel and event would send the alert twice, so don&apos;t
            duplicate rows — disable or delete the old one instead.
          </p>
        </Card>

        <Card className="min-w-0 p-6">
          <h2 className="mb-4 text-base font-semibold">Add notification setting</h2>
          <form onSubmit={createRow}>
            <Field label="Channel" htmlFor="ntf-channel" hint={channelHint(newChannel)}>
              <select id="ntf-channel" className={inputCls} value={newChannel} onChange={(e) => setNewChannel(e.target.value)}>
                {CHANNELS.map((c) => (
                  <option key={c} value={c}>{c[0].toUpperCase() + c.slice(1)}</option>
                ))}
              </select>
            </Field>
            <Field label="Event" htmlFor="ntf-event">
              <select id="ntf-event" className={inputCls} value={newEvent} onChange={(e) => setNewEvent(e.target.value)}>
                {EVENT_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
            </Field>
            {newChannel === 'webhook' && (
              <Field label="Webhook URL" htmlFor="ntf-url" hint="Events are POSTed here as JSON.">
                <input id="ntf-url" type="url" className={inputCls} value={cfgUrl} onChange={(e) => setCfgUrl(e.target.value)} placeholder="https://example.com/mosnic-events" required />
              </Field>
            )}
            {newChannel === 'telegram' && (
              <Field
                label="Chat ID"
                htmlFor="ntf-chat"
                hint="Your Telegram chat id for this rule. Leave blank to use the chat id from your My settings — the bot token itself is a system setting, set by a superadmin in System settings."
              >
                <input id="ntf-chat" className={inputCls} value={cfgChatId} onChange={(e) => setCfgChatId(e.target.value)} placeholder="e.g. -1001234567890" />
              </Field>
            )}
            {newChannel === 'email' && (
              <Field label="Recipients" htmlFor="ntf-email" hint="Comma-separated email addresses.">
                <input id="ntf-email" className={inputCls} value={cfgRecipients} onChange={(e) => setCfgRecipients(e.target.value)} placeholder="noc@example.com" />
              </Field>
            )}
            <label className="mb-4 flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={newEnabled} onChange={(e) => setNewEnabled(e.target.checked)} />
              Enabled
            </label>
            <Button type="submit" disabled={busy}>
              {busy ? 'Saving…' : 'Save notification setting'}
            </Button>
          </form>
        </Card>
      </div>

      {/* Dialogs are fixed overlays; they live outside the grid so the
          grid holds exactly the two cards (1.20.0). */}
      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={removeRow}
        title="Delete notification setting?"
        message={`Delete the ${deleting?.channel} alert for “${deleting?.event_type}”? This cannot be undone.`}
      />

      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDelete}
        title="Delete notification settings?"
        message={`Delete ${selectedIds.size} selected notification setting${selectedIds.size === 1 ? '' : 's'}? This cannot be undone.`}
      />
    </div>
  )
}

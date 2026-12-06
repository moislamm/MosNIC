import { useCallback, useEffect, useState } from 'react'
import { api, asArray, buildQuery, getErrorMessage, saveBlob } from '../api/client'
import type { LogEntry } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

/**
 * Raw audit-log row as the backend returns it (GET /logs -> AuditLogOut):
 * { severity, action, description, created_at, ... }.
 * Older/alternate shapes used level/message/timestamp — accept both so a
 * missing or renamed field can never crash this page.
 */
interface RawLogEntry {
  id?: string | number
  severity?: string | null
  level?: string | null
  action?: string | null
  description?: string | null
  message?: string | null
  created_at?: string | null
  timestamp?: string | null
  component?: string | null
  username?: string | null
}

function toLogEntry(raw: RawLogEntry): LogEntry {
  const level = (raw.severity ?? raw.level ?? 'info') || 'info'
  const message = raw.description ?? raw.message ?? raw.action ?? ''
  return {
    id: raw.id,
    timestamp: raw.created_at ?? raw.timestamp ?? undefined,
    level: String(level),
    component: raw.component ?? undefined,
    message: String(message),
  }
}

/** Extra fields the table shows that LogEntry doesn't carry. */
function rawAction(raw: RawLogEntry): string {
  return raw.action ?? '—'
}

function rawUser(raw: RawLogEntry): string {
  return raw.username ?? '—'
}

export default function SystemLogs() {
  const [logs, setLogs] = useState<LogEntry[]>([])
  const [rawById, setRawById] = useState<Map<string, RawLogEntry>>(new Map())
  const [level, setLevel] = useState('')
  const [component, setComponent] = useState('')
  const [search, setSearch] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  // Purge needs purge.run. There is no per-row delete and no archive for
  // logs — only a bulk purge of rows older than N days.
  const canPurge = hasPermission('purge.run')
  const [purgeAge, setPurgeAge] = useState('')
  const [purgeOpen, setPurgeOpen] = useState(false)

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    api
      .get(`/logs${buildQuery({ level: level || undefined, component: component || undefined, search: search || undefined, limit: 200 })}`)
      .then((d) => {
        const raw = asArray<RawLogEntry>(d)
        setLogs(raw.map(toLogEntry))
        setRawById(new Map(raw.map((r, i) => [r.id !== undefined && r.id !== null ? String(r.id) : `row-${i}`, r])))
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [level, component, search])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  function exportLogs() {
    const lines = logs.map((l, i) => {
      const raw = rawById.get(l.id !== undefined && l.id !== null ? String(l.id) : `row-${i}`)
      const action = raw ? rawAction(raw) : ''
      return `${l.timestamp || ''} [${l.level || 'info'}]${l.component ? ` (${l.component})` : ''}${action && action !== '—' ? ` ${action}:` : ''} ${l.message || ''}`
    })
    saveBlob(new Blob([lines.join('\n')], { type: 'text/plain' }), 'mosnic-logs.txt')
  }

  /** Purge description in words (the dialog states exactly what goes). */
  function purgeDescription(): string {
    const age = purgeAge.trim() ? Number(purgeAge) : null
    const what = age !== null && Number.isFinite(age) ? `audit log rows older than ${age} days` : 'ALL audit log rows'
    return `Deletes ${what}. This is permanent and cannot be undone.`
  }

  /** Purging everything (no age) needs a typed PURGE confirmation. */
  function purgeNeedsTyping(): boolean {
    return !purgeAge.trim()
  }

  async function runPurge() {
    const age = purgeAge.trim() ? Number(purgeAge) : undefined
    if (age === undefined || !Number.isFinite(age) || age < 0) {
      push('error', 'Enter an age in days (0 or more) to purge logs')
      return
    }
    try {
      const res = await api.purgeLogs(age)
      push('success', `Purged ${res.deleted} log ${res.deleted === 1 ? 'entry' : 'entries'}`)
      setPurgeOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  const levelColor = (l: string | undefined | null): 'green' | 'red' | 'amber' | 'blue' | 'slate' => {
    const s = (l ?? '').toLowerCase()
    if (s === 'error' || s === 'critical') return 'red'
    if (s === 'warning' || s === 'warn') return 'amber'
    if (s === 'info') return 'blue'
    if (s === 'debug') return 'slate'
    return 'green'
  }

  return (
    <div>
      <PageHeader
        title="System Logs"
        sub="Application and scanner audit logs"
        actions={<><HelpGuideLink guideId="system-logs" />{
          <Button variant="secondary" onClick={exportLogs} disabled={logs.length === 0}>
            Export logs
          </Button>
        }</>}
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <select aria-label="Filter by level" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={level} onChange={(e) => setLevel(e.target.value)}>
          <option value="">All levels</option>
          <option value="debug">Debug</option>
          <option value="info">Info</option>
          <option value="warning">Warning</option>
          <option value="error">Error</option>
          <option value="critical">Critical</option>
        </select>
        <input aria-label="Filter by component" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Component…" value={component} onChange={(e) => setComponent(e.target.value)} />
        <input aria-label="Search logs" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Search message…" value={search} onChange={(e) => setSearch(e.target.value)} />
        <Button variant="secondary" onClick={load}>Refresh</Button>
      </div>
      {canPurge && (
        <div className="mb-4 flex flex-wrap items-end gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-sm font-semibold">Purge audit logs</span>
          <label className="text-sm">
            <span className="mr-2 text-slate-500">Older than</span>
            <input
              type="number"
              min={0}
              aria-label="Purge audit logs older than N days"
              className="w-20 rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={purgeAge}
              onChange={(e) => setPurgeAge(e.target.value)}
              placeholder="days"
            />
            <span className="ml-2 text-slate-500">days</span>
          </label>
          <Button variant="danger" onClick={() => setPurgeOpen(true)}>
            Purge audit logs
          </Button>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Permanently deletes log rows older than the age given. With no age it purges every log row. There is no per-row delete or archive for logs.
          </span>
        </div>
      )}
      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : logs.length === 0 ? (
        <Card><EmptyState title="No logs found" sub="Adjust the filters or check back later." /></Card>
      ) : (
        <Card>
          <div className="max-h-[600px] overflow-y-auto">
            <table className="w-full text-sm">
              <thead className="sticky top-0 bg-white dark:bg-slate-900">
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  <th className="px-4 py-3">Time</th>
                  <th className="px-4 py-3">Level</th>
                  <th className="px-4 py-3">Component</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Message</th>
                  <th className="px-4 py-3">User</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((l, i) => {
                  const raw = rawById.get(l.id !== undefined && l.id !== null ? String(l.id) : `row-${i}`)
                  return (
                    <tr key={l.id ? String(l.id) : i} className="border-b border-slate-100 align-top last:border-0 dark:border-slate-800">
                      <td className="whitespace-nowrap px-4 py-2 font-mono text-xs text-slate-500">{l.timestamp ? new Date(l.timestamp).toLocaleString() : '—'}</td>
                      <td className="px-4 py-2"><Badge color={levelColor(l.level)}>{l.level || 'info'}</Badge></td>
                      <td className="px-4 py-2 text-xs">{l.component || '—'}</td>
                      <td className="px-4 py-2 font-mono text-xs">{raw ? rawAction(raw) : '—'}</td>
                      <td className="px-4 py-2 font-mono text-xs break-all">{l.message || '—'}</td>
                      <td className="px-4 py-2 text-xs">{raw ? rawUser(raw) : '—'}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
          <p className="px-4 py-3 text-xs text-slate-500">{logs.length} log entries shown</p>
        </Card>
      )}
      <ConfirmDialog
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        onConfirm={runPurge}
        title="Purge audit logs?"
        message={purgeDescription()}
        confirmLabel="Purge"
        requireType={purgeNeedsTyping() ? 'PURGE' : undefined}
        requireTypeHint="Purging with no age deletes every log row. Type PURGE to confirm."
      />
    </div>
  )
}

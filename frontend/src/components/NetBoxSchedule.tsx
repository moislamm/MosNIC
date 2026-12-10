/**
 * NetBox write-back scheduled run (1.35.9): one schedule, OFF and
 * dry-run-only by default. "Save schedule" captures a snapshot of
 * the current page selections (scope/site/slugs/object types);
 * editing the page afterwards does not change the saved schedule
 * until it is saved again. Auto-apply needs the schedule toggle
 * AND the global enabled + assisted + auto-apply gates; review
 * and strict never auto-apply. Missed runs collapse to one
 * catch-up run; overlapping runs are skipped and audited.
 */
import { useCallback, useEffect, useState } from 'react'
import { api, getErrorMessage } from '../api/client'
import { Badge, Button } from './ui'

export interface ScheduleState {
  enabled: boolean
  frequency: string
  run_time: string
  timezone: string
  weekday: number
  day_of_month: number
  interval_minutes: number
  cron_expression: string
  auto_apply: boolean
  scope: Record<string, unknown> | null
  next_run: string | null
  next_run_utc: string | null
  next_run_local: string | null
  last_run_at: string | null
  last_status: string
  last_run_id: string | null
  last_counts: Record<string, number> | null
  last_error: string | null
  last_trigger: string | null
  scope_summary?: {
    scoped?: boolean
    candidate_source?: string
    site_label?: string
    slugs_label?: string
    object_types?: string[] | null
  }
}

interface HistoryRow {
  id: string
  status: string
  counts: Record<string, number>
  error: string | null
  trigger: string
  created_at: string | null
}

interface Gates {
  writeback_enabled: boolean
  mode: string
  global_auto_apply: boolean
  auto_apply_possible: boolean
}

const inputCls =
  'w-full rounded-md border border-slate-300 bg-transparent px-2 py-1.5 text-sm dark:border-slate-700'
const labelCls = 'block text-xs font-medium text-slate-500 dark:text-slate-400'
const WEEKDAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
const TIMEZONES = ['Europe/London', 'UTC', 'Europe/Paris', 'America/New_York', 'America/Chicago', 'America/Los_Angeles', 'Asia/Dubai', 'Asia/Karachi', 'Australia/Sydney']

export default function NetBoxSchedule({
  busy,
  getCurrentScope,
  selectionError,
}: {
  busy: boolean
  getCurrentScope: () => Record<string, unknown>
  selectionError: string | null
}) {
  const [schedule, setSchedule] = useState<ScheduleState | null>(null)
  const [gates, setGates] = useState<Gates | null>(null)
  const [history, setHistory] = useState<HistoryRow[]>([])
  const [form, setForm] = useState<Partial<ScheduleState>>({})
  const [confirmAuto, setConfirmAuto] = useState(false)
  const [confirmRunAuto, setConfirmRunAuto] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [working, setWorking] = useState(false)

  const load = useCallback(async () => {
    const r = await api.get<{
      schedule: ScheduleState; gates: Gates; history: HistoryRow[]
    }>('/netbox/writeback/schedule')
    setSchedule(r.schedule)
    setGates(r.gates)
    setHistory(r.history ?? [])
    setForm({
      enabled: r.schedule.enabled, frequency: r.schedule.frequency,
      run_time: r.schedule.run_time, timezone: r.schedule.timezone,
      weekday: r.schedule.weekday, day_of_month: r.schedule.day_of_month,
      interval_minutes: r.schedule.interval_minutes,
      cron_expression: r.schedule.cron_expression,
      auto_apply: r.schedule.auto_apply,
    })
    setConfirmAuto(r.schedule.auto_apply)
  }, [])

  useEffect(() => {
    load().catch((e) => setError(getErrorMessage(e)))
  }, [load])

  async function run(fn: () => Promise<void>) {
    setWorking(true)
    setError('')
    setNotice('')
    try {
      await fn()
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setWorking(false)
    }
  }

  if (!schedule) {
    return <p className="text-sm text-slate-500">Loading schedule…{error ? ` ${error}` : ''}</p>
  }
  const summary = schedule.scope_summary
  const autoBlocked = form.auto_apply && gates && !gates.auto_apply_possible

  return (
    <div className="space-y-3 text-sm">
      <p className="text-slate-500 dark:text-slate-400">
        Run write-back on a schedule using a{' '}
        <strong>saved snapshot</strong> of the page selections
        (scope, site, slugs, object types). Editing the page does
        not change the saved schedule until you save it again.
        Default is <strong>off, dry-run only</strong>. Missed runs
        collapse to one catch-up run; a run that would overlap
        another write-back run is skipped and audited. Nothing is
        ever deleted.
      </p>
      {error && <p className="text-red-600 dark:text-red-400">{error}</p>}
      {notice && <p className="text-teal-700 dark:text-teal-300">{notice}</p>}

      <p>
        {schedule.enabled
          ? <Badge color="green">Schedule on</Badge>
          : <Badge color="amber">Schedule off</Badge>}{' '}
        {schedule.auto_apply
          ? <Badge color="red">Auto-apply on</Badge>
          : <Badge color="slate">Dry-run only</Badge>}{' '}
        <span className="text-slate-500 dark:text-slate-400">
          {schedule.enabled && schedule.next_run_local
            ? `next run ${schedule.next_run_local} (${schedule.timezone}) = ${schedule.next_run_utc}`
            : 'no next run while disabled'}
          {schedule.last_run_at
            ? ` · last ${schedule.last_trigger ?? 'run'} ${schedule.last_status} at ${schedule.last_run_at} UTC${schedule.last_counts ? ` (${JSON.stringify(schedule.last_counts)})` : ''}`
            : ' · never run'}
          {schedule.last_error ? ` · last error: ${schedule.last_error}` : ''}
        </span>
      </p>

      <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
        <span className={labelCls}>Saved snapshot</span>
        {summary?.scoped ? (
          <p className="mt-1">
            Candidates: {summary.candidate_source ?? 'discovery'} ·
            site: {summary.site_label ?? 'Auto'} · slugs:{' '}
            {summary.slugs_label ?? 'Configured defaults'} · object
            types: {(summary.object_types ?? []).join(', ') || 'saved selection'}
          </p>
        ) : (
          <p className="mt-1 text-slate-500 dark:text-slate-400">
            Nothing saved yet — set the page selections, then Save
            schedule to capture them.
          </p>
        )}
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <label className="flex items-center gap-2 pt-5">
          <input type="checkbox" className="h-4 w-4 accent-teal-600"
            checked={Boolean(form.enabled)} disabled={busy || working}
            onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
          Enable scheduled run
        </label>
        <label>
          <span className={labelCls}>Frequency</span>
          <select className={inputCls} value={form.frequency ?? 'daily'}
            disabled={busy || working}
            onChange={(e) => setForm({ ...form, frequency: e.target.value })}>
            <option value="hourly">Hourly</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="monthly">Monthly</option>
            <option value="interval">Every N minutes</option>
            <option value="cron">Custom cron…</option>
          </select>
        </label>
        {form.frequency !== 'interval' && form.frequency !== 'cron' && (
          <label>
            <span className={labelCls}>
              {form.frequency === 'hourly' ? 'Minute past the hour (HH:MM, minute used)' : 'Time (HH:MM)'}
            </span>
            <input type="time" className={inputCls} value={form.run_time ?? '02:00'}
              disabled={busy || working}
              onChange={(e) => setForm({ ...form, run_time: e.target.value })} />
          </label>
        )}
        {form.frequency === 'weekly' && (
          <label>
            <span className={labelCls}>Weekday</span>
            <select className={inputCls} value={form.weekday ?? 0}
              disabled={busy || working}
              onChange={(e) => setForm({ ...form, weekday: Number(e.target.value) })}>
              {WEEKDAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}
            </select>
          </label>
        )}
        {form.frequency === 'monthly' && (
          <label>
            <span className={labelCls}>Day of month</span>
            <input type="number" min={1} max={31} className={inputCls}
              value={form.day_of_month ?? 1} disabled={busy || working}
              onChange={(e) => setForm({ ...form, day_of_month: Number(e.target.value) })} />
          </label>
        )}
        {form.frequency === 'interval' && (
          <label>
            <span className={labelCls}>Every (minutes, 5–10080)</span>
            <input type="number" min={5} max={10080} className={inputCls}
              value={form.interval_minutes ?? 60} disabled={busy || working}
              onChange={(e) => setForm({ ...form, interval_minutes: Number(e.target.value) })} />
          </label>
        )}
        {form.frequency === 'cron' && (
          <label>
            <span className={labelCls}>Cron expression (5 fields, schedule timezone)</span>
            <input className={inputCls} value={form.cron_expression ?? ''}
              placeholder="30 2 * * 1-5" disabled={busy || working}
              onChange={(e) => setForm({ ...form, cron_expression: e.target.value })} />
          </label>
        )}
        <label>
          <span className={labelCls}>Timezone</span>
          <input className={inputCls} value={form.timezone ?? 'Europe/London'}
            list="netbox-schedule-timezones" disabled={busy || working}
            onChange={(e) => setForm({ ...form, timezone: e.target.value })} />
          <datalist id="netbox-schedule-timezones">
            {TIMEZONES.map((tz) => <option key={tz} value={tz} />)}
          </datalist>
        </label>
      </div>

      <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
        <label className="flex items-start gap-2">
          <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600"
            checked={Boolean(form.auto_apply)} disabled={busy || working}
            onChange={(e) => {
              setForm({ ...form, auto_apply: e.target.checked })
              if (!e.target.checked) setConfirmAuto(false)
            }} />
          <span>
            <strong>Auto-apply scheduled runs</strong> (otherwise
            dry-run only). Applies only when write-back is enabled
            globally, mode is <strong>assisted</strong> and the
            global auto-apply gate is on — review/strict never
            auto-apply.
            {gates && (
              <> Current gates: enabled {String(gates.writeback_enabled)},
              mode {gates.mode}, global auto-apply {String(gates.global_auto_apply)}.</>
            )}
          </span>
        </label>
        {form.auto_apply && (
          <label className="mt-2 flex items-start gap-2 text-amber-700 dark:text-amber-300">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600"
              checked={confirmAuto} disabled={busy || working}
              onChange={(e) => setConfirmAuto(e.target.checked)} />
            <span>
              I understand scheduled runs will create/update NetBox
              objects without approving each diff (creates/updates
              only, never deletes).
              {autoBlocked
                ? ' The global gates currently block auto-apply, so runs stay dry-run until they are opened.'
                : ''}
            </span>
          </label>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Button
          disabled={busy || working || Boolean(selectionError)
            || Boolean(form.auto_apply && !confirmAuto)}
          onClick={() => run(async () => {
            const r = await api.put<{ schedule: ScheduleState }>(
              '/netbox/writeback/schedule',
              { ...form, scope: getCurrentScope() })
            setSchedule(r.schedule)
            setNotice(
              `Schedule saved (${r.schedule.enabled ? 'on' : 'off'}, ` +
              `${r.schedule.auto_apply ? 'auto-apply' : 'dry-run only'})` +
              (r.schedule.next_run_local
                ? ` — next run ${r.schedule.next_run_local} (${r.schedule.timezone}) = ${r.schedule.next_run_utc}.`
                : '.'))
            await load()
          })}
        >
          Save schedule (capture current selections)
        </Button>
        <Button
          variant="secondary"
          disabled={busy || working || !schedule.scope
            || Boolean(schedule.auto_apply && !confirmRunAuto)}
          onClick={() => run(async () => {
            const r = await api.post<{
              status: string; applied: boolean
              run?: { id: string; counts: Record<string, number> }
            }>('/netbox/writeback/schedule/run-now',
              { confirm_auto: confirmRunAuto })
            setNotice(
              `Run now: ${r.status}${r.applied ? ' (applied)' : ' (dry-run)'} ` +
              `${r.run ? JSON.stringify(r.run.counts) : ''}`)
            await load()
          })}
        >
          Run now{schedule.auto_apply ? '' : ' (dry-run)'}
        </Button>
        {schedule.auto_apply && (
          <label className="flex items-center gap-2">
            <input type="checkbox" className="h-4 w-4 accent-teal-600"
              checked={confirmRunAuto} disabled={busy || working}
              onChange={(e) => setConfirmRunAuto(e.target.checked)} />
            Confirm auto-apply for Run now
          </label>
        )}
        {selectionError && (
          <span className="text-red-600 dark:text-red-400">{selectionError}</span>
        )}
      </div>

      {history.length > 0 && (
        <div>
          <span className={labelCls}>Recent runs (scheduled and manual)</span>
          <ul className="mt-1 space-y-1">
            {history.map((row) => (
              <li key={row.id} className="flex flex-wrap gap-2">
                <Badge color={row.status === 'applied' ? 'green' : row.status === 'failed' ? 'red' : 'slate'}>
                  {row.status}
                </Badge>
                <span>{row.trigger}</span>
                <span className="text-slate-500 dark:text-slate-400">
                  {row.created_at?.slice(0, 16).replace('T', ' ')} UTC ·{' '}
                  {JSON.stringify(row.counts)}
                  {row.error ? ` · ${row.error}` : ''} · run {row.id.slice(0, 8)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}

import { useEffect, useState } from 'react'
import { api, asArray, buildQuery, getErrorMessage } from '../api/client'
import type { ScanProfile, Schedule, ValidateTargetsResponse } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Modal, Skeleton, formatDateTime, inputCls, statusColor, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { LifecycleBar } from '../components/LifecycleBar'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { TargetBuilder, scopeSummary, splitTargets, type ValidationState } from '../components/TargetScope'

interface ScheduleForm {
  name: string
  targets: string
  profile_id: string
  schedule_type: string
  interval_minutes: string
  cron_expression: string
  /** A2: local run time "HH:MM" + IANA timezone (daily/weekly/monthly/once). */
  run_time: string
  timezone: string
  enabled: boolean
  /** Seed discovery toggles (Alembic 0022, A9): copied onto every scan
   *  this schedule creates. All off by default. */
  snmp_discovery: boolean
  cdp_discovery: boolean
  lldp_discovery: boolean
  wmi_discovery: boolean
}

/**
 * Frequencies the backend supports (schedules.py ScheduleType, honoured by
 * scheduler.py _advance). Interval and cron are implemented server-side:
 * interval stores interval_minutes, cron stores a croniter-validated
 * cron_expression. They used to 500 before the backend implemented them.
 */
const SCHEDULE_TYPES = [
  { value: 'once', label: 'Once — run at the next scheduled time' },
  { value: 'hourly', label: 'Hourly' },
  { value: 'daily', label: 'Daily' },
  { value: 'weekly', label: 'Weekly' },
  { value: 'monthly', label: 'Monthly' },
  { value: 'interval', label: 'Every N minutes' },
  { value: 'cron', label: 'Cron expression' },
]

const EMPTY: ScheduleForm = { name: '', targets: '', profile_id: '', schedule_type: 'daily', interval_minutes: '60', cron_expression: '', run_time: '', timezone: 'Europe/London', enabled: true, snmp_discovery: false, cdp_discovery: false, lldp_discovery: false, wmi_discovery: false }

/** A2: schedule types that take a time of day, and common timezones
 *  (the backend accepts any IANA name; this list is just the picker). */
const TIME_OF_DAY_TYPES = ['once', 'daily', 'weekly', 'monthly']
const TIMEZONES = ['Europe/London', 'Europe/Paris', 'Europe/Berlin', 'Europe/Dublin', 'UTC', 'America/New_York', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'Asia/Dubai', 'Asia/Kolkata', 'Asia/Singapore', 'Australia/Sydney']

export default function ScheduledScans() {
  const [schedules, setSchedules] = useState<Schedule[]>([])
  const [profiles, setProfiles] = useState<ScanProfile[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<Schedule | null>(null)
  const [form, setForm] = useState<ScheduleForm>(EMPTY)
  const [deleting, setDeleting] = useState<Schedule | null>(null)
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  // The route already requires schedules.manage; the same permission
  // gates the lifecycle controls. "Run now" also starts a scan, so it
  // needs scans.create as well.
  const canManage = hasPermission('schedules.manage')
  const canRunNow = hasPermission('scans.create')
  /** Latest /scans/validate answer for the modal's targets. */
  const [validation, setValidation] = useState<ValidationState | null>(null)
  /** Host-count limit from settings (max_scan_hosts, default 1024). */
  const [maxHosts, setMaxHosts] = useState(1024)
  // Active / Archived tab. `archived=true` lists archived rows only;
  // the default (no param) lists active rows only.
  const [tab, setTab] = useState<'active' | 'archived'>('active')
  const [counts, setCounts] = useState<{ active: number | null; archived: number | null }>({ active: null, archived: null })
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)

  function load() {
    setLoading(true)
    Promise.all([api.get(`/schedules${buildQuery({ archived: tab === 'archived' ? true : undefined })}`), api.get('/profiles').catch(() => [])])
      .then(([s, p]) => {
        setSchedules(asArray<Schedule>(s))
        setProfiles(asArray<ScanProfile>(p))
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    // Tab counts (X-Total-Count via a 1-row fetch; null when the backend
    // does not send the header — the tabs then show without counts).
    for (const archived of [false, true]) {
      api
        .getPage<Schedule>(`/schedules${buildQuery({ archived: archived ? true : undefined, limit: 1 })}`)
        .then(({ total }) => setCounts((prev) => ({ ...prev, [archived ? 'archived' : 'active']: total })))
        .catch(() => undefined)
    }
  }
  useEffect(load, [tab])
  useEffect(() => {
    api
      .get<{ max_scan_hosts?: number | string }>('/settings')
      .then((s) => {
        const n = Number(s.max_scan_hosts)
        if (Number.isFinite(n) && n >= 1) setMaxHosts(n)
      })
      .catch(() => undefined)
  }, [])

  async function archiveOne(s: Schedule) {
    try {
      if (tab === 'archived') {
        await api.restoreSchedule(s.id)
        push('success', `Schedule “${s.name}” restored`)
      } else {
        await api.archiveSchedule(s.id)
        push('success', 'Schedule archived')
      }
      setSelectedIds((prev) => {
        const next = new Set(prev)
        next.delete(String(s.id))
        return next
      })
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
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
      const pageIds = schedules.map((s) => String(s.id))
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
      const res = await api.bulkArchiveSchedules(ids)
      const done = res.archived ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Archived ${done} schedule${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  async function bulkDelete() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      const res = await api.bulkDeleteSchedules(ids)
      const done = res.deleted ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Deleted ${done} schedule${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setBulkDeleting(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  const scheduleIds = schedules.map((s) => String(s.id))
  const allPageSelected = scheduleIds.length > 0 && scheduleIds.every((id) => selectedIds.has(id))
  const tabLabel = (t: 'active' | 'archived', label: string) => {
    const n = counts[t]
    return n === null ? label : `${label} (${n})`
  }

  function openNew() {
    setEditing(null)
    setForm(EMPTY)
    setValidation(null)
    setModalOpen(true)
  }
  function openEdit(s: Schedule) {
    setEditing(s)
    setValidation(null)
    setForm({
      name: s.name,
      targets: s.targets,
      profile_id: s.profile_id ? String(s.profile_id) : '',
      schedule_type: SCHEDULE_TYPES.some((t) => t.value === s.schedule_type) ? s.schedule_type : 'daily',
      interval_minutes: s.interval_minutes ? String(s.interval_minutes) : '60',
      cron_expression: s.cron_expression || '',
      run_time: s.run_time || '',
      timezone: s.timezone || 'Europe/London',
      enabled: s.enabled,
      snmp_discovery: s.snmp_discovery ?? false,
      cdp_discovery: s.cdp_discovery ?? false,
      lldp_discovery: s.lldp_discovery ?? false,
      wmi_discovery: s.wmi_discovery ?? false,
    })
    setModalOpen(true)
  }

  async function save() {
    const targetList = splitTargets(form.targets)
    if (targetList.length === 0) {
      push('error', 'Enter at least one target.')
      return
    }
    // Validate against the live scope check before saving — a schedule
    // whose targets are out of scope (or over the host limit) must fail
    // here, honestly, and never save silently. The debounced check in
    // the modal is a preview; this call is the gate.
    let checked: ValidateTargetsResponse
    try {
      checked = await api.post<ValidateTargetsResponse>('/scans/validate', { targets: targetList })
    } catch (e) {
      push('error', `Could not check the targets: ${getErrorMessage(e)}. The schedule was not saved.`)
      return
    }
    if (!checked.allowed) {
      push('error', `Targets not allowed: ${(checked.errors ?? []).join('; ') || 'out of scope.'} The schedule was not saved.`)
      return
    }
    if (checked.total_hosts > maxHosts) {
      push('error', `${checked.total_hosts} hosts exceeds the scan limit of ${maxHosts} hosts. The schedule was not saved.`)
      return
    }
    const body: Record<string, unknown> = {
      name: form.name,
      targets: targetList,
      profile_id: form.profile_id || null,
      schedule_type: form.schedule_type,
      enabled: form.enabled,
      snmp_discovery: form.snmp_discovery,
      cdp_discovery: form.cdp_discovery,
      lldp_discovery: form.lldp_discovery,
      wmi_discovery: form.wmi_discovery,
    }
    if (form.schedule_type === 'interval') {
      const mins = Number(form.interval_minutes)
      if (!Number.isFinite(mins) || mins < 1) {
        push('error', 'Interval must be at least 1 minute')
        return
      }
      body.interval_minutes = mins
    }
    if (form.schedule_type === 'cron') {
      if (!form.cron_expression.trim()) {
        push('error', 'A cron expression is required for a cron schedule')
        return
      }
      body.cron_expression = form.cron_expression.trim()
    }
    // A2: time of day for daily/weekly/monthly/once. A time without a
    // timezone defaults to Europe/London; the backend stores next_run
    // in UTC and returns next_run_local for display.
    if (TIME_OF_DAY_TYPES.includes(form.schedule_type) && form.run_time.trim()) {
      if (!/^([01]\d|2[0-3]):[0-5]\d$/.test(form.run_time.trim())) {
        push('error', 'Time of day must be HH:MM (24-hour), e.g. 02:00')
        return
      }
      body.run_time = form.run_time.trim()
      body.timezone = form.timezone || 'Europe/London'
    } else if (TIME_OF_DAY_TYPES.includes(form.schedule_type)) {
      body.timezone = form.timezone || undefined
    }
    try {
      if (editing) await api.put(`/schedules/${editing.id}`, body)
      else await api.post('/schedules', body)
      push('success', editing ? 'Schedule updated' : 'Schedule created')
      setModalOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function remove() {
    if (!deleting) return
    try {
      await api.deleteSchedule(deleting.id)
      push('success', 'Schedule deleted')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function runNow(s: Schedule) {
    try {
      await api.post(`/schedules/${s.id}/run-now`)
      push('success', 'Scan started now')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  return (
    <div>
      <PageHeader title="Scheduled Scans" sub="Recurring scans on a schedule" actions={<><HelpGuideLink guideId="scheduled-scans" />{<Button onClick={openNew}>New schedule</Button>}</>} />
      {!canManage && (
        <div className="mb-4 space-y-1">
          <PermissionNote permission="schedules.manage" action="managing scheduled scans" />
        </div>
      )}
      <div className="mb-4 flex rounded-lg border border-slate-300 dark:border-slate-600" role="tablist" aria-label="Active or archived schedules">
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
          onArchive={tab === 'active' ? bulkArchive : undefined}
          archiveLabel="Archive"
          onDelete={() => setBulkDeleting(true)}
          onClear={() => setSelectedIds(new Set())}
          busy={bulkBusy}
        />
      )}
      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : schedules.length === 0 ? (
        <Card><EmptyState title={tab === 'archived' ? 'No archived schedules' : 'No scheduled scans'} sub={tab === 'archived' ? 'Archived schedules will appear here.' : 'Create a schedule to run scans automatically.'} action={tab === 'archived' ? undefined : <Button onClick={openNew}>New schedule</Button>} /></Card>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  {canManage && (
                    <th className="px-4 py-3">
                      <input type="checkbox" aria-label="Select all schedules on this page" checked={allPageSelected} onChange={toggleSelectPage} />
                    </th>
                  )}
                  <th className="px-4 py-3">Name</th>
                  <th className="px-4 py-3">Targets</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Enabled</th>
                  <th className="px-4 py-3">Next run</th>
                  <th className="px-4 py-3">Last run</th>
                  <th className="px-4 py-3">Actions</th>
                </tr>
              </thead>
              <tbody>
                {schedules.map((s) => (
                  <tr key={String(s.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                    {canManage && (
                      <td className="px-4 py-3">
                        <input type="checkbox" aria-label={`Select schedule ${s.name}`} checked={selectedIds.has(String(s.id))} onChange={() => toggleSelect(String(s.id))} />
                      </td>
                    )}
                    <td className="px-4 py-3 font-medium">{s.name}</td>
                    <td className="px-4 py-3 font-mono text-xs">
                      {s.targets}
                    </td>
                    <td className="px-4 py-3">{s.schedule_type}{s.run_time ? <span className="block font-mono text-xs text-slate-500">at {s.run_time}{s.timezone ? ` ${s.timezone}` : ''}</span> : null}{s.cron_expression ? <span className="block font-mono text-xs text-slate-500">{s.cron_expression}</span> : null}{s.interval_minutes ? <span className="block font-mono text-xs text-slate-500">every {s.interval_minutes} min</span> : null}</td>
                    <td className="px-4 py-3"><Badge color={s.enabled ? 'green' : 'slate'}>{s.enabled ? 'Enabled' : 'Disabled'}</Badge></td>
                    <td className="px-4 py-3 text-xs">{formatDateTime(s.next_run_local || s.next_run)}{s.next_run_local ? <span className="block text-slate-500">{s.timezone || 'Europe/London'}</span> : null}</td>
                    <td className="px-4 py-3 text-xs">
                      {formatDateTime(s.last_run)}
                      {s.last_status ? <Badge color={statusColor(s.last_status)}>{s.last_status}</Badge> : null}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex gap-1">
                        {canRunNow && <Button variant="secondary" onClick={() => runNow(s)}>Run now</Button>}
                        <Button variant="secondary" onClick={() => openEdit(s)}>Edit</Button>
                        {canManage && (
                          <>
                            <Button variant="secondary" onClick={() => archiveOne(s)}>
                              {tab === 'archived' ? 'Restore' : 'Archive'}
                            </Button>
                            <Button variant="danger" onClick={() => setDeleting(s)}>Delete</Button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title={editing ? 'Edit schedule' : 'New schedule'} wide>
        <Field label="Name" htmlFor="sch-name">
          <input id="sch-name" className={inputCls} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
        </Field>
        <TargetBuilder
          targets={splitTargets(form.targets)}
          onTargetsChange={(t) => setForm({ ...form, targets: t.join('\n') })}
          maxHosts={maxHosts}
          onValidation={setValidation}
        />
        {validation?.result && (
          <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
            {scopeSummary(validation.result)} — estimated {validation.result.total_hosts} hosts.
          </p>
        )}
        <Field label="Scan profile" htmlFor="sch-profile">
          <select id="sch-profile" className={inputCls} value={form.profile_id} onChange={(e) => setForm({ ...form, profile_id: e.target.value })}>
            <option value="">Default</option>
            {profiles.map((p) => (
              <option key={String(p.id)} value={String(p.id)}>{p.name}</option>
            ))}
          </select>
        </Field>
        <Field label="Schedule type" htmlFor="sch-type" hint="Interval runs every N minutes; cron runs on a cron expression.">
          <select id="sch-type" className={inputCls} value={form.schedule_type} onChange={(e) => setForm({ ...form, schedule_type: e.target.value })}>
            {SCHEDULE_TYPES.map((t) => (
              <option key={t.value} value={t.value}>{t.label}</option>
            ))}
          </select>
        </Field>
        {form.schedule_type === 'interval' && (
          <Field label="Every N minutes" htmlFor="sch-interval" hint="1–10080 minutes.">
            <input id="sch-interval" type="number" min={1} max={10080} className={inputCls} value={form.interval_minutes} onChange={(e) => setForm({ ...form, interval_minutes: e.target.value })} required />
          </Field>
        )}
        {form.schedule_type === 'cron' && (
          <Field label="Cron expression" htmlFor="sch-cron" hint="Standard 5-field cron, e.g. 0 2 * * * for 02:00 daily.">
            <input id="sch-cron" className={inputCls} value={form.cron_expression} onChange={(e) => setForm({ ...form, cron_expression: e.target.value })} placeholder="0 2 * * *" required />
          </Field>
        )}
        {TIME_OF_DAY_TYPES.includes(form.schedule_type) && (
          <>
            <Field label="Time of day" htmlFor="sch-time" hint="Local time the scan runs (daily/weekly/monthly). Leave blank for the previous behaviour (24 h / 7 d / 30 d from now).">
              <input id="sch-time" type="time" className={inputCls} value={form.run_time} onChange={(e) => setForm({ ...form, run_time: e.target.value })} />
            </Field>
            <Field label="Timezone" htmlFor="sch-tz" hint="The timezone the time of day is expressed in. Next run is stored in UTC and shown here in this timezone.">
              <select id="sch-tz" className={inputCls} value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })}>
                {TIMEZONES.map((tz) => (
                  <option key={tz} value={tz}>{tz}</option>
                ))}
              </select>
            </Field>
          </>
        )}
        <label className="mb-4 flex items-center gap-2 text-sm">
          <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
          Enabled
        </label>
        <div className="mb-4">
          <p className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Seed discovery (copied onto every scan this schedule runs)</p>
          <div className="flex flex-col gap-2">
            {[
              { label: 'SNMP — ask devices for their description', value: form.snmp_discovery, key: 'snmp_discovery' as const },
              { label: 'CDP — learn Cisco neighbours (needs SNMP)', value: form.cdp_discovery, key: 'cdp_discovery' as const },
              { label: 'LLDP — learn neighbours, standard (needs SNMP)', value: form.lldp_discovery, key: 'lldp_discovery' as const },
              { label: 'WMI — ask Windows hosts about themselves (needs credentials in Settings)', value: form.wmi_discovery, key: 'wmi_discovery' as const },
            ].map((o) => (
              <label key={o.key} className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={o.value} onChange={(e) => setForm({ ...form, [o.key]: e.target.checked })} />
                {o.label}
              </label>
            ))}
          </div>
        </div>
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={() => setModalOpen(false)}>Cancel</Button>
          <Button onClick={save} disabled={!form.name || !form.targets}>Save</Button>
        </div>
      </Modal>

      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={remove}
        title="Delete schedule?"
        message={`Delete the schedule “${deleting?.name}”? This also deletes its run history. This is permanent.`}
      />

      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDelete}
        title="Delete schedules?"
        message={`Delete ${selectedIds.size} selected schedule${selectedIds.size === 1 ? '' : 's'}? This also deletes their run history. This is permanent.`}
      />
    </div>
  )
}

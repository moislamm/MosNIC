import { useEffect, useState } from 'react'
import { api, asArray, buildQuery, getErrorMessage } from '../api/client'
import type { ScanProfile } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Modal, Skeleton, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { LifecycleBar } from '../components/LifecycleBar'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

const BUILTIN_PROFILES: Omit<ScanProfile, 'id'>[] = [
  { name: 'Quick Scan', description: 'Top 100 ports, fast host discovery', scan_type: 'quick', ports: '', timing: 'T4', os_detection: false, service_detection: true, udp_scan: false, is_builtin: true },
  { name: 'Full Scan', description: 'All 65,535 ports with service detection', scan_type: 'full', ports: '1-65535', timing: 'T4', os_detection: true, service_detection: true, udp_scan: false, is_builtin: true },
  { name: 'OS Detection', description: 'Operating system fingerprinting', scan_type: 'os', ports: '', timing: 'T4', os_detection: true, service_detection: true, udp_scan: false, is_builtin: true },
  { name: 'Service Detection', description: 'Service and version detection on common ports', scan_type: 'service', ports: '', timing: 'T4', os_detection: false, service_detection: true, udp_scan: false, is_builtin: true },
  { name: 'UDP Scan', description: 'Top UDP ports', scan_type: 'udp', ports: 'U:53,67,68,69,123,137,161,162,500,514', timing: 'T4', os_detection: false, service_detection: true, udp_scan: true, is_builtin: true },
  { name: 'Stealth Scan', description: 'SYN scan, slow timing, minimal noise', scan_type: 'custom', ports: '1-1024', timing: 'T2', os_detection: false, service_detection: false, udp_scan: false, is_builtin: true },
  { name: 'Aggressive Scan', description: 'OS + service detection, fast timing', scan_type: 'custom', ports: '1-65535', timing: 'T5', os_detection: true, service_detection: true, udp_scan: false, is_builtin: true },
  { name: 'Vulnerability Scan', description: 'NSE vulnerability scripts on open ports', scan_type: 'vuln', ports: '', timing: 'T4', os_detection: true, service_detection: true, udp_scan: false, is_builtin: true },
]

interface FormState {
  name: string
  description: string
  scan_type: string
  ports: string
  timing: string
  os_detection: boolean
  service_detection: boolean
  udp_scan: boolean
  /** Seed discovery defaults (Alembic 0022, A9): scans from this
   *  profile inherit these unless set explicitly on the scan. */
  snmp_discovery: boolean
  cdp_discovery: boolean
  lldp_discovery: boolean
  wmi_discovery: boolean
}
const EMPTY: FormState = { name: '', description: '', scan_type: 'quick', ports: '', timing: 'T4', os_detection: true, service_detection: true, udp_scan: false, snmp_discovery: false, cdp_discovery: false, lldp_discovery: false, wmi_discovery: false }

export default function ScanProfiles() {
  const [profiles, setProfiles] = useState<ScanProfile[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<ScanProfile | null>(null)
  const [form, setForm] = useState<FormState>(EMPTY)
  const [deleting, setDeleting] = useState<ScanProfile | null>(null)
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  // The route already requires profiles.manage; the same permission
  // gates the lifecycle controls.
  const canManage = hasPermission('profiles.manage')
  // Active / Archived tab. `archived=true` lists archived rows only;
  // the default (no param) lists active rows only.
  const [tab, setTab] = useState<'active' | 'archived'>('active')
  const [counts, setCounts] = useState<{ active: number | null; archived: number | null }>({ active: null, archived: null })
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)

  function load() {
    setLoading(true)
    api
      .get(`/profiles${buildQuery({ archived: tab === 'archived' ? true : undefined })}`)
      .then((d) => setProfiles(asArray<ScanProfile>(d)))
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    // Tab counts (X-Total-Count via a 1-row fetch; null when the backend
    // does not send the header — the tabs then show without counts).
    for (const archived of [false, true]) {
      api
        .getPage<ScanProfile>(`/profiles${buildQuery({ archived: archived ? true : undefined, limit: 1 })}`)
        .then(({ total }) => setCounts((prev) => ({ ...prev, [archived ? 'archived' : 'active']: total })))
        .catch(() => undefined)
    }
  }
  useEffect(load, [tab])

  const custom = profiles.filter((p) => !p.is_builtin)
  const builtin = profiles.filter((p) => p.is_builtin)
  // The built-in fallback list only applies on the Active tab: on the
  // Archived tab an empty built-in list genuinely means none archived.
  const shownBuiltin: ScanProfile[] =
    tab === 'active' ? (builtin.length ? builtin : BUILTIN_PROFILES.map((p, i) => ({ ...p, id: `builtin-${i}` }))) : builtin

  function openNew() {
    setEditing(null)
    setForm(EMPTY)
    setModalOpen(true)
  }
  function openEdit(p: ScanProfile) {
    setEditing(p)
    setForm({
      name: p.name,
      description: p.description || '',
      scan_type: p.scan_type,
      ports: p.ports || '',
      timing: p.timing || 'T4',
      os_detection: p.os_detection ?? true,
      service_detection: p.service_detection ?? true,
      udp_scan: p.udp_scan ?? false,
      snmp_discovery: p.snmp_discovery ?? false,
      cdp_discovery: p.cdp_discovery ?? false,
      lldp_discovery: p.lldp_discovery ?? false,
      wmi_discovery: p.wmi_discovery ?? false,
    })
    setModalOpen(true)
  }

  async function save() {
    try {
      if (editing) await api.put(`/profiles/${editing.id}`, form)
      else await api.post('/profiles', form)
      push('success', editing ? 'Profile updated' : 'Profile created')
      setModalOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function remove() {
    if (!deleting) return
    try {
      await api.deleteProfile(deleting.id)
      push('success', 'Profile deleted')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function archiveOne(p: ScanProfile) {
    try {
      if (tab === 'archived') {
        await api.restoreProfile(p.id)
        push('success', `Profile “${p.name}” restored`)
      } else {
        await api.archiveProfile(p.id)
        push('success', 'Profile archived')
      }
      setSelectedIds((prev) => {
        const next = new Set(prev)
        next.delete(String(p.id))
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

  async function bulkArchive() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      // No bulk-restore endpoint exists in the contract, so the bulk bar
      // only offers Archive on the Active tab; archived rows are
      // restored one at a time from their card button.
      const res = await api.bulkArchiveProfiles(ids)
      const done = res.archived ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Archived ${done} profile${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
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
      const res = await api.bulkDeleteProfiles(ids)
      const done = res.deleted ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Deleted ${done} profile${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setBulkDeleting(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  const tabLabel = (t: 'active' | 'archived', label: string) => {
    const n = counts[t]
    return n === null ? label : `${label} (${n})`
  }

  function ProfileCard({ p, readOnly }: { p: ScanProfile; readOnly?: boolean }) {
    return (
      <Card className="p-5">
        <div className="flex items-start justify-between gap-2">
          <h3 className="flex items-center gap-2 font-semibold">
            {canManage && !readOnly && (
              <input
                type="checkbox"
                aria-label={`Select profile ${p.name}`}
                checked={selectedIds.has(String(p.id))}
                onChange={() => toggleSelect(String(p.id))}
              />
            )}
            {p.name}
          </h3>
          {p.is_builtin || readOnly ? <Badge color="slate">Built-in</Badge> : <Badge color="teal">Custom</Badge>}
        </div>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{p.description || '—'}</p>
        <dl className="mt-3 grid grid-cols-2 gap-1 text-xs text-slate-500 dark:text-slate-400">
          <div>Type: <span className="text-slate-900 dark:text-slate-100">{p.scan_type}</span></div>
          <div>Timing: <span className="text-slate-900 dark:text-slate-100">{p.timing || 'T4'}</span></div>
          <div>Ports: <span className="font-mono text-slate-900 dark:text-slate-100">{p.ports || 'default'}</span></div>
          <div>OS: {p.os_detection ? 'yes' : 'no'} · Services: {p.service_detection ? 'yes' : 'no'} · UDP: {p.udp_scan ? 'yes' : 'no'}</div>
          <div>Seed discovery: {[p.snmp_discovery && 'SNMP', p.cdp_discovery && 'CDP', p.lldp_discovery && 'LLDP', p.wmi_discovery && 'WMI'].filter(Boolean).join(', ') || 'off'}</div>
        </dl>
        {!readOnly && (
          <div className="mt-4 flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => openEdit(p)}>Edit</Button>
            {canManage && (
              <>
                <Button variant="secondary" onClick={() => archiveOne(p)}>
                  {tab === 'archived' ? 'Restore' : 'Archive'}
                </Button>
                <Button variant="danger" onClick={() => setDeleting(p)}>Delete</Button>
              </>
            )}
          </div>
        )}
      </Card>
    )
  }

  return (
    <div>
      <PageHeader title="Scan Profiles" sub="Reusable scan configurations" actions={<><HelpGuideLink guideId="scan-profiles" />{<Button onClick={openNew}>New profile</Button>}</>} />
      <div className="mb-4 flex rounded-lg border border-slate-300 dark:border-slate-600" role="tablist" aria-label="Active or archived profiles">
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
      ) : (
        <>
          <h2 className="mb-3 text-lg font-semibold">Custom profiles</h2>
          {custom.length === 0 ? (
            <Card><EmptyState title={tab === 'archived' ? 'No archived custom profiles' : 'No custom profiles yet'} sub={tab === 'archived' ? 'Archived custom profiles will appear here.' : 'Create one to reuse your preferred scan settings.'} action={tab === 'archived' ? undefined : <Button onClick={openNew}>New profile</Button>} /></Card>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {custom.map((p) => (
                <ProfileCard key={String(p.id)} p={p} />
              ))}
            </div>
          )}
          <h2 className="mb-3 mt-8 text-lg font-semibold">Built-in profiles</h2>
          <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">Built-in profiles are read-only and cannot be deleted.</p>
          {shownBuiltin.length === 0 ? (
            <Card><EmptyState title="No archived built-in profiles" sub="Archived built-in profiles will appear here." /></Card>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {shownBuiltin.map((p) => (
                <ProfileCard key={String(p.id)} p={p} readOnly />
              ))}
            </div>
          )}
        </>
      )}

      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title={editing ? 'Edit profile' : 'New profile'}>
        <Field label="Name" htmlFor="prof-name">
          <input id="prof-name" className={inputCls} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required />
        </Field>
        <Field label="Description" htmlFor="prof-desc">
          <input id="prof-desc" className={inputCls} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </Field>
        <Field label="Scan type" htmlFor="prof-type">
          <select id="prof-type" className={inputCls} value={form.scan_type} onChange={(e) => setForm({ ...form, scan_type: e.target.value })}>
            {['quick', 'full', 'os', 'service', 'udp', 'vuln', 'custom'].map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </Field>
        <Field label="Ports" htmlFor="prof-ports" hint="e.g. 22,80,443 or 1-1024. Blank = scan type default.">
          <input id="prof-ports" className={inputCls} value={form.ports} onChange={(e) => setForm({ ...form, ports: e.target.value })} />
        </Field>
        <Field label="Timing template" htmlFor="prof-timing">
          <select id="prof-timing" className={inputCls} value={form.timing} onChange={(e) => setForm({ ...form, timing: e.target.value })}>
            {['T0', 'T1', 'T2', 'T3', 'T4', 'T5'].map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </Field>
        <div className="mb-4 flex flex-col gap-2">
          {[
            { label: 'OS detection', value: form.os_detection, key: 'os_detection' as const },
            { label: 'Service detection', value: form.service_detection, key: 'service_detection' as const },
            { label: 'UDP scan', value: form.udp_scan, key: 'udp_scan' as const },
          ].map((o) => (
            <label key={o.key} className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={o.value} onChange={(e) => setForm({ ...form, [o.key]: e.target.checked })} />
              {o.label}
            </label>
          ))}
        </div>
        <div className="mb-4">
          <p className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Seed discovery (inherited by scans from this profile)</p>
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
          <Button onClick={save} disabled={!form.name}>Save</Button>
        </div>
      </Modal>

      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={remove}
        title="Delete profile?"
        message={`Delete the profile “${deleting?.name}”? This cannot be undone.`}
      />

      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDelete}
        title="Delete profiles?"
        message={`Delete ${selectedIds.size} selected profile${selectedIds.size === 1 ? '' : 's'}? This cannot be undone.`}
      />
    </div>
  )
}

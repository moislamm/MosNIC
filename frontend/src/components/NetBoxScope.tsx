/**
 * NetBox scan IP inventory scope (1.35.8): pick which scan-discovered
 * IPs write back — date/time presets + custom range (first/last seen
 * or scan time), single IPs, ranges, CIDR subnets include/exclude,
 * scan/profile/type/source, device class/vendor/hostname, alive/
 * recent only — with a server-side preview (counts + sample page)
 * and saved scope presets. Object types are per-run here (the saved
 * selection in "What to write back" is unchanged); prerequisites
 * auto-include via NetBoxObjectTypes.
 */
import { useCallback, useEffect, useState } from 'react'
import { api, getErrorMessage } from '../api/client'
import { Badge, Button } from './ui'
import NetBoxObjectTypes from './NetBoxObjectTypes'
import {
  buildSiteSelection,
  siteSelectionFromScope,
  type SiteSelectionState,
} from './NetBoxSiteSelect'
import {
  buildSlugOverrides,
  slugOverridesFromScope,
  type SlugOverridesState,
} from './NetBoxSlugs'

export interface ScopeState {
  candidate_source: string
  date_preset: string
  date_field: string
  date_from: string
  date_to: string
  include: string
  exclude: string
  scan_id: string
  profile_id: string
  scan_type: string
  source: string
  device_type: string
  vendor: string
  hostname_contains: string
  alive_only: boolean
  recent_days: string
  object_types: string[]
}

export const DEFAULT_SCOPE: ScopeState = {
  candidate_source: 'scan_inventory',
  date_preset: 'all',
  date_field: 'last_seen',
  date_from: '',
  date_to: '',
  include: '',
  exclude: '',
  scan_id: '',
  profile_id: '',
  scan_type: '',
  source: '',
  device_type: '',
  vendor: '',
  hostname_contains: '',
  alive_only: false,
  recent_days: '',
  object_types: ['devices', 'interfaces', 'ip_addresses', 'prefixes', 'supporting'],
}

export function buildScope(
  state: ScopeState,
  site?: SiteSelectionState,
  slugs?: SlugOverridesState,
): Record<string, unknown> {
  const list = (v: string) =>
    v.split(/[\n,;]+/).map((x) => x.trim()).filter(Boolean)
  const scope: Record<string, unknown> = {
    candidate_source: state.candidate_source,
    date_preset: state.date_preset,
    date_field: state.date_field,
    include: list(state.include),
    exclude: list(state.exclude),
    alive_only: state.alive_only,
    object_types: state.object_types,
    ...(site ? { site: buildSiteSelection(site) } : {}),
    ...(slugs ? { slugs: buildSlugOverrides(slugs) } : {}),
  }
  if (state.date_preset === 'custom') {
    if (state.date_from) scope.date_from = new Date(state.date_from).toISOString()
    if (state.date_to) scope.date_to = new Date(state.date_to).toISOString()
  }
  if (state.scan_id) scope.scan_ids = [state.scan_id]
  if (state.profile_id) scope.profile_ids = [state.profile_id]
  if (state.scan_type) scope.scan_types = [state.scan_type]
  if (state.source) scope.sources = [state.source]
  if (state.device_type) scope.device_types = [state.device_type]
  if (state.vendor) scope.vendors = [state.vendor]
  if (state.hostname_contains.trim()) {
    scope.hostname_contains = state.hostname_contains.trim()
  }
  if (state.recent_days) scope.recent_days = Number(state.recent_days)
  return scope
}

export function scopeStateFromPreset(scope: Record<string, unknown>): ScopeState {
  const arr = (v: unknown) => (Array.isArray(v) ? v.map(String) : [])
  return {
    ...DEFAULT_SCOPE,
    candidate_source: String(scope.candidate_source ?? 'scan_inventory'),
    date_preset: String(scope.date_preset ?? 'all'),
    date_field: String(scope.date_field ?? 'last_seen'),
    date_from: scope.date_from ? String(scope.date_from).slice(0, 16) : '',
    date_to: scope.date_to ? String(scope.date_to).slice(0, 16) : '',
    include: arr(scope.include).join('\n'),
    exclude: arr(scope.exclude).join('\n'),
    scan_id: arr(scope.scan_ids)[0] ?? '',
    profile_id: arr(scope.profile_ids)[0] ?? '',
    scan_type: arr(scope.scan_types)[0] ?? '',
    source: arr(scope.sources)[0] ?? '',
    device_type: arr(scope.device_types)[0] ?? '',
    vendor: arr(scope.vendors)[0] ?? '',
    hostname_contains: String(scope.hostname_contains ?? ''),
    alive_only: Boolean(scope.alive_only),
    recent_days: scope.recent_days ? String(scope.recent_days) : '',
    object_types: Array.isArray(scope.object_types)
      ? arr(scope.object_types)
      : DEFAULT_SCOPE.object_types,
  }
}

interface ScopeOptions {
  scans: { id: string; scan_type: string; created_at: string | null; targets: string[] }[]
  profiles: { id: string; name: string }[]
  scan_types: string[]
  device_types: string[]
  vendors: string[]
  sources: string[]
}

interface Preview {
  total_devices: number
  total_ips: number
  by_status: Record<string, number>
  sample: {
    ip: string
    hostname: string | null
    mac_address: string | null
    vendor: string | null
    device_type: string
    status: string
    last_seen: string | null
    sources: string[]
  }[]
  warnings: string[]
  summary?: { site_label?: string; slugs_label?: string }
}

const inputCls =
  'w-full rounded-md border border-slate-300 bg-transparent px-2 py-1.5 text-sm dark:border-slate-700'
const labelCls = 'block text-xs font-medium text-slate-500 dark:text-slate-400'

export default function NetBoxScope({
  onDryRun,
  busy,
  siteSelection,
  siteError,
  onPresetSite,
  slugOverrides,
  onPresetSlugs,
  value,
  onValueChange,
}: {
  onDryRun: (scope: Record<string, unknown>) => Promise<void>
  busy: boolean
  siteSelection?: SiteSelectionState
  siteError?: string | null
  onPresetSite?: (site: SiteSelectionState) => void
  slugOverrides?: SlugOverridesState
  onPresetSlugs?: (slugs: SlugOverridesState) => void
  value?: ScopeState
  onValueChange?: (next: ScopeState) => void
}) {
  const [internalState, setInternalState] = useState<ScopeState>(DEFAULT_SCOPE)
  const state = value ?? internalState
  const setState = (next: ScopeState) => {
    if (onValueChange) onValueChange(next)
    else setInternalState(next)
  }
  const [options, setOptions] = useState<ScopeOptions | null>(null)
  const [presets, setPresets] = useState<{ name: string; scope: Record<string, unknown> }[]>([])
  const [presetName, setPresetName] = useState('')
  const [preview, setPreview] = useState<Preview | null>(null)
  const [offset, setOffset] = useState(0)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const set = (patch: Partial<ScopeState>) => {
    setState({ ...state, ...patch })
    setPreview(null)
    setOffset(0)
  }

  const loadPresets = useCallback(async () => {
    const r = await api.get<{ presets: typeof presets }>('/netbox/writeback/scope/presets')
    setPresets(r.presets ?? [])
  }, [])

  useEffect(() => {
    api.get<ScopeOptions>('/netbox/writeback/scope/options').then(setOptions).catch(() => {})
    loadPresets().catch(() => {})
  }, [loadPresets])

  async function run(fn: () => Promise<void>) {
    setError('')
    setNotice('')
    try {
      await fn()
    } catch (e) {
      setError(getErrorMessage(e))
    }
  }

  const doPreview = (nextOffset: number) =>
    run(async () => {
      const r = await api.post<Preview>('/netbox/writeback/scope/preview', {
        scope: buildScope(state, siteSelection, slugOverrides),
        limit: 10,
        offset: nextOffset,
      })
      setPreview(r)
      setOffset(nextOffset)
    })

  return (
    <div className="space-y-4 text-sm">
      <p className="text-slate-500 dark:text-slate-400">
        Write back IP inventory from MosNIC scans — not only SNMP/CDP/LLDP discoveries.
        Preview first (counts and a sample, no NetBox contact), then dry-run this exact
        scope. The scope is bound into the approved diff hash; nothing is ever deleted.
        IPs without a known mask are written as /32; containing prefixes come only from
        interface masks or include CIDRs.
      </p>
      {error && <p className="text-red-600 dark:text-red-400">{error}</p>}
      {notice && <p className="text-teal-700 dark:text-teal-300">{notice}</p>}

      <div className="flex flex-wrap items-end gap-2">
        <label className="min-w-48 flex-1">
          <span className={labelCls}>Saved scope preset</span>
          <select
            className={inputCls}
            value=""
            onChange={(e) => {
              const preset = presets.find((p) => p.name === e.target.value)
              if (preset) {
                setState(scopeStateFromPreset(preset.scope))
                onPresetSite?.(siteSelectionFromScope(preset.scope.site))
                onPresetSlugs?.(slugOverridesFromScope(preset.scope.slugs))
                setPreview(null)
                setNotice(`Preset “${preset.name}” loaded. Preview or dry-run it.`)
              }
            }}
          >
            <option value="">Choose a preset…</option>
            {presets.map((p) => (
              <option key={p.name} value={p.name}>{p.name}</option>
            ))}
          </select>
        </label>
        <label className="min-w-40 flex-1">
          <span className={labelCls}>Save current scope as</span>
          <input
            className={inputCls}
            value={presetName}
            onChange={(e) => setPresetName(e.target.value)}
            placeholder="e.g. LAN last 7 days"
          />
        </label>
        <Button
          variant="secondary"
          disabled={busy || !presetName.trim()}
          onClick={() =>
            run(async () => {
              await api.post('/netbox/writeback/scope/presets', {
                name: presetName.trim(),
                scope: buildScope(state, siteSelection, slugOverrides),
              })
              setPresetName('')
              await loadPresets()
              setNotice('Scope preset saved.')
            })
          }
        >
          Save preset
        </Button>
        {presets.map((p) => (
          <Button
            key={p.name}
            variant="secondary"
            disabled={busy}
            onClick={() =>
              run(async () => {
                await api.del(`/netbox/writeback/scope/presets/${encodeURIComponent(p.name)}`)
                await loadPresets()
                setNotice(`Preset “${p.name}” deleted.`)
              })
            }
          >
            Delete “{p.name}”
          </Button>
        ))}
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <label>
          <span className={labelCls}>Candidates</span>
          <select className={inputCls} value={state.candidate_source}
            onChange={(e) => set({ candidate_source: e.target.value })}>
            <option value="scan_inventory">Scan IP inventory</option>
            <option value="all">Scan inventory + neighbours</option>
            <option value="discovery">SNMP/CDP/LLDP discovery only</option>
          </select>
        </label>
        <label>
          <span className={labelCls}>Date range</span>
          <select className={inputCls} value={state.date_preset}
            onChange={(e) => set({ date_preset: e.target.value })}>
            <option value="all">All time</option>
            <option value="today">Today</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
            <option value="90d">Last 90 days</option>
            <option value="custom">Custom from/to…</option>
          </select>
        </label>
        <label>
          <span className={labelCls}>Date means</span>
          <select className={inputCls} value={state.date_field}
            onChange={(e) => set({ date_field: e.target.value })}>
            <option value="last_seen">Last seen</option>
            <option value="first_seen">First seen</option>
            <option value="scan_time">Scan time</option>
          </select>
        </label>
        {state.date_preset === 'custom' && (
          <>
            <label>
              <span className={labelCls}>From</span>
              <input type="datetime-local" className={inputCls} value={state.date_from}
                onChange={(e) => set({ date_from: e.target.value })} />
            </label>
            <label>
              <span className={labelCls}>To</span>
              <input type="datetime-local" className={inputCls} value={state.date_to}
                onChange={(e) => set({ date_to: e.target.value })} />
            </label>
          </>
        )}
        <label>
          <span className={labelCls}>Include IPs / ranges / CIDR subnets (one per line)</span>
          <textarea className={inputCls} rows={3} value={state.include}
            placeholder={'192.168.1.0/24\n192.168.1.50\n192.168.1.60-192.168.1.80'}
            onChange={(e) => set({ include: e.target.value })} />
        </label>
        <label>
          <span className={labelCls}>Exclude IPs / ranges / CIDR subnets</span>
          <textarea className={inputCls} rows={3} value={state.exclude}
            placeholder={'192.168.1.1'}
            onChange={(e) => set({ exclude: e.target.value })} />
        </label>
        <label>
          <span className={labelCls}>Scan</span>
          <select className={inputCls} value={state.scan_id}
            onChange={(e) => set({ scan_id: e.target.value })}>
            <option value="">Any scan</option>
            {(options?.scans ?? []).map((sc) => (
              <option key={sc.id} value={sc.id}>
                {sc.scan_type} · {sc.created_at?.slice(0, 16).replace('T', ' ') ?? ''} ·{' '}
                {sc.targets.join(', ')}
              </option>
            ))}
          </select>
        </label>
        <label>
          <span className={labelCls}>Scan profile</span>
          <select className={inputCls} value={state.profile_id}
            onChange={(e) => set({ profile_id: e.target.value })}>
            <option value="">Any profile</option>
            {(options?.profiles ?? []).map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
        </label>
        <label>
          <span className={labelCls}>Scan type</span>
          <select className={inputCls} value={state.scan_type}
            onChange={(e) => set({ scan_type: e.target.value })}>
            <option value="">Any type</option>
            {(options?.scan_types ?? []).map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </label>
        <label>
          <span className={labelCls}>Source</span>
          <select className={inputCls} value={state.source}
            onChange={(e) => set({ source: e.target.value })}>
            <option value="">Any source</option>
            {(options?.sources ?? []).map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </label>
        <label>
          <span className={labelCls}>Device class / type</span>
          <select className={inputCls} value={state.device_type}
            onChange={(e) => set({ device_type: e.target.value })}>
            <option value="">Any class</option>
            {(options?.device_types ?? []).map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </label>
        <label>
          <span className={labelCls}>Vendor</span>
          <select className={inputCls} value={state.vendor}
            onChange={(e) => set({ vendor: e.target.value })}>
            <option value="">Any vendor</option>
            {(options?.vendors ?? []).map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </label>
        <label>
          <span className={labelCls}>Hostname contains</span>
          <input className={inputCls} value={state.hostname_contains}
            onChange={(e) => set({ hostname_contains: e.target.value })} />
        </label>
        <label>
          <span className={labelCls}>Seen within (days)</span>
          <input type="number" min={1} className={inputCls} value={state.recent_days}
            placeholder="Any"
            onChange={(e) => set({ recent_days: e.target.value })} />
        </label>
        <label className="flex items-center gap-2 pt-5">
          <input type="checkbox" className="h-4 w-4 accent-teal-600"
            checked={state.alive_only}
            onChange={(e) => set({ alive_only: e.target.checked })} />
          Alive / active only
        </label>
      </div>

      <div>
        <p className={`${labelCls} mb-2`}>Object types for this scoped run</p>
        <NetBoxObjectTypes
          value={JSON.stringify(state.object_types)}
          legacy={{ prefix_bootstrap: false, neighbour_creation: false, cable_creation: false }}
          disabled={busy}
          onChange={(value) => set({ object_types: JSON.parse(value) as string[] })}
        />
      </div>

      <div className="flex flex-wrap gap-2">
        <Button variant="secondary" disabled={busy || Boolean(siteError)} onClick={() => doPreview(0)}>
          Preview scope
        </Button>
        <Button disabled={busy || Boolean(siteError)} onClick={() => run(() => onDryRun(buildScope(state, siteSelection, slugOverrides)))}>
          Dry-run this scope
        </Button>
      </div>

      {preview && (
        <div>
          <p>
            <Badge color="green">{preview.total_devices} device(s)</Badge>{' '}
            <Badge color="slate">{preview.total_ips} IP(s)</Badge>{' '}
            {Object.entries(preview.by_status).map(([k, v]) => `${k} ${v}`).join(' · ')}
            {preview.summary?.site_label
              ? ` · site: ${preview.summary.site_label}`
              : ''}
            {preview.summary?.slugs_label
              ? ` · slugs: ${preview.summary.slugs_label}`
              : ''}
          </p>
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-slate-500 dark:border-slate-800">
                  <th className="py-1 pr-2">IP</th>
                  <th className="py-1 pr-2">Hostname</th>
                  <th className="py-1 pr-2">MAC / vendor</th>
                  <th className="py-1 pr-2">Class</th>
                  <th className="py-1 pr-2">Status</th>
                  <th className="py-1">Last seen · sources</th>
                </tr>
              </thead>
              <tbody>
                {preview.sample.map((row) => (
                  <tr key={row.ip} className="border-b border-slate-100 dark:border-slate-800">
                    <td className="py-1 pr-2 font-medium">{row.ip}</td>
                    <td className="py-1 pr-2">{row.hostname ?? '—'}</td>
                    <td className="py-1 pr-2">{row.mac_address ?? '—'} {row.vendor ? `· ${row.vendor}` : ''}</td>
                    <td className="py-1 pr-2">{row.device_type}</td>
                    <td className="py-1 pr-2">{row.status}</td>
                    <td className="py-1">
                      {row.last_seen?.slice(0, 16).replace('T', ' ') ?? '—'} · {row.sources.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-2 flex gap-2">
            <Button variant="secondary" disabled={busy || offset === 0}
              onClick={() => doPreview(Math.max(0, offset - 10))}>
              Previous
            </Button>
            <Button variant="secondary"
              disabled={busy || offset + preview.sample.length >= preview.total_devices}
              onClick={() => doPreview(offset + 10)}>
              Next
            </Button>
          </div>
          {preview.warnings.map((w) => (
            <p key={w} className="mt-1 text-xs text-slate-500 dark:text-slate-400">{w}</p>
          ))}
        </div>
      )}
    </div>
  )
}

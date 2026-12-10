import { useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, getErrorMessage } from '../api/client'
import type { Scan } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, inputCls, statusColor, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import NetBoxWriteback from './NetBoxWriteback'

/** NetBox browser (read-only): lists devices from the user's own NetBox
 *  instance and turns a selection into scan targets. The NetBox API
 *  token is stored server-side and never shown here beyond "saved";
 *  the backend only ever sends it to NetBox. "Scan these" resolves the
 *  selected devices' primary IPs and runs them through the SAME scope
 *  validation as typed targets — a target that fails validation is
 *  never scanned. (Public targets need no confirmation any more —
 *  the public checks were removed 2026-11-29.)
 *
 *  Per-user NetBox (Alembic 0025): the connection is the CALLER's own
 *  (set in My settings → Integrations — NetBox). A user who never sets
 *  their own uses the shared system connection a superadmin set in
 *  System settings instead — the status line under the header says
 *  which one. (1.17.3: the duplicate URL/token form that used to live
 *  on this page was removed; My settings is the only place to set it.)
 */

interface NetBoxDevice {
  id: number
  name: string
  primary_ip: string | null
  site: string | null
  role: string | null
  status: string | null
  tags: string[]
}

interface NetBoxStatus {
  configured: boolean
  url: string | null
  has_token: boolean
  // Whose connection the caller is using: "mine" (their own My
  // settings connection), "system_default" (the shared system
  // connection), or "none" (nothing configured anywhere).
  source: 'mine' | 'system_default' | 'none'
  // The IPAM lookup kill-switch (1.11.0): false hides the Lookup
  // tab and makes POST /netbox/lookup return 403.
  lookup_enabled: boolean
}

interface ScanTargetsResult {
  targets: string[]
  rejected: { input: string; reason: string }[]
  requires_public_confirmation: boolean
  total_hosts: number
  errors: string[]
  allowed: boolean
}

/** IPAM lookup (1.11.0): one input box, shape detected server-side
 *  (bare IP / IP with mask / CIDR / range / name). Every result
 *  carries its MosNIC match, and every IP carries a "Scan this"
 *  button that starts a scan of that one address through the same
 *  scope validation as typed targets. */

interface MosnicMatch {
  device_id: string
  ip: string
  hostname: string | null
  matched_by: 'ip' | 'hostname'
  ip_mismatch: boolean
}

interface LookupIP {
  id: number
  address: string
  bare_ip: string
  status: string | null
  role: string | null
  dns_name: string | null
  tenant: string | null
  vrf: string | null
  vrf_rd: string | null
  assigned_object_name: string | null
  assigned_device_name: string | null
  display_url: string | null
  mosnic_match: MosnicMatch | null
}

interface LookupRangeRow {
  id: number
  start_address: string
  end_address: string
  size: number | null
  status: string | null
  role: string | null
  tenant: string | null
  vrf: string | null
  vrf_rd: string | null
}

interface LookupPrefix {
  id: number
  type?: 'prefix' | 'aggregate'
  prefix: string
  status: string | null
  scope: string | null
  vrf: string | null
  vrf_rd: string | null
  tenant: string | null
  role: string | null
  is_pool: boolean
  mark_utilized: boolean
  utilization: number | null
  utilization_source?: string | null
  utilization_note?: string | null
  rir?: string | null
  addresses?: { items: LookupIP[]; count: number; next_offset: number | null }
  child_prefixes?: { items: LookupPrefix[]; count: number }
  child_ranges?: { items: LookupRangeRow[]; count: number }
  free_ips?: string[] | null
  coverage?: { known: number; shown: number }
}

interface LookupRangeResult {
  type: 'range'
  range_start: string
  range_end: string
  range_size: number
  stored_ranges: LookupRangeRow[]
  prefixes: LookupPrefix[]
  summary_only: boolean
  too_broad: boolean
  total_in_range: number | null
  addresses: { items: LookupIP[]; count: number; next_offset: number | null }
}

interface LookupNameRow {
  kind: 'ip_address' | 'device' | 'virtual_machine'
  id: number
  name: string
  address: string | null
  status: string | null
  dns_name?: string | null
  tenant?: string | null
  vrf?: string | null
  vrf_rd?: string | null
  site?: string | null
  role?: string | null
  cluster?: string | null
  mosnic_match: MosnicMatch | null
}

interface LookupResponse {
  query: string
  kind: 'ip' | 'ip_mask' | 'prefix' | 'range' | 'name'
  results: (LookupIP | LookupPrefix | LookupRangeResult | LookupNameRow)[]
  total: number
  next_offset: number | null
  note: string | null
  netbox_ms: number
  containing_prefix: LookupPrefix | null
}

const PAGE_SIZE = 50

export default function NetBox() {
  const { push } = useToast()
  const navigate = useNavigate()
  // Tab state lives in the URL (?tab=lookup&q=...) so a lookup link
  // can be shared and the back button works (brief §5).
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') === 'lookup' ? 'lookup' : params.get('tab') === 'writeback' ? 'writeback' : 'devices'
  const [status, setStatus] = useState<NetBoxStatus | null>(null)
  const [devices, setDevices] = useState<NetBoxDevice[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Set<number>>(new Set())
  const [scanResult, setScanResult] = useState<ScanTargetsResult | null>(null)
  const [validating, setValidating] = useState(false)
  const [starting, setStarting] = useState(false)
  // Filters (NetBox slugs for site/role/tag; status value, e.g. active)
  const [q, setQ] = useState('')
  const [site, setSite] = useState('')
  const [role, setRole] = useState('')
  const [deviceStatus, setDeviceStatus] = useState('')
  const [tag, setTag] = useState('')

  const loadStatus = useCallback(() => {
    return api
      .get<NetBoxStatus>('/netbox/status')
      .then((s) => {
        setStatus(s)
        return s
      })
  }, [])

  const loadDevices = useCallback(
    (off: number) => {
      setLoading(true)
      setError('')
      const params = new URLSearchParams()
      if (q.trim()) params.set('q', q.trim())
      if (site.trim()) params.set('site', site.trim())
      if (role.trim()) params.set('role', role.trim())
      if (deviceStatus.trim()) params.set('status', deviceStatus.trim())
      if (tag.trim()) params.set('tag', tag.trim())
      params.set('limit', String(PAGE_SIZE))
      params.set('offset', String(off))
      api
        .get<{ devices: NetBoxDevice[]; count: number; next_offset: number | null }>(`/netbox/devices?${params}`)
        .then((d) => {
          setDevices(d.devices ?? [])
          setTotal(d.count ?? 0)
          setOffset(off)
        })
        .catch((e) => setError(getErrorMessage(e)))
        .finally(() => setLoading(false))
    },
    [q, site, role, deviceStatus, tag],
  )

  useEffect(() => {
    loadStatus()
      .then((s) => {
        if (s.configured) loadDevices(0)
        else setLoading(false)
      })
      .catch((e) => {
        setError(getErrorMessage(e))
        setLoading(false)
      })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  function applyFilters() {
    setSelected(new Set())
    setScanResult(null)
    loadDevices(0)
  }

  function toggle(id: number) {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  function toggleAll() {
    setSelected((prev) => {
      if (prev.size === devices.length && devices.length > 0) return new Set()
      return new Set(devices.map((d) => d.id))
    })
  }

  async function validateSelection() {
    if (selected.size === 0) return
    setValidating(true)
    setError('')
    setScanResult(null)
    try {
      const r = await api.post<ScanTargetsResult>('/netbox/scan-targets', {
        device_ids: [...selected],
      })
      setScanResult(r)
      if (r.targets.length === 0) {
        setError(r.errors.join('; ') || 'None of the selected devices has a scannable primary IP.')
      }
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setValidating(false)
    }
  }

  async function startScan() {
    if (!scanResult || scanResult.targets.length === 0) return
    if (!canStart) return
    setStarting(true)
    setError('')
    try {
      const scan = await api.post<Scan>('/scans', {
        targets: scanResult.targets,
      })
      push('success', `Scan started for ${scanResult.targets.length} target(s) from NetBox`)
      navigate(`/scans/${scan.id}`)
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setStarting(false)
    }
  }

  const allSelected = devices.length > 0 && selected.size === devices.length
  const canStart =
    scanResult !== null &&
    scanResult.targets.length > 0 &&
    scanResult.allowed

  return (
    <div>
      <PageHeader
        title="NetBox"
        sub="Browse NetBox, look up IPAM, and write SNMP/CDP/LLDP discoveries back (review-first, off by default)"
        actions={<HelpGuideLink guideId="netbox" />}
      />
      {error && <ErrorBox message={error} />}

      {/* 1.17.3: the Connection card is gone (it duplicated My
          settings exactly) — the one-line status below says which
          connection is in effect. The URL is not a secret. */}
      {status?.configured && status.url && (
        <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
          {status.source === 'mine'
            ? `Using your own NetBox connection — ${status.url}.`
            : `Using the shared system NetBox connection — ${status.url}.`}
        </p>
      )}

      {status?.configured && (
        <div className="mb-4 flex gap-1 border-b border-slate-200 dark:border-slate-800" role="tablist" aria-label="NetBox views">
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'devices'}
            onClick={() => setParams({}, { replace: true })}
            className={
              tab === 'devices'
                ? 'border-b-2 border-teal-600 px-3 py-2 text-sm font-medium text-teal-700 dark:text-teal-300'
                : 'px-3 py-2 text-sm text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200'
            }
          >
            Devices
          </button>
          {status.lookup_enabled !== false && (
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'lookup'}
              onClick={() => setParams({ tab: 'lookup' }, { replace: true })}
              className={
                tab === 'lookup'
                  ? 'border-b-2 border-teal-600 px-3 py-2 text-sm font-medium text-teal-700 dark:text-teal-300'
                  : 'px-3 py-2 text-sm text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200'
              }
            >
              IPAM lookup
            </button>
          )}
          {status.lookup_enabled === false && (
            <span className="px-3 py-2 text-sm text-slate-400 dark:text-slate-500">
              IPAM lookup is disabled (System settings → NetBox)
            </span>
          )}
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'writeback'}
            onClick={() => setParams({ tab: 'writeback' }, { replace: true })}
            className={
              tab === 'writeback'
                ? 'border-b-2 border-teal-600 px-3 py-2 text-sm font-medium text-teal-700 dark:text-teal-300'
                : 'px-3 py-2 text-sm text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200'
            }
          >
            Write-back
          </button>
        </div>
      )}

      {status && !status.configured && tab !== 'writeback' ? (
        <Card className="p-5">
          <EmptyState
            title="NetBox is not configured"
            sub="Connect your NetBox in My settings → Integrations — NetBox, or ask a superadmin to set the shared system connection in System settings → NetBox — system default."
          />
        </Card>
      ) : tab === 'writeback' ? (
        <NetBoxWriteback />
      ) : tab === 'lookup' && status?.lookup_enabled !== false ? (
        <NetBoxLookup />
      ) : (
        <>
          <Card className="mb-4 p-5">
            <CardHeader title="Devices" sub={`${total} device(s) in NetBox${selected.size ? ` — ${selected.size} selected` : ''}`} />
            <div className="grid gap-3 p-5 md:grid-cols-5">
              <Field label="Search">
                <input className={inputCls} value={q} onChange={(e) => setQ(e.target.value)} placeholder="Name or IP" />
              </Field>
              <Field label="Site (slug)">
                <input className={inputCls} value={site} onChange={(e) => setSite(e.target.value)} placeholder="e.g. home" />
              </Field>
              <Field label="Role (slug)">
                <input className={inputCls} value={role} onChange={(e) => setRole(e.target.value)} placeholder="e.g. switch" />
              </Field>
              <Field label="Status">
                <input className={inputCls} value={deviceStatus} onChange={(e) => setDeviceStatus(e.target.value)} placeholder="e.g. active" />
              </Field>
              <Field label="Tag (slug)">
                <input className={inputCls} value={tag} onChange={(e) => setTag(e.target.value)} placeholder="e.g. core" />
              </Field>
            </div>
            <div className="flex flex-wrap gap-2 px-5 pb-5">
              <Button variant="secondary" onClick={applyFilters}>
                Apply filters
              </Button>
              <Button
                variant="secondary"
                onClick={() => {
                  setQ('')
                  setSite('')
                  setRole('')
                  setDeviceStatus('')
                  setTag('')
                  setSelected(new Set())
                  setScanResult(null)
                  loadDevices(0)
                }}
              >
                Clear filters
              </Button>
              <Button onClick={validateSelection} disabled={selected.size === 0 || validating}>
                {validating ? 'Checking…' : `Scan these (${selected.size})`}
              </Button>
            </div>
            {loading ? (
              <Skeleton className="mx-5 mb-5 h-40" />
            ) : devices.length === 0 ? (
              <EmptyState title="No devices found" sub="Check the filters, or that NetBox has devices with a primary IP." />
            ) : (
              <>
                <div className="overflow-x-auto px-5 pb-2">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-slate-500 dark:border-slate-800">
                        <th className="py-2 pr-2">
                          <input type="checkbox" checked={allSelected} onChange={toggleAll} aria-label="Select all on this page" />
                        </th>
                        <th className="py-2 pr-2">Name</th>
                        <th className="py-2 pr-2">Primary IP</th>
                        <th className="py-2 pr-2">Site</th>
                        <th className="py-2 pr-2">Role</th>
                        <th className="py-2 pr-2">Status</th>
                        <th className="py-2">Tags</th>
                      </tr>
                    </thead>
                    <tbody>
                      {devices.map((d) => (
                        <tr key={d.id} className="border-b border-slate-100 dark:border-slate-800">
                          <td className="py-2 pr-2">
                            <input type="checkbox" checked={selected.has(d.id)} onChange={() => toggle(d.id)} aria-label={`Select ${d.name}`} />
                          </td>
                          <td className="py-2 pr-2 font-medium">{d.name}</td>
                          <td className="py-2 pr-2">{d.primary_ip ?? '—'}</td>
                          <td className="py-2 pr-2">{d.site ?? '—'}</td>
                          <td className="py-2 pr-2">{d.role ?? '—'}</td>
                          <td className="py-2 pr-2">
                            {d.status ? <Badge color={statusColor(d.status)}>{d.status}</Badge> : '—'}
                          </td>
                          <td className="py-2">{d.tags.length ? d.tags.join(', ') : '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <div className="flex items-center justify-between px-5 pb-5 pt-2 text-sm">
                  <span>
                    Showing {offset + 1}–{offset + devices.length} of {total}
                  </span>
                  <span className="flex gap-2">
                    <Button variant="secondary" disabled={offset === 0} onClick={() => loadDevices(Math.max(0, offset - PAGE_SIZE))}>
                      Previous
                    </Button>
                    <Button variant="secondary" disabled={offset + devices.length >= total} onClick={() => loadDevices(offset + PAGE_SIZE)}>
                      Next
                    </Button>
                  </span>
                </div>
              </>
            )}
          </Card>

          {scanResult && (
            <Card className="mb-4 p-5">
              <CardHeader title="Scan targets" sub={`${scanResult.targets.length} accepted target(s), ${scanResult.rejected.length} rejected — validated against the same scope rules as typed targets.`} />
              <div className="p-5 text-sm">
                {scanResult.targets.length > 0 && (
                  <p className="mb-2">
                    <strong>Accepted:</strong> {scanResult.targets.join(', ')} ({scanResult.total_hosts} host(s))
                  </p>
                )}
                {scanResult.rejected.map((r) => (
                  <p key={r.input} className="mb-1 text-red-700 dark:text-red-300">
                    <strong>Rejected {r.input}:</strong> {r.reason}
                  </p>
                ))}
                {scanResult.errors.length > 0 && (
                  <p className="mb-2 text-red-700 dark:text-red-300">{scanResult.errors.join('; ')}</p>
                )}
                <div className="mt-4">
                  <Button onClick={startScan} disabled={!canStart || starting}>
                    {starting ? 'Starting…' : `Start scan (${scanResult.targets.length} target${scanResult.targets.length === 1 ? '' : 's'})`}
                  </Button>
                  {!canStart && scanResult.targets.length > 0 && (
                    <p className="mt-2 text-slate-500">
                      These targets cannot be scanned as they stand — see the errors above.
                    </p>
                  )}
                </div>
              </div>
            </Card>
          )}
        </>
      )}
    </div>
  )
}

/* ------------------------------------------------------------------ */
/* IPAM lookup tab (1.11.0)                                           */
/* ------------------------------------------------------------------ */

const LOOKUP_PAGE_SIZE = 50

const KIND_LABEL: Record<LookupResponse['kind'], string> = {
  ip: 'IP address',
  ip_mask: 'IP address (with mask)',
  prefix: 'Prefix',
  range: 'Range',
  name: 'Name',
}

function MosnicMatchLine({ match }: { match: MosnicMatch | null }) {
  if (!match) return <span className="text-slate-400">Not in MosNIC</span>
  return (
    <span>
      <Link to={`/inventory?search=${encodeURIComponent(match.ip)}`} className="font-medium text-teal-600 hover:underline">
        In MosNIC: {match.hostname ?? match.ip}
      </Link>
      {match.matched_by === 'hostname' && (
        <span className="text-slate-500 dark:text-slate-400">
          {' '}
          (matched by name{match.ip_mismatch ? ' — the IP differs' : ''})
        </span>
      )}
    </span>
  )
}

function ScanThisButton({
  ip, scanning, onScan,
}: {
  ip: string
  scanning: string | null
  onScan: (ip: string) => void
}) {
  return (
    <Button variant="secondary" disabled={scanning === ip} onClick={() => onScan(ip)}>
      {scanning === ip ? 'Starting…' : 'Scan this'}
    </Button>
  )
}

function IpCard({
  ip, scanning, onScan,
}: {
  ip: LookupIP
  scanning: string | null
  onScan: (ip: string) => void
}) {
  return (
    <div className="rounded border border-slate-200 p-4 dark:border-slate-700">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="font-mono text-base font-medium">{ip.address}</p>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {ip.status ? <Badge color={statusColor(ip.status)}>{ip.status}</Badge> : '—'}
            {ip.dns_name ? ` · DNS: ${ip.dns_name}` : ''}
            {ip.role ? ` · ${ip.role}` : ''}
            {ip.tenant ? ` · Tenant: ${ip.tenant}` : ''}
            {ip.vrf ? ` · VRF: ${ip.vrf}${ip.vrf_rd ? ` (${ip.vrf_rd})` : ''}` : ''}
          </p>
          {(ip.assigned_object_name || ip.assigned_device_name) && (
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Assigned to: {ip.assigned_device_name ? `${ip.assigned_device_name} — ` : ''}
              {ip.assigned_object_name ?? ''}
            </p>
          )}
          <p className="mt-1 text-sm">
            <MosnicMatchLine match={ip.mosnic_match} />
          </p>
        </div>
        <div className="flex gap-2">
          {ip.display_url && (
            <a href={ip.display_url} target="_blank" rel="noreferrer" className="text-sm text-teal-600 hover:underline">
              Open in NetBox
            </a>
          )}
          <ScanThisButton ip={ip.bare_ip} scanning={scanning} onScan={onScan} />
        </div>
      </div>
    </div>
  )
}

function PrefixCard({
  prefix, scanning, onScan, onLookup, extraAddresses, nextOffset, onLoadMore, loadingMore,
}: {
  prefix: LookupPrefix
  scanning: string | null
  onScan: (ip: string) => void
  onLookup: (query: string) => void
  extraAddresses: LookupIP[]
  nextOffset: number | null
  onLoadMore: (prefixId: number) => void
  loadingMore: boolean
}) {
  const addresses = [...(prefix.addresses?.items ?? []), ...extraAddresses]
  const shownCount = prefix.addresses?.count ?? addresses.length
  return (
    <div className="rounded border border-slate-200 p-4 dark:border-slate-700">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <p className="font-mono text-base font-medium">
            {prefix.prefix}
            {prefix.type === 'aggregate' ? ' (aggregate)' : ''}
          </p>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {prefix.status ? <Badge color={statusColor(prefix.status)}>{prefix.status}</Badge> : '—'}
            {prefix.scope ? ` · Scope: ${prefix.scope}` : ''}
            {prefix.rir ? ` · RIR: ${prefix.rir}` : ''}
            {prefix.vrf ? ` · VRF: ${prefix.vrf}${prefix.vrf_rd ? ` (${prefix.vrf_rd})` : ''}` : ''}
            {prefix.tenant ? ` · Tenant: ${prefix.tenant}` : ''}
            {prefix.role ? ` · ${prefix.role}` : ''}
            {prefix.is_pool ? ' · Pool' : ''}
          </p>
          <p className="mt-1 text-sm">
            Utilisation:{' '}
            {prefix.utilization === null || prefix.utilization === undefined ? (
              'unavailable'
            ) : (
              <>
                {prefix.utilization}%
                {prefix.utilization_source === 'netbox'
                  ? ' (from NetBox)'
                  : prefix.utilization_source === 'calculated'
                    ? ' (calculated by MosNIC — NetBox had none)'
                    : ''}
                {prefix.utilization_note ? ` — ${prefix.utilization_note}` : ''}
              </>
            )}
          </p>
          {prefix.coverage && (
            <p className="text-sm text-slate-500 dark:text-slate-400">
              MosNIC knows {prefix.coverage.known} of the {prefix.coverage.shown} addresses shown on this page.
            </p>
          )}
        </div>
        <div className="flex gap-2">
          {prefix.type !== 'aggregate' && (
            <Button variant="secondary" disabled={scanning === prefix.prefix} onClick={() => onScan(prefix.prefix)}>
              {scanning === prefix.prefix ? 'Starting…' : 'Scan this prefix'}
            </Button>
          )}
        </div>
      </div>

      {prefix.addresses && (
        <div className="mt-4">
          <p className="mb-2 text-sm font-medium">
            Addresses in this prefix ({shownCount})
          </p>
          {addresses.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">No addresses recorded in NetBox for this prefix.</p>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-left text-slate-500 dark:border-slate-800">
                      <th className="py-2 pr-2">Address</th>
                      <th className="py-2 pr-2">Status</th>
                      <th className="py-2 pr-2">DNS name</th>
                      <th className="py-2 pr-2">MosNIC</th>
                      <th className="py-2" />
                    </tr>
                  </thead>
                  <tbody>
                    {addresses.map((a) => (
                      <tr key={a.id} className="border-b border-slate-100 dark:border-slate-800">
                        <td className="py-2 pr-2 font-mono">{a.address}</td>
                        <td className="py-2 pr-2">{a.status ? <Badge color={statusColor(a.status)}>{a.status}</Badge> : '—'}</td>
                        <td className="py-2 pr-2">{a.dns_name ?? '—'}</td>
                        <td className="py-2 pr-2">
                          <MosnicMatchLine match={a.mosnic_match} />
                        </td>
                        <td className="py-2 text-right">
                          <ScanThisButton ip={a.bare_ip} scanning={scanning} onScan={onScan} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {nextOffset !== null && nextOffset !== undefined && (
                <div className="mt-2">
                  <Button variant="secondary" disabled={loadingMore} onClick={() => onLoadMore(prefix.id)}>
                    {loadingMore ? 'Loading…' : 'Load more addresses'}
                  </Button>
                </div>
              )}
            </>
          )}
        </div>
      )}

      {prefix.child_prefixes && prefix.child_prefixes.count > 0 && (
        <div className="mt-4">
          <p className="mb-1 text-sm font-medium">Child prefixes ({prefix.child_prefixes.count})</p>
          <ul className="text-sm">
            {prefix.child_prefixes.items.map((c) => (
              <li key={c.id}>
                <button type="button" className="font-mono text-teal-600 hover:underline" onClick={() => onLookup(c.prefix)}>
                  {c.prefix}
                </button>
                {c.status ? ` — ${c.status}` : ''}
              </li>
            ))}
          </ul>
        </div>
      )}

      {prefix.child_ranges && prefix.child_ranges.count > 0 && (
        <div className="mt-4">
          <p className="mb-1 text-sm font-medium">Ranges inside this prefix ({prefix.child_ranges.count})</p>
          <ul className="text-sm">
            {prefix.child_ranges.items.map((r) => (
              <li key={r.id} className="font-mono">
                {r.start_address} – {r.end_address}
                {r.size ? ` (${r.size} addresses)` : ''}
              </li>
            ))}
          </ul>
        </div>
      )}

      {prefix.free_ips !== undefined && (
        <div className="mt-4">
          <p className="mb-1 text-sm font-medium">Free IPs</p>
          {prefix.free_ips === null ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Unavailable — NetBox could not provide free addresses for this prefix.
            </p>
          ) : prefix.free_ips.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">None free.</p>
          ) : (
            <p className="font-mono text-sm">{prefix.free_ips.join(', ')}</p>
          )}
        </div>
      )}
    </div>
  )
}

function NetBoxLookup() {
  const { push } = useToast()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const [query, setQuery] = useState(params.get('q') ?? '')
  const [vrf, setVrf] = useState('')
  const [result, setResult] = useState<LookupResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [scanning, setScanning] = useState<string | null>(null)
  // Extra pages of a prefix's addresses, keyed by prefix id, plus
  // the next offset for each (from the lookup, then from each fetch).
  const [extraAddresses, setExtraAddresses] = useState<Record<number, LookupIP[]>>({})
  const [nextOffsets, setNextOffsets] = useState<Record<number, number | null>>({})
  const [loadingMore, setLoadingMore] = useState(false)
  // Client-side page for a range result's address table.
  const [rangePage, setRangePage] = useState(0)

  async function runLookup(value: string, vrfValue?: string) {
    const q = value.trim()
    if (!q) return
    setLoading(true)
    setError('')
    setResult(null)
    setExtraAddresses({})
    setNextOffsets({})
    setRangePage(0)
    setParams({ tab: 'lookup', q }, { replace: true })
    try {
      const r = await api.post<LookupResponse>('/netbox/lookup', {
        query: q,
        vrf: (vrfValue ?? vrf).trim() || undefined,
      })
      setResult(r)
      // Seed the per-prefix "load more" offsets from the lookup.
      const offsets: Record<number, number | null> = {}
      for (const item of r.results) {
        if ((item as LookupPrefix).addresses) {
          const p = item as LookupPrefix
          offsets[p.id] = p.addresses?.next_offset ?? null
        }
      }
      setNextOffsets(offsets)
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setLoading(false)
    }
  }

  // A shared link (?tab=lookup&q=...) runs the lookup on arrival.
  useEffect(() => {
    const q = params.get('q')
    if (q) {
      setQuery(q)
      void runLookup(q)
    }
    // Only on mount — the user drives later lookups by hand.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function scanIp(ip: string) {
    setScanning(ip)
    setError('')
    try {
      const scan = await api.post<Scan>('/scans', { targets: [ip] })
      push('success', `Scan started for ${ip}`)
      navigate(`/scans/${scan.id}`)
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setScanning(null)
    }
  }

  async function loadMorePrefix(prefixId: number) {
    const offset = nextOffsets[prefixId]
    if (offset === null || offset === undefined) return
    setLoadingMore(true)
    try {
      const r = await api.get<{ addresses: LookupIP[]; count: number; next_offset: number | null }>(
        `/netbox/prefix/${prefixId}/addresses?limit=${LOOKUP_PAGE_SIZE}&offset=${offset}`,
      )
      setExtraAddresses((prev) => ({ ...prev, [prefixId]: [...(prev[prefixId] ?? []), ...r.addresses] }))
      setNextOffsets((prev) => ({ ...prev, [prefixId]: r.next_offset }))
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setLoadingMore(false)
    }
  }

  const rangeResult = result?.kind === 'range' ? (result.results[0] as LookupRangeResult) : null
  const rangeItems = rangeResult?.addresses.items ?? []
  const rangePages = Math.max(1, Math.ceil(rangeItems.length / LOOKUP_PAGE_SIZE))
  const rangeShown = rangeItems.slice(rangePage * LOOKUP_PAGE_SIZE, (rangePage + 1) * LOOKUP_PAGE_SIZE)

  return (
    <Card className="mb-4 p-5">
      <CardHeader
        title="IPAM lookup"
        sub="Ask NetBox about one thing — an IP, a CIDR, a range, or a name. NetBox is the source of truth: every lookup hits it live, nothing is cached, and lookups never change anything in NetBox."
      />
      <form
        className="flex flex-wrap items-end gap-3 p-5"
        onSubmit={(e) => {
          e.preventDefault()
          void runLookup(query)
        }}
      >
        <Field label="Look up" hint="Examples: 192.168.1.18 · 192.168.1.0/24 · 192.168.1.50-192.168.1.120 · ha-server">
          <input
            className={inputCls}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="IP, CIDR, range or name"
            aria-label="Look up an IP, CIDR, range or name"
          />
        </Field>
        <Field label="VRF (optional)" hint="Route distinguisher, e.g. 65000:1 — only used when the same address exists in several VRFs.">
          <input className={inputCls} value={vrf} onChange={(e) => setVrf(e.target.value)} placeholder="e.g. 65000:1" />
        </Field>
        <Button type="submit" disabled={loading || !query.trim()}>
          {loading ? 'Looking up…' : 'Look up'}
        </Button>
      </form>

      {error && (
        <div className="px-5 pb-5">
          <ErrorBox message={error} />
        </div>
      )}

      {loading ? (
        <Skeleton className="mx-5 mb-5 h-40" />
      ) : result ? (
        <div className="px-5 pb-5">
          <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
            {KIND_LABEL[result.kind]} for “{result.query}” — {result.total} result{result.total === 1 ? '' : 's'}
            {result.netbox_ms ? ` · NetBox answered in ${result.netbox_ms} ms` : ''}
          </p>
          {result.note && <p className="mb-3 text-sm">{result.note}</p>}

          {(result.kind === 'ip' || result.kind === 'ip_mask') && (
            <div className="space-y-3">
              {(result.results as LookupIP[]).map((ip) => (
                <IpCard key={ip.id} ip={ip} scanning={scanning} onScan={scanIp} />
              ))}
              {result.results.length === 0 && (
                <p className="text-sm text-slate-500 dark:text-slate-400">NetBox has no record of this address.</p>
              )}
              {result.containing_prefix && (
                <div>
                  <p className="mb-2 text-sm font-medium">Containing prefix</p>
                  <PrefixCard
                    prefix={result.containing_prefix}
                    scanning={scanning}
                    onScan={scanIp}
                    onLookup={(q) => {
                      setQuery(q)
                      void runLookup(q)
                    }}
                    extraAddresses={extraAddresses[result.containing_prefix.id] ?? []}
                    nextOffset={nextOffsets[result.containing_prefix.id] ?? null}
                    onLoadMore={loadMorePrefix}
                    loadingMore={loadingMore}
                  />
                </div>
              )}
            </div>
          )}

          {result.kind === 'prefix' && (
            <div className="space-y-3">
              {(result.results as LookupPrefix[]).map((p) => (
                <PrefixCard
                  key={p.id}
                  prefix={p}
                  scanning={scanning}
                  onScan={scanIp}
                  onLookup={(q) => {
                    setQuery(q)
                    void runLookup(q)
                  }}
                  extraAddresses={extraAddresses[p.id] ?? []}
                  nextOffset={nextOffsets[p.id] ?? null}
                  onLoadMore={loadMorePrefix}
                  loadingMore={loadingMore}
                />
              ))}
              {result.results.length === 0 && (
                <p className="text-sm text-slate-500 dark:text-slate-400">NetBox has no prefix for this network.</p>
              )}
            </div>
          )}

          {result.kind === 'range' && rangeResult && (
            <div className="space-y-4">
              {rangeResult.stored_ranges.length > 0 && (
                <div>
                  <p className="mb-1 text-sm font-medium">Stored ranges in NetBox</p>
                  <ul className="text-sm">
                    {rangeResult.stored_ranges.map((r) => (
                      <li key={r.id} className="font-mono">
                        {r.start_address} – {r.end_address}
                        {r.size ? ` (${r.size} addresses)` : ''}
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {rangeResult.prefixes.length > 0 && (
                <div>
                  <p className="mb-1 text-sm font-medium">Prefixes this range sits in</p>
                  <ul className="text-sm">
                    {rangeResult.prefixes.map((p) => (
                      <li key={p.id}>
                        <button type="button" className="font-mono text-teal-600 hover:underline" onClick={() => {
                          setQuery(p.prefix)
                          void runLookup(p.prefix)
                        }}>
                          {p.prefix}
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
              {rangeResult.summary_only ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  {rangeResult.too_broad
                    ? `This range spans more than 3 prefixes (${rangeResult.range_size.toLocaleString()} addresses) — narrow it, or look the prefixes up one at a time.`
                    : `Too many addresses in this range (${rangeResult.range_size.toLocaleString()}) to list — narrow the range, or open one of the prefixes above to page through its addresses.`}
                </p>
              ) : rangeItems.length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">No addresses recorded in NetBox inside this range.</p>
              ) : (
                <div>
                  <p className="mb-2 text-sm font-medium">
                    Addresses in this range ({rangeItems.length})
                  </p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-left text-slate-500 dark:border-slate-800">
                          <th className="py-2 pr-2">Address</th>
                          <th className="py-2 pr-2">Status</th>
                          <th className="py-2 pr-2">DNS name</th>
                          <th className="py-2 pr-2">MosNIC</th>
                          <th className="py-2" />
                        </tr>
                      </thead>
                      <tbody>
                        {rangeShown.map((a) => (
                          <tr key={a.id} className="border-b border-slate-100 dark:border-slate-800">
                            <td className="py-2 pr-2 font-mono">{a.address}</td>
                            <td className="py-2 pr-2">{a.status ? <Badge color={statusColor(a.status)}>{a.status}</Badge> : '—'}</td>
                            <td className="py-2 pr-2">{a.dns_name ?? '—'}</td>
                            <td className="py-2 pr-2">
                              <MosnicMatchLine match={a.mosnic_match} />
                            </td>
                            <td className="py-2 text-right">
                              <ScanThisButton ip={a.bare_ip} scanning={scanning} onScan={scanIp} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {rangePages > 1 && (
                    <div className="mt-2 flex items-center justify-between text-sm">
                      <span>
                        Showing {rangePage * LOOKUP_PAGE_SIZE + 1}–{Math.min(rangeItems.length, (rangePage + 1) * LOOKUP_PAGE_SIZE)} of {rangeItems.length}
                      </span>
                      <span className="flex gap-2">
                        <Button variant="secondary" disabled={rangePage === 0} onClick={() => setRangePage(rangePage - 1)}>
                          Previous
                        </Button>
                        <Button variant="secondary" disabled={rangePage >= rangePages - 1} onClick={() => setRangePage(rangePage + 1)}>
                          Next
                        </Button>
                      </span>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {result.kind === 'name' && (
            <div>
              {(result.results as LookupNameRow[]).length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">No NetBox record matches this name.</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-slate-500 dark:border-slate-800">
                        <th className="py-2 pr-2">Type</th>
                        <th className="py-2 pr-2">Name</th>
                        <th className="py-2 pr-2">Address</th>
                        <th className="py-2 pr-2">Status</th>
                        <th className="py-2 pr-2">Site / Cluster</th>
                        <th className="py-2 pr-2">MosNIC</th>
                        <th className="py-2" />
                      </tr>
                    </thead>
                    <tbody>
                      {(result.results as LookupNameRow[]).map((row) => (
                        <tr key={`${row.kind}-${row.id}`} className="border-b border-slate-100 dark:border-slate-800">
                          <td className="py-2 pr-2">
                            <Badge>{row.kind === 'ip_address' ? 'IP' : row.kind === 'device' ? 'Device' : 'VM'}</Badge>
                          </td>
                          <td className="py-2 pr-2 font-medium">{row.name}</td>
                          <td className="py-2 pr-2 font-mono">{row.address ?? '—'}</td>
                          <td className="py-2 pr-2">{row.status ? <Badge color={statusColor(row.status)}>{row.status}</Badge> : '—'}</td>
                          <td className="py-2 pr-2">{row.site ?? row.cluster ?? '—'}</td>
                          <td className="py-2 pr-2">
                            <MosnicMatchLine match={row.mosnic_match} />
                          </td>
                          <td className="py-2 text-right">
                            {row.address ? (
                              <ScanThisButton ip={row.address.split('/')[0]} scanning={scanning} onScan={scanIp} />
                            ) : null}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        !loading && (
          <p className="px-5 pb-5 text-sm text-slate-500 dark:text-slate-400">
            Type an IP address, a CIDR, a range (start–end), or a name above. Lookups are read-only — nothing in NetBox
            changes — and nothing is stored in MosNIC: every lookup asks NetBox live.
          </p>
        )
      )}
    </Card>
  )
}

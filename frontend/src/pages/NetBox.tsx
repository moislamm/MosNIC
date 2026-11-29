import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, getErrorMessage } from '../api/client'
import type { Scan } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, inputCls, statusColor, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'

/** NetBox browser (read-only): lists devices from the user's own NetBox
 *  instance and turns a selection into scan targets. The NetBox API
 *  token is stored server-side and never shown here beyond "saved";
 *  the backend only ever sends it to NetBox. "Scan these" resolves the
 *  selected devices' primary IPs and runs them through the SAME scope
 *  validation as typed targets — a target that fails validation is
 *  never scanned. (Public targets need no confirmation any more —
 *  the public checks were removed 2026-11-29.)
 *
 *  Per-user NetBox (Alembic 0025): the URL + token on this page are
 *  the CALLER's own connection (My settings). A user who never sets
 *  their own uses the shared system connection a superadmin set in
 *  System settings instead — the status line says which one. */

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
}

interface ScanTargetsResult {
  targets: string[]
  rejected: { input: string; reason: string }[]
  requires_public_confirmation: boolean
  total_hosts: number
  errors: string[]
  allowed: boolean
}

const PAGE_SIZE = 50
const MASKED = '********'

export default function NetBox() {
  const { push } = useToast()
  const navigate = useNavigate()
  const [status, setStatus] = useState<NetBoxStatus | null>(null)
  const [devices, setDevices] = useState<NetBoxDevice[]>([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [testResult, setTestResult] = useState('')
  const [testing, setTesting] = useState(false)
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
  // Connection settings (token shown only as "saved" — never its value)
  const [netboxUrl, setNetboxUrl] = useState('')
  const [netboxToken, setNetboxToken] = useState('')
  const [tokenSaved, setTokenSaved] = useState(false)
  const [saving, setSaving] = useState(false)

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
    // Load the CALLER's own stored URL / masked token for the
    // settings form (My settings — every user has their own; the
    // shared system connection is not shown here as an editable
    // value, only as the status line below).
    api
      .get<Record<string, string>>('/my-settings')
      .then((s) => {
        setNetboxUrl(s.netbox_url ?? '')
        if (s.netbox_token) {
          setNetboxToken(MASKED)
          setTokenSaved(true)
        }
      })
      .catch(() => undefined)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  function applyFilters() {
    setSelected(new Set())
    setScanResult(null)
    loadDevices(0)
  }

  async function saveSettings() {
    setSaving(true)
    setError('')
    try {
      // Saved to the CALLER's own settings (My settings), not the
      // shared system settings — each user connects their own NetBox.
      const body: Record<string, string> = { netbox_url: netboxUrl.trim() }
      // Sending the mask (or leaving the field untouched) keeps the
      // stored token; only a new value replaces it.
      if (netboxToken && netboxToken !== MASKED) body.netbox_token = netboxToken
      const saved = await api.put<Record<string, string>>('/my-settings', body)
      setNetboxUrl(saved.netbox_url ?? netboxUrl)
      if (saved.netbox_token) {
        setNetboxToken(MASKED)
        setTokenSaved(true)
      }
      push('success', 'NetBox settings saved')
      const s = await loadStatus()
      if (s.configured) loadDevices(0)
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setSaving(false)
    }
  }

  async function testConnection() {
    setTesting(true)
    setTestResult('')
    try {
      const r = await api.post<{ ok: boolean; detail?: string; sections?: string[] }>('/netbox/test', {})
      if (r.ok) {
        setTestResult(`Connected to NetBox — API sections: ${(r.sections ?? []).join(', ') || 'none listed'}.`)
        push('success', 'NetBox connection works')
      } else {
        setTestResult(r.detail ?? 'NetBox connection failed.')
      }
    } catch (e) {
      setTestResult(getErrorMessage(e))
    } finally {
      setTesting(false)
    }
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
        sub="Browse your NetBox device inventory (read-only) and scan the devices you pick — the same scope rules as typed targets apply."
      />
      {error && <ErrorBox message={error} />}

      <Card className="mb-4 p-5">
        <CardHeader
          title="Connection"
          sub={
            status?.source === 'mine'
              ? 'Your own NetBox instance (set below). The API token is stored server-side and never shown here.'
              : status?.source === 'system_default'
                ? 'Using the shared system NetBox connection. Set your own URL and token below to use a different instance instead — other users are not affected.'
                : 'Your own NetBox instance. The API token is stored server-side and never shown here.'
          }
        />
        <div className="grid gap-4 p-5 md:grid-cols-2">
          <Field label="NetBox URL" hint="Base URL of your NetBox, e.g. http://netbox.example.com:8000">
            <input className={inputCls} value={netboxUrl} onChange={(e) => setNetboxUrl(e.target.value)} placeholder="http://netbox.example.com:8000" />
          </Field>
          <Field
            label="API token"
            hint={
              tokenSaved
                ? 'A token is saved (shown as ********). Leave it as-is to keep it, or paste a new one to replace it. The token needs read access to devices.'
                : 'Create one in NetBox: Admin → API Tokens, with read access to devices.'
            }
          >
            <input
              className={inputCls}
              type="password"
              value={netboxToken}
              onChange={(e) => {
                setNetboxToken(e.target.value)
                setTokenSaved(false)
              }}
              placeholder="NetBox API token"
              autoComplete="off"
            />
          </Field>
        </div>
        <div className="flex flex-wrap gap-2 px-5 pb-5">
          <Button onClick={saveSettings} disabled={saving}>
            {saving ? 'Saving…' : 'Save settings'}
          </Button>
          <Button variant="secondary" onClick={testConnection} disabled={testing || !status?.configured}>
            {testing ? 'Testing…' : 'Test connection'}
          </Button>
          {testResult && <p className="w-full text-sm text-slate-600 dark:text-slate-300">{testResult}</p>}
        </div>
      </Card>

      {status && !status.configured ? (
        <Card className="p-5">
          <EmptyState
            title="NetBox is not configured"
            sub="Enter the NetBox URL above and an API token with read access to devices, then save. NetBox itself is not running right now — start its stack first (~/Downloads/netbox-custom) or the connection test will fail."
          />
        </Card>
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

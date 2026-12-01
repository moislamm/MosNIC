import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, asArray, getErrorMessage } from '../api/client'
import type { AssetClass, Device, DeviceHistoryEvent, DeviceNeighbour, DevicePort, DevicePosture, Finding, FindingsSummary } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, formatDateTime, inputCls, statusColor, useToast } from '../components/ui'
import { FindingsSummaryCards, FindingsTable, SeverityBadge, worstSeverity } from '../components/Findings'
import { PostureBreakdown, PostureHistoryChart, SCORE_COLORS, SCORE_LABELS, ScoreExplainer } from '../components/Posture'
import { PageHeader } from '../components/Layout'
import { IntelButton } from '../components/IntelLookup'
import { usePermissions } from '../context/AuthContext'

export default function HostDetail() {
  const { id } = useParams<{ id: string }>()
  const [device, setDevice] = useState<Device | null>(null)
  const [ports, setPorts] = useState<DevicePort[]>([])
  const [history, setHistory] = useState<DeviceHistoryEvent[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [findingsSummary, setFindingsSummary] = useState<FindingsSummary | null>(null)
  // WS-B posture: never blocks the page (a failure leaves the card hidden).
  const [posture, setPosture] = useState<DevicePosture | null>(null)
  // A9 seed discovery: neighbours never block the page either (a
  // device with no seed-discovery scan simply has none).
  const [neighbours, setNeighbours] = useState<DeviceNeighbour[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  // A10: asset classification — class select options, edit state.
  const { hasPermission } = usePermissions()
  const canEdit = hasPermission('inventory.edit')
  const { push } = useToast()
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [editClass, setEditClass] = useState('')
  const [editTags, setEditTags] = useState('')
  const [savingClass, setSavingClass] = useState(false)

  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
  }, [])

  useEffect(() => {
    if (!device) return
    setEditClass(device.asset_class || '')
    setEditTags((device.tags || []).join(', '))
  }, [device?.id]) // eslint-disable-line react-hooks/exhaustive-deps

  async function saveClassification() {
    if (!device) return
    setSavingClass(true)
    try {
      const updated = await api.patch<Device>(`/devices/${device.id}`, {
        tags: editTags.split(',').map((t) => t.trim()).filter(Boolean),
        ...(editClass
          ? { asset_class: editClass }
          : device.asset_class
            ? { clear_asset_class: true }
            : {}),
      })
      setDevice(updated)
      push('success', 'Classification updated')
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setSavingClass(false)
    }
  }

  async function acceptSuggestion() {
    if (!device || !device.suggested_asset_class) return
    setSavingClass(true)
    try {
      const updated = await api.patch<Device>(`/devices/${device.id}`, { asset_class: device.suggested_asset_class })
      setDevice(updated)
      push('success', `Class set to ${device.suggested_asset_class}`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setSavingClass(false)
    }
  }

  useEffect(() => {
    if (!id) return
    Promise.all([
      api.get<Device>(`/devices/${id}`),
      api.get(`/devices/${id}/ports`).catch(() => [] as DevicePort[]),
      api.get(`/devices/${id}/history`).catch(() => [] as DeviceHistoryEvent[]),
      // Findings never block the page: a device with no vulnerability
      // scans simply has none.
      api.get(`/devices/${id}/findings`).catch(() => [] as Finding[]),
      api.get<FindingsSummary>(`/findings/summary?device_id=${id}`).catch(() => null),
      api.get<DevicePosture>(`/devices/${id}/posture`).catch(() => null),
      api.get(`/devices/${id}/neighbours`).catch(() => [] as DeviceNeighbour[]),
    ])
      .then(([d, p, h, f, s, po, nb]) => {
        setDevice(d)
        setPorts(asArray<DevicePort>(p))
        setHistory(asArray<DeviceHistoryEvent>(h))
        setFindings(asArray<Finding>(f))
        setFindingsSummary(s)
        setPosture(po)
        setNeighbours(asArray<DeviceNeighbour>(nb))
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [id])

  if (loading) {
    return (
      <div>
        <PageHeader title="Host" sub="Loading…" />
        <Skeleton className="h-64" />
      </div>
    )
  }
  if (error || !device) return <ErrorBox message={error || 'Device not found'} onRetry={() => window.location.reload()} />

  const tcp = ports.filter((p) => p.protocol.toLowerCase() === 'tcp')
  const udp = ports.filter((p) => p.protocol.toLowerCase() === 'udp')
  const worst = worstSeverity(findingsSummary)

  function PortTable({ title, rows }: { title: string; rows: DevicePort[] }) {
    return (
      <Card>
        <CardHeader title={title} sub={`${rows.length} port(s)`} />
        {rows.length ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  <th className="px-4 py-3">Port</th>
                  <th className="px-4 py-3">State</th>
                  <th className="px-4 py-3">Service</th>
                  <th className="px-4 py-3">Product / Version</th>
                  <th className="px-4 py-3">Banner</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((p, i) => (
                  <tr key={p.id ? String(p.id) : i} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                    <td className="px-4 py-3 font-mono font-medium">{p.port}/{p.protocol}</td>
                    <td className="px-4 py-3"><Badge color={statusColor(p.state)}>{p.state}</Badge></td>
                    <td className="px-4 py-3">{p.service_name || '—'}</td>
                    <td className="px-4 py-3">{[p.service_product, p.service_version].filter(Boolean).join(' ') || '—'}</td>
                    <td className="max-w-xs truncate px-4 py-3 font-mono text-xs text-slate-500" title={p.banner || undefined}>{p.banner || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title="No ports recorded" sub={`No ${title.toLowerCase()} found for this host.`} />
        )}
      </Card>
    )
  }

  return (
    <div>
      <PageHeader
        title={device.hostname || device.ip}
        sub={`${device.ip} · ${device.os_name || 'Unknown OS'}`}
        actions={
          <span className="flex items-center gap-2">
            {findingsSummary ? (
              worst ? (
                <span title="Worst vulnerability severity found on this host">
                  <SeverityBadge severity={worst} />
                </span>
              ) : (
                <Badge color="green">No findings</Badge>
              )
            ) : null}
            <Badge color={statusColor(device.status)}>{device.status}</Badge>
          </span>
        }
      />
      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">IP Address</p>
          <p className="mt-1 font-mono font-medium">{device.ip}</p>
          <div className="mt-2 flex flex-wrap gap-1">
            <IntelButton target={device.ip} kind="ip" />
            {device.hostname && <IntelButton target={device.hostname} kind="domain" />}
          </div>
          <p className="mt-2 text-xs text-slate-500">MAC: {device.mac_address || '—'}</p>
          {device.mac_vendor && <p className="mt-1 text-xs text-slate-500">Vendor: {device.mac_vendor}</p>}
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Operating System</p>
          <p className="mt-1 font-medium">{device.os_name || 'Unknown'}</p>
          {device.os_confidence !== undefined && device.os_confidence !== null && (
            <p className="mt-2 text-xs text-slate-500">OS confidence: {device.os_confidence}%</p>
          )}
          {device.mac_vendor && <p className="mt-1 text-xs text-slate-500">Vendor: {device.mac_vendor}</p>}
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Open Ports</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">{device.open_ports ?? ports.filter((p) => p.state.toLowerCase() === 'open').length}</p>
          <p className="mt-2 text-xs text-slate-500">{tcp.length} TCP · {udp.length} UDP</p>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">First / Last Seen</p>
          <p className="mt-1 text-sm">{formatDateTime(device.first_seen)}</p>
          <p className="mt-2 text-xs text-slate-500">Last: {formatDateTime(device.last_seen)}</p>
        </Card>
      </div>

      {/* A10: asset classification + tags. The class is set by hand
       *  here (source 'manual') or suggested by the auto-classifier
       *  on scan ingest; a manual class is never overridden by later
       *  scans. */}
      <Card className="mt-4 p-5">
        <p className="text-sm font-medium">Classification</p>
        <div className="mt-3 grid gap-4 md:grid-cols-2">
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Asset class</p>
            <p className="mt-1 font-medium">
              {device.asset_class || 'Unclassified'}
              {device.classification_source === 'auto' && <span className="ml-2"><Badge color="slate">auto</Badge></span>}
              {device.classification_source === 'manual' && <span className="ml-2"><Badge color="teal">manual</Badge></span>}
            </p>
            {device.classification_confidence != null && device.classification_source === 'auto' && (
              <p className="mt-1 text-xs text-slate-500">Confidence: {Math.round(device.classification_confidence * 100)}%</p>
            )}
            {device.classified_at && (
              <p className="mt-1 text-xs text-slate-500">Classified: {formatDateTime(device.classified_at)}</p>
            )}
            {!device.asset_class && device.suggested_asset_class && (
              <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
                Suggested by the last scan: <strong>{device.suggested_asset_class}</strong>
                {device.suggested_confidence != null ? ` (${Math.round(device.suggested_confidence * 100)}% confident)` : ''}
                {canEdit && (
                  <span className="ml-2">
                    <Button variant="secondary" onClick={acceptSuggestion} disabled={savingClass}>Accept suggestion</Button>
                  </span>
                )}
              </p>
            )}
          </div>
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">Tags</p>
            <p className="mt-1 flex flex-wrap gap-1">
              {(device.tags || []).length ? device.tags!.map((t) => <Badge key={t} color="teal">{t}</Badge>) : <span className="text-sm text-slate-500">No tags</span>}
            </p>
          </div>
        </div>
        {canEdit && (
          <div className="mt-4 grid gap-3 md:grid-cols-[1fr_1fr_auto] md:items-end">
            <Field label="Change class" htmlFor="host-class">
              <select id="host-class" className={inputCls} value={editClass} onChange={(e) => setEditClass(e.target.value)}>
                <option value="">Unclassified</option>
                {assetClasses.map((c) => (
                  <option key={c.id} value={c.name}>{c.name}</option>
                ))}
              </select>
            </Field>
            <Field label="Tags" htmlFor="host-tags" hint="Comma-separated">
              <input id="host-tags" className={inputCls} value={editTags} onChange={(e) => setEditTags(e.target.value)} placeholder="e.g. dmz, critical" />
            </Field>
            <Button onClick={saveClassification} disabled={savingClass}>{savingClass ? 'Saving…' : 'Save'}</Button>
          </div>
        )}
      </Card>

      {posture && (
        <Card className="mt-4 p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-64 flex-1">
              <p className="text-sm font-medium text-slate-500 dark:text-slate-400">Security posture score</p>
              <p className="mt-1 flex items-baseline gap-2">
                <span className="text-4xl font-bold tabular-nums" style={{ color: SCORE_COLORS[posture.band] }}>
                  {posture.score}
                </span>
                <span className="text-lg text-slate-500">/ 100 · {SCORE_LABELS[posture.band]}</span>
              </p>
              <div className="mt-3">
                <PostureBreakdown breakdown={posture.breakdown} />
              </div>
              <div className="mt-3">
                <ScoreExplainer />
              </div>
            </div>
            <div className="w-full max-w-md flex-1">
              <p className="mb-1 text-xs font-medium text-slate-500 dark:text-slate-400">Score history (recorded when scans complete)</p>
              <PostureHistoryChart history={posture.history} />
            </div>
          </div>
        </Card>
      )}

      {device.notes && (
        <Card className="mt-4 p-5">
          <p className="text-sm font-medium">Notes</p>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{device.notes}</p>
          {(device.tags || []).length > 0 && (
            <p className="mt-2 flex gap-1">{device.tags!.map((t) => <Badge key={t} color="teal">{t}</Badge>)}</p>
          )}
        </Card>
      )}

      {(device.snmp_sysdescr || device.snmp_sysname || device.wmi_os_name || neighbours.length > 0) && (
        <Card className="mt-4 p-5">
          <p className="text-sm font-medium">Seed discovery</p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            What this device told the scanner about itself (SNMP / WMI) and which neighbours it advertises (CDP / LLDP, read over SNMP).
          </p>
          <dl className="mt-3 grid gap-2 text-sm sm:grid-cols-2">
            {device.snmp_sysdescr && (
              <div><dt className="text-slate-500">SNMP description</dt><dd className="break-words">{device.snmp_sysdescr}</dd></div>
            )}
            {device.snmp_sysname && (
              <div><dt className="text-slate-500">SNMP name</dt><dd>{device.snmp_sysname}</dd></div>
            )}
            {device.snmp_sysobjectid && (
              <div><dt className="text-slate-500">SNMP type (OID)</dt><dd className="font-mono text-xs">{device.snmp_sysobjectid}</dd></div>
            )}
            {device.wmi_os_name && (
              <div><dt className="text-slate-500">Windows (WMI)</dt><dd>{device.wmi_os_name}</dd></div>
            )}
            {device.wmi_hostname && (
              <div><dt className="text-slate-500">Windows hostname (WMI)</dt><dd>{device.wmi_hostname}</dd></div>
            )}
          </dl>
          {neighbours.length > 0 && (
            <div className="mt-4">
              <p className="text-sm font-medium">Neighbours ({neighbours.length})</p>
              <ul className="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
                {neighbours.map((n, i) => (
                  <li key={n.id ? String(n.id) : i} className="flex items-start justify-between gap-3 py-2 text-sm">
                    <div>
                      <p className="font-medium">
                        {n.neighbour_device_id ? (
                          <Link to={`/devices/${n.neighbour_device_id}`} className="text-teal-600 hover:underline">
                            {n.neighbour_name || n.neighbour_ip || 'Unknown neighbour'}
                          </Link>
                        ) : (
                          n.neighbour_name || n.neighbour_ip || 'Unknown neighbour'
                        )}
                        <span className="ml-2"><Badge color="slate">{n.protocol.toUpperCase()}</Badge></span>
                      </p>
                      <p className="text-xs text-slate-500">
                        {n.neighbour_ip ? `${n.neighbour_ip}` : 'no IP advertised'}
                        {n.neighbour_port ? ` · neighbour port ${n.neighbour_port}` : ''}
                        {n.local_port ? ` · local port ${n.local_port}` : ''}
                      </p>
                    </div>
                    <span className="shrink-0 text-xs text-slate-500">{formatDateTime(n.discovered_at)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      )}

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <PortTable title="TCP Ports" rows={tcp} />
        <PortTable title="UDP Ports" rows={udp} />
      </div>

      <Card className="mt-4">
        <CardHeader
          title="Vulnerability findings"
          sub={
            findingsSummary
              ? `${findingsSummary.total} finding${findingsSummary.total === 1 ? '' : 's'} for this host`
              : 'Nuclei vulnerability findings for this host'
          }
          actions={
            <Link to={`/vulnerabilities?device_id=${id}`} className="text-sm font-medium text-teal-600 hover:underline">
              View all in Vulnerabilities
            </Link>
          }
        />
        {findingsSummary && findingsSummary.total > 0 && (
          <div className="border-b border-slate-200 p-5 dark:border-slate-800">
            <FindingsSummaryCards summary={findingsSummary} extraParams={{ device_id: String(id) }} />
          </div>
        )}
        {findings.length ? (
          <FindingsTable findings={findings} />
        ) : (
          <EmptyState
            title="No vulnerability findings"
            sub="No vulnerabilities have been found on this host. Run a scan with “Include vulnerability scan (Nuclei)” enabled to check it."
          />
        )}
      </Card>

      <Card className="mt-4">
        <CardHeader title="History" sub="Port changes and scan events for this host" />
        {history.length ? (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {history.map((h, i) => (
              <li key={h.id ? String(h.id) : i} className="flex items-start justify-between gap-3 px-5 py-3 text-sm">
                <div>
                  <p className="font-medium">{h.event_type}{h.port ? ` — port ${h.port}${h.protocol ? `/${h.protocol}` : ''}` : ''}</p>
                  <p className="text-slate-500 dark:text-slate-400">{h.description}</p>
                  {h.old_value || h.new_value ? (
                    <p className="text-xs text-slate-500">{h.old_value || '—'} → {h.new_value || '—'}</p>
                  ) : null}
                </div>
                <span className="shrink-0 text-xs text-slate-500">{formatDateTime(h.created_at)}</span>
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState title="No history yet" sub="Changes detected by future scans will appear here." />
        )}
      </Card>
    </div>
  )
}

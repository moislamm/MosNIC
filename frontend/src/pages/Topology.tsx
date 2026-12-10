/** Topology — force-directed network map (A4 rebuild, 2026-11-28;
 *  Deep Discovery 1.27.0: L2 / L3 / Combined views, expand in place
 *  (Rev. 4), layout switcher, icon sets, honest edges).
 *
 * Views call GET /topology?view=l2|l3|combined (default combined).
 * Edges are HONEST — confirmed (solid, CDP/LLDP or FDB), inferred
 * (dashed, same subnet + ARP only), observed (dotted, flow only).
 * Nothing is silently upgraded: a flow never confirms a link and
 * never creates a device.
 *
 * Expand in place: double-click a node, or the Expand button on the
 * selected node's panel, opens it out inside the graph (firewall →
 * zones/interfaces/VPN, switch → ports + devices, router →
 * interfaces/routes/subnets, AP → clients, subnet → devices,
 * endpoint → "endpoint — nothing further"). Children come from
 * GET /api/v1/topology/{node_id}/children, lazily. Single click is
 * unchanged (selects the node; the panel links to host detail).
 * Expanded state is session-only in-memory and resets on reload.
 * The 200-node cap still applies: expanding past it adds only the
 * requested branch, with a plain notice.
 */
import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, buildQuery, getErrorMessage } from '../api/client'
import type { AssetClass, DeviceType, TagInfo, TopologyEdge, TopologyNode, TopologyResponse } from '../api/types'
import { DEVICE_TYPE_LABELS } from '../api/types'
import { Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton, formatDateTime } from '../components/ui'
// Leaflet is heavy and only the Map view needs it — load it on demand.
const TopologyMap = lazy(() => import('../components/TopologyMap'))
import {
  formatMapBytes,
  getTopologyMap,
  saveTopologyMapDefaults,
  type MapRangePreset,
  type TopologyMapParams,
  type TopologyMapResponse,
} from '../api/topologyMap'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePoll } from '../components/usePoll'
import { SCORE_COLORS, SCORE_LABELS, ScoreBadge, scoreBand } from '../components/Posture'
import ForceGraph, { NodeIcon, type GraphLayout, type GraphEdge, type GraphNode, type LinkHonesty } from '../components/ForceGraph'
import DateRangePicker from '../components/DateRangePicker'
import type { ForceGraphHandle } from '../components/ForceGraph'
import { getTopologyChildren, type TopologyChildEdge, type TopologyChildNode } from '../api/discovery'
import { storedIconSet, type IconSetId } from '../theme'
import {
  TOPOLOGY_DISPLAY_DEFAULTS, applyTopologyPreset, parseTopologyDisplayOptions,
  topologyBadges, topologyDimensionValue, topologyEncoding, topologyLabel,
  topologyLegend, topologyNodeMatches, topologySublabel,
  type TopologyBadge, type TopologyDimension, type TopologyDisplayOptions,
  type TopologyGroupDimension, type TopologyLabelField,
  type TopologySublabelField,
} from '../lib/topologyDisplay'

const POLL_MS = 30000
const NODE_CAP = 200

type TopologyView = 'l2' | 'l3' | 'combined' | 'map'

function nodeColor(n: TopologyNode): string {
  return SCORE_COLORS[n.band ?? scoreBand(n.score)]
}

function download(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/** Honesty of a backend edge: the 1.27.0 `link_type` field when the
 *  backend sends it; legacy subnet/service edges carry no honesty
 *  claim and keep their existing rendering. */
function edgeHonesty(e: TopologyEdge): LinkHonesty | undefined {
  const raw = (e as unknown as Record<string, unknown>).link_type ?? (e as unknown as Record<string, unknown>).linkType
  if (raw === 'confirmed' || raw === 'inferred' || raw === 'observed') return raw
  return undefined
}

function nodeTooltip(n: TopologyNode): string {
  const extra = n as unknown as Record<string, unknown>
  const lines = [
    n.hostname ? `${n.hostname} — ${n.ip}` : n.ip,
    `Type: ${DEVICE_TYPE_LABELS[(n.device_type || 'unknown') as DeviceType] || n.device_type || 'Unknown'} (inferred)`,
    n.mac_vendor ? `Vendor: ${n.mac_vendor}` : null,
    n.os_name ? `OS: ${n.os_name}` : null,
    `Status: ${n.status}`,
    `Subnet: ${n.subnet}`,
    `Open ports: ${n.open_ports}`,
    typeof n.drift_open === 'number' ? (n.drift_open > 0 ? `Config drift: ${n.drift_open} open (worst: ${n.drift_worst ?? '—'})` : 'Config drift: none open') : null,
    typeof extra.mac_address === 'string' && extra.mac_address ? `MAC: ${extra.mac_address}` : null,
    Array.isArray(extra.vlans) && extra.vlans.length ? `VLANs: ${(extra.vlans as unknown[]).join(', ')}` : null,
    typeof extra.switch_port === 'string' && extra.switch_port ? `Switch/port: ${extra.switch_port}` : null,
    typeof extra.last_seen === 'string' && extra.last_seen ? `Last seen: ${extra.last_seen}` : null,
    'Click for details · double-click to expand',
  ]
  return lines.filter(Boolean).join('\n')
}

function edgeTooltip(e: TopologyEdge): string {
  const honesty = edgeHonesty(e)
  const extra = e as unknown as Record<string, unknown>
  const lines = [
    e.label,
    honesty ? `Link: ${honesty}` : null,
    `Kind: ${e.kind}`,
    typeof extra.protocol === 'string' && extra.protocol ? `Protocol: ${extra.protocol}` : null,
    typeof extra.vlan === 'string' || typeof extra.vlan === 'number' ? `VLAN: ${String(extra.vlan)}` : null,
    typeof extra.evidence === 'string' && extra.evidence ? `Evidence: ${extra.evidence}` : null,
    'Click for the evidence behind this link',
  ]
  return lines.filter(Boolean).join('\n')
}

/** Map view (1.30.14, topology-map brief Rev. 2 §4 D8/D9, §4A, §7):
 *  public IPs as markers, aggregated traffic as arcs, source /
 *  destination / threshold / verdict filters for the lines and
 *  country / network / search filters for the markers. The default
 *  range and threshold are saved per user; filter picks are
 *  session-only and reset on reload. */
const MAP_THRESHOLD_PRESETS = [
  { value: 0, label: 'No minimum' },
  { value: 100 * 1024, label: '100 KB' },
  { value: 1024 * 1024, label: '1 MB' },
  { value: 10 * 1024 * 1024, label: '10 MB' },
  { value: 100 * 1024 * 1024, label: '100 MB' },
]

function rangeForPreset(preset: MapRangePreset): { from?: string; to?: string } {
  if (preset === 'all') return {}
  const now = new Date()
  if (preset === 'today') {
    const start = new Date(now)
    start.setHours(0, 0, 0, 0)
    return { from: start.toISOString(), to: now.toISOString() }
  }
  const days = preset === '7d' ? 7 : 30
  return { from: new Date(now.getTime() - days * 24 * 60 * 60 * 1000).toISOString(), to: now.toISOString() }
}

/** Which preset a DateRangePicker emission came from. The picker
 *  emits only from/to, so a preset is recognised by its shape at
 *  pick time: no range is All time, a local-midnight start ending
 *  now is Today, a 7/30-day span ending now is that preset.
 *  Anything else is a hand-picked (custom) range, which cannot be
 *  saved as a default. */
function inferPreset(from?: string, to?: string): MapRangePreset | 'custom' {
  if (!from && !to) return 'all'
  if (!from || !to) return 'custom'
  const f = new Date(from)
  const t = new Date(to)
  if (Number.isNaN(f.getTime()) || Number.isNaN(t.getTime())) return 'custom'
  if (Math.abs(Date.now() - t.getTime()) > 5 * 60 * 1000) return 'custom'
  const startToday = new Date()
  startToday.setHours(0, 0, 0, 0)
  if (f.getTime() === startToday.getTime()) return 'today'
  const spanDays = (t.getTime() - f.getTime()) / (24 * 60 * 60 * 1000)
  if (Math.abs(spanDays - 7) < 0.05) return '7d'
  if (Math.abs(spanDays - 30) < 0.05) return '30d'
  return 'custom'
}

const mapSelectCls =
  'max-w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900'

function TopologyMapView({ live, onLiveChange }: { live: boolean; onLiveChange: (v: boolean) => void }) {
  const [data, setData] = useState<TopologyMapResponse | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [defaultsLoaded, setDefaultsLoaded] = useState(false)
  const [preset, setPreset] = useState<MapRangePreset | 'custom' | null>(null)
  const [range, setRange] = useState<{ from?: string; to?: string }>({})
  const [minBytes, setMinBytes] = useState<number | null>(null)
  const [src, setSrc] = useState('')
  const [dst, setDst] = useState('')
  const [verdict, setVerdict] = useState('')
  const [country, setCountry] = useState('')
  const [asnOrg, setAsnOrg] = useState('')
  const [markerSearch, setMarkerSearch] = useState('')
  const [saving, setSaving] = useState(false)
  const [saveStatus, setSaveStatus] = useState<{ kind: 'success' | 'error'; text: string } | null>(null)
  const seqRef = useRef(0)
  const lastKeyRef = useRef<string | null>(null)
  const defaultsRef = useRef(false)

  const params: TopologyMapParams = useMemo(
    () => ({
      from: range.from,
      to: range.to,
      src: src || undefined,
      dst: dst || undefined,
      min_bytes: minBytes ?? undefined,
      verdict: verdict || undefined,
    }),
    [range, src, dst, minBytes, verdict],
  )
  const paramsKey = JSON.stringify(params)

  const fetchMap = useCallback(async (p: TopologyMapParams, initial: boolean) => {
    const seq = ++seqRef.current
    try {
      const d = await getTopologyMap(p)
      if (seq !== seqRef.current) return
      setData(d)
      setError('')
      if (!defaultsRef.current) {
        // First load went out bare to learn the saved defaults;
        // adopt them into the controls, then refetch explicitly
        // with them (correct whether or not the backend applied
        // them to the bare request).
        defaultsRef.current = true
        const dp = (['today', '7d', '30d', 'all'].includes(d.defaults.range_preset)
          ? d.defaults.range_preset
          : 'today') as MapRangePreset
        const r = rangeForPreset(dp)
        lastKeyRef.current = null
        setPreset(dp)
        setRange(r)
        setMinBytes(d.defaults.min_bytes)
        setDefaultsLoaded(true)
      }
    } catch (e) {
      if (seq === seqRef.current) setError(getErrorMessage(e))
    } finally {
      if (seq === seqRef.current && initial) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void fetchMap({}, true)
  }, [fetchMap])

  useEffect(() => {
    if (!defaultsLoaded || lastKeyRef.current === paramsKey) return
    lastKeyRef.current = paramsKey
    void fetchMap(params, false)
  }, [defaultsLoaded, params, paramsKey, fetchMap])

  // Live updates: the same 30 s cadence as the graph. Kept running
  // while location data downloads so the map lights up on its own.
  usePoll(() => fetchMap(params, false), POLL_MS, live && defaultsLoaded)

  const geoState = data?.geo_status.state
  const geoReady = geoState === 'ready'
  const geoNotReady = !!data && !geoReady

  const countryOptions = useMemo(() => {
    const m = new Map<string, string>()
    for (const marker of data?.markers || []) {
      if (marker.geo?.country) m.set(marker.geo.country, marker.geo.country_name || marker.geo.country)
    }
    return [...m.entries()].sort((a, b) => a[1].localeCompare(b[1]))
  }, [data])

  const asnOptions = useMemo(() => {
    const s = new Set<string>()
    for (const marker of data?.markers || []) if (marker.geo?.asn_org) s.add(marker.geo.asn_org)
    return [...s].sort()
  }, [data])

  const markerFiltersActive = !!(country || asnOrg || markerSearch.trim())
  const filteredMarkers = useMemo(() => {
    const q = markerSearch.trim().toLowerCase()
    return (data?.markers || []).filter((marker) => {
      if (country && marker.geo?.country !== country) return false
      if (asnOrg && marker.geo?.asn_org !== asnOrg) return false
      if (
        q &&
        !(
          marker.ip.toLowerCase().includes(q) ||
          (marker.hostname || '').toLowerCase().includes(q) ||
          (marker.label || '').toLowerCase().includes(q)
        )
      )
        return false
      return true
    })
  }, [data, country, asnOrg, markerSearch])

  const notices: string[] = []
  if (data) {
    if (geoState === 'missing' || geoState === 'downloading') {
      notices.push('Location data is still downloading — the map will light up once the database is on the server.')
    } else if (geoState === 'failed') {
      notices.push('Location data could not be downloaded — open the Updates page and try again.')
    } else if (geoReady) {
      if (data.range.clamped) {
        notices.push(`Showing the last ${data.range.retention_days ?? 90} days — older traffic has been rolled off`)
      }
      if (!data.home_known) {
        notices.push("Your public address hasn't been looked up yet — run External Exposure once, and lines from home will appear.")
      }
      const noPublic = data.markers.length === 0 && data.lines.length === 0
      if (noPublic) {
        notices.push(
          'No public IPs to show yet. Your own public address will appear here once it has been looked up, and public targets you scan will appear here too.',
        )
      } else if (data.lines.length === 0 && data.totals.traffic_in_range && data.totals.lines_below_threshold > 0) {
        notices.push('No lines above the minimum traffic for this range — lower the threshold to see smaller flows.')
      } else if (!data.totals.traffic_in_range) {
        notices.push('No traffic in this range. Lines appear here once flows are collected — widen the range or check the Flow page.')
      }
      if (data.markers_truncated) {
        notices.push(`Showing ${data.markers.length} of ${data.markers_total} public IPs — narrow the filters.`)
      }
      if (markerFiltersActive && data.markers.length > 0 && filteredMarkers.length === 0) {
        notices.push('No plotted IPs match these filters.')
      }
    }
  }

  function clearFilters() {
    setSrc('')
    setDst('')
    setVerdict('')
    setCountry('')
    setAsnOrg('')
    setMarkerSearch('')
    setSaveStatus(null)
  }

  async function saveDefaults() {
    if (!preset || preset === 'custom' || minBytes === null) return
    setSaving(true)
    setSaveStatus(null)
    try {
      await saveTopologyMapDefaults({ range_preset: preset, min_bytes: minBytes })
      setSaveStatus({ kind: 'success', text: 'Saved as your defaults — the map will open with this range and threshold.' })
    } catch (e) {
      setSaveStatus({ kind: 'error', text: `Could not save defaults: ${getErrorMessage(e)}` })
    } finally {
      setSaving(false)
    }
  }

  const thresholdOptions =
    minBytes !== null && !MAP_THRESHOLD_PRESETS.some((p) => p.value === minBytes)
      ? [...MAP_THRESHOLD_PRESETS, { value: minBytes, label: formatMapBytes(minBytes) }].sort((a, b) => a.value - b.value)
      : MAP_THRESHOLD_PRESETS
  const couldNotPlace = data?.could_not_place || []
  const couldNotPlaceCount = data?.could_not_place_count ?? couldNotPlace.length

  return (
    <Card className="mt-4">
      <CardHeader
        title="World map"
        sub="Public IP addresses and traffic lines. Private LAN addresses are never plotted — LAN traffic is drawn from home."
      />
      <div className="flex flex-wrap items-end gap-3 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
        <fieldset
          disabled={geoNotReady || loading}
          className="flex min-w-0 flex-wrap items-end gap-3 disabled:opacity-60"
          aria-label="Map filters"
        >
          <DateRangePicker
            key={defaultsLoaded ? 'map-range-ready' : 'map-range-loading'}
            label="Traffic in this range"
            from={range.from ?? null}
            to={range.to ?? null}
            initialPreset={preset && preset !== 'custom' ? preset : undefined}
            onChange={({ from: f, to: t }) => {
              setRange({ from: f, to: t })
              setPreset(inferPreset(f, t))
              setSaveStatus(null)
            }}
          />
          <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-slate-300">
            Source
            <select value={src} onChange={(e) => setSrc(e.target.value)} aria-label="Filter by source" disabled={geoNotReady || loading} className={mapSelectCls}>
              <option value="">All sources</option>
              {src && !(data?.sources || []).some((s) => s.value === src) && <option value={src}>{src}</option>}
              {(data?.sources || []).map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label} ({formatMapBytes(s.bytes)})
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-slate-300">
            Destination
            <select value={dst} onChange={(e) => setDst(e.target.value)} aria-label="Filter by destination" disabled={geoNotReady || loading} className={mapSelectCls}>
              <option value="">All destinations</option>
              {dst && !(data?.destinations || []).some((s) => s.value === dst) && <option value={dst}>{dst}</option>}
              {(data?.destinations || []).map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label} ({formatMapBytes(s.bytes)})
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-slate-300">
            Minimum traffic
            <select
              value={minBytes ?? ''}
              onChange={(e) => {
                setMinBytes(Number(e.target.value))
                setSaveStatus(null)
              }}
              disabled={geoNotReady || loading}
              aria-label="Minimum traffic threshold"
              className={mapSelectCls}
            >
              {thresholdOptions.map((p) => (
                <option key={p.value} value={p.value}>
                  {p.label}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-slate-300">
            Verdict
            <select value={verdict} onChange={(e) => setVerdict(e.target.value)} aria-label="Filter by verdict" disabled={geoNotReady || loading} className={mapSelectCls}>
              <option value="">All verdicts</option>
              <option value="malicious">Malicious only</option>
              <option value="clean">Clean</option>
              <option value="not_checked">Not checked</option>
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-slate-300">
            Country
            <select value={country} onChange={(e) => setCountry(e.target.value)} aria-label="Filter markers by country" disabled={geoNotReady || loading} className={mapSelectCls}>
              <option value="">All countries</option>
              {countryOptions.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-slate-300">
            Network (ASN organisation)
            <select value={asnOrg} onChange={(e) => setAsnOrg(e.target.value)} aria-label="Filter markers by network (ASN organisation)" disabled={geoNotReady || loading} className={mapSelectCls}>
              <option value="">All networks</option>
              {asnOptions.map((o) => (
                <option key={o} value={o}>
                  {o}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-xs text-slate-600 dark:text-slate-300">
            Search plotted IPs
            <input
              type="search"
              value={markerSearch}
              onChange={(e) => setMarkerSearch(e.target.value)}
              placeholder="IP or hostname…"
              aria-label="Search plotted IPs"
              disabled={geoNotReady || loading} className={`${mapSelectCls} w-48`}
            />
          </label>
          <Button variant="secondary" onClick={clearFilters} disabled={geoNotReady || loading}>
            Clear filters
          </Button>
          <Button
            variant="secondary"
            onClick={() => void saveDefaults()}
            disabled={geoNotReady || loading || saving || !preset || preset === 'custom' || minBytes === null}
            title={
              preset === 'custom'
                ? 'Pick Today, Last 7 days, Last 30 days or All time to save it as your default range'
                : 'Save this range and threshold as your defaults'
            }
          >
            {saving ? 'Saving…' : 'Save as my defaults'}
          </Button>
        </fieldset>
        <label className="inline-flex cursor-pointer items-center gap-2 pb-2 text-xs text-slate-600 dark:text-slate-300">
          <input
            type="checkbox"
            checked={live}
            onChange={(e) => onLiveChange(e.target.checked)}
            className="h-4 w-4 accent-teal-600"
          />
          Live updates (30 s)
        </label>
        {saveStatus && (
          <p
            role="status"
            className={`w-full text-sm ${saveStatus.kind === 'success' ? 'text-teal-700 dark:text-teal-300' : 'text-red-600 dark:text-red-400'}`}
          >
            {saveStatus.text}
          </p>
        )}
      </div>
      {loading && !data ? (
        <div className="p-5">
          <Skeleton className="h-[560px]" />
        </div>
      ) : error && !data ? (
        <div className="p-5">
          <ErrorBox message={error} onRetry={() => void fetchMap(defaultsLoaded ? params : {}, true)} />
        </div>
      ) : data ? (
        <>
          {notices.map((notice) => (
            <p
              key={notice}
              role="status"
              className="border-b border-slate-200 bg-amber-50 px-5 py-2 text-sm text-amber-800 dark:border-slate-800 dark:bg-amber-950 dark:text-amber-200"
            >
              {notice}
            </p>
          ))}
          {error && (
            <div className="px-5 pt-4">
              <ErrorBox message={error} onRetry={() => void fetchMap(params, false)} />
            </div>
          )}
          <Suspense fallback={<div className="p-5"><Skeleton className="h-[560px]" /></div>}>
            <TopologyMap markers={geoReady ? filteredMarkers : []} lines={geoReady ? data.lines : []} />
          </Suspense>
          {couldNotPlace.length > 0 && (
            <div className="border-t border-slate-200 px-5 py-3 text-sm text-slate-600 dark:border-slate-800 dark:text-slate-300">
              {couldNotPlace.slice(0, 20).map((item) => (
                <p key={item.ip}>Could not place: {item.ip} — no coordinates for this address.</p>
              ))}
              {couldNotPlaceCount > 20 && <p>…and {couldNotPlaceCount - 20} more could not be placed.</p>}
            </div>
          )}
          <div className="flex flex-wrap items-center gap-4 border-t border-slate-200 px-5 py-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-300">
            <span className="font-semibold">Legend:</span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-5" style={{ backgroundColor: '#dc2626' }} aria-hidden="true" />
              Malicious
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-5" style={{ backgroundColor: '#0d9488' }} aria-hidden="true" />
              Clean
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-5" style={{ backgroundColor: '#64748b' }} aria-hidden="true" />
              {data.ioc_enabled ? 'Not checked' : 'Not checked — threat feeds are off'}
            </span>
            <span>Thicker line = more data</span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-3 w-3 rounded-full" style={{ backgroundColor: '#2563eb' }} aria-hidden="true" />
              You — home
            </span>
            <span>Dashed outline = placed at the country centre</span>
            <span>Lines from home cover all traffic from your LAN — individual LAN devices are not placed on the map.</span>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-slate-200 px-5 py-3 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400">
            <a href="https://db-ip.com" className="font-medium text-teal-700 hover:underline dark:text-teal-300">
              IP Geolocation by DB-IP
            </a>
            <span>
              Location data: DB-IP Lite
              {data.geo_status.edition_label
                ? `, ${data.geo_status.edition_label}`
                : data.geo_status.edition
                  ? `, ${data.geo_status.edition} edition`
                  : ''}
            </span>
            {data.geo_status.downloaded_at && <span>Downloaded {formatDateTime(data.geo_status.downloaded_at)}</span>}
            <span>City locations are approximate — a city pin may be off.</span>
            <span>© OpenStreetMap contributors</span>
          </div>
        </>
      ) : null}
    </Card>
  )
}

export default function Topology() {
  const navigate = useNavigate()
  const [data, setData] = useState<TopologyResponse | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [subnetFilter, setSubnetFilter] = useState('')
  const [classFilter, setClassFilter] = useState('')
  const [tagFilter, setTagFilter] = useState('')
  const [dateFrom, setDateFrom] = useState<string | undefined>(undefined)
  const [dateTo, setDateTo] = useState<string | undefined>(undefined)
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [live, setLive] = useState(true)
  const [showLabels, setShowLabels] = useState(true)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const svgRef = useRef<SVGSVGElement>(null)
  const graphRef = useRef<ForceGraphHandle>(null)
  // 1.27.0: view, layout, icon set, VLAN/method filters.
  const [view, setView] = useState<TopologyView>('combined')
  const [layout, setLayout] = useState<GraphLayout>('force')
  const [iconSet, setIconSet] = useState<IconSetId>(storedIconSet())
  const [vlanFilter, setVlanFilter] = useState('')
  const [methodFilter, setMethodFilter] = useState('')
  // 1.27.0 expand in place (Rev. 4): session-only, in-memory.
  const [expanded, setExpanded] = useState<Record<string, { nodes: TopologyChildNode[]; edges: TopologyChildEdge[] }>>({})
  const [expandPath, setExpandPath] = useState<string[]>([])
  const [expandNotice, setExpandNotice] = useState('')
  const [expandingId, setExpandingId] = useState<string | null>(null)
  const [expandChoices, setExpandChoices] = useState<{ from: string; options: TopologyChildNode[] } | null>(null)
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null)
  const [display, setDisplay] = useState<TopologyDisplayOptions>(TOPOLOGY_DISPLAY_DEFAULTS)
  const [displaySaveStatus, setDisplaySaveStatus] = useState('')

  const load = useCallback(async (initial: boolean) => {
    // The Map view loads its own data (GET /topology/map) and polls
    // on the same live toggle; the graph fetch stays out of its way.
    if (view === 'map') return
    try {
      const d = await api.get<TopologyResponse>(
        `/topology${buildQuery({ view, asset_class: classFilter || undefined, tag: tagFilter || undefined, from: dateFrom || undefined, to: dateTo || undefined, vlan: vlanFilter || undefined, method: methodFilter || undefined })}`,
      )
      setData(d)
      setLastUpdated(new Date())
    } catch (e) {
      if (initial) setError(getErrorMessage(e))
    } finally {
      if (initial) setLoading(false)
    }
  }, [view, classFilter, tagFilter, dateFrom, dateTo, vlanFilter, methodFilter])

  useEffect(() => {
    load(true)
  }, [load])

  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
    api
      .get<Record<string, string>>('/my-settings')
      .then((s) => {
        if (s.topology_icon_set === 'cisco' || s.topology_icon_set === 'graphic' || s.topology_icon_set === 'standard') {
          setIconSet(s.topology_icon_set)
        }
        const savedDisplay = parseTopologyDisplayOptions(s.topology_display_defaults)
        setDisplay(savedDisplay)
        setSearch(savedDisplay.filters.search)
        setStatusFilter(savedDisplay.filters.status)
        setSubnetFilter(savedDisplay.filters.subnet)
        setVlanFilter(savedDisplay.filters.vlan)
        setMethodFilter(savedDisplay.filters.method)
        if (savedDisplay.group_by !== 'none') setLayout('grouped')
        setShowLabels(savedDisplay.layers.labels)
      })
      .catch(() => undefined)
  }, [])

  usePoll(() => load(false), POLL_MS, live)

  const typeOptions = useMemo(() => {
    const s = new Set<string>()
    for (const n of data?.nodes || []) if (n.device_type) s.add(n.device_type)
    return [...s].sort()
  }, [data])

  const subnetOptions = useMemo(() => {
    const s = new Set<string>()
    for (const n of data?.nodes || []) if (n.subnet) s.add(n.subnet)
    return [...s].sort()
  }, [data])

  const statusOptions = useMemo(() => {
    const s = new Set<string>()
    for (const n of data?.nodes || []) if (n.status) s.add(n.status)
    return [...s].sort()
  }, [data])

  const vlanOptions = useMemo(() => {
    const s = new Set<string>()
    for (const n of data?.nodes || []) {
      const v = (n as unknown as Record<string, unknown>).vlans
      if (Array.isArray(v)) for (const x of v) s.add(String(x))
    }
    for (const e of data?.edges || []) {
      const v = (e as unknown as Record<string, unknown>).vlan
      if (v !== undefined && v !== null) s.add(String(v))
    }
    return [...s].sort()
  }, [data])

  const methodOptions = useMemo(() => {
    const s = new Set<string>()
    for (const e of data?.edges || []) {
      const m = (e as unknown as Record<string, unknown>).method ?? (e as unknown as Record<string, unknown>).source
      if (typeof m === 'string' && m) s.add(m)
      s.add(e.kind)
    }
    return [...s].sort()
  }, [data])

  const visibleNodes: TopologyNode[] = useMemo(() => {
    const filters = {
      ...display.filters, search, status: statusFilter,
      subnet: subnetFilter, vlan: vlanFilter, method: methodFilter,
    }
    return (data?.nodes || []).filter((n) => {
      if (n.type === 'subnet' && !display.layers.subnet_nodes) return false
      if (typeFilter && (n.device_type || 'unknown') !== typeFilter) return false
      return topologyNodeMatches(n, filters)
    })
  }, [data, display, search, typeFilter, statusFilter, subnetFilter, vlanFilter, methodFilter])

  // Expanded children are real graph nodes merged into the base graph.
  const allNodes: (TopologyNode | TopologyChildNode)[] = useMemo(() => {
    const seen = new Set(visibleNodes.map((n) => String(n.id)))
    const out: (TopologyNode | TopologyChildNode)[] = [...visibleNodes]
    for (const branch of Object.values(expanded)) {
      for (const child of branch.nodes) {
        if (!seen.has(String(child.id))) {
          seen.add(String(child.id))
          out.push(child)
        }
      }
    }
    return out
  }, [visibleNodes, expanded])

  const graphNodes: GraphNode[] = useMemo(
    () =>
      allNodes.map((n) => {
        const isBase = 'score' in n
        const node = n as TopologyNode
        const child = n as TopologyChildNode
        const dimensionValue = isBase
          ? topologyDimensionValue(node, display.colour_by) : ''
        const encoding = isBase && display.colour_by !== 'score'
          ? topologyEncoding(dimensionValue) : null
        const badges = isBase && display.layers.badges
          ? topologyBadges(node, display.badges) : []
        return {
          id: String(n.id),
          label: isBase ? topologyLabel(node, display.label_field)
            : (child.label || String(n.id)),
          sublabel: isBase ? topologySublabel(node, display.sublabel_field)
            : (child.sublabel ?? null),
          deviceType: ((child.device_type || child.deviceType || node.device_type || 'unknown') as DeviceType),
          color: isBase ? (encoding?.colour || nodeColor(node)) : (typeof child.color === 'string' ? child.color : '#64748b'),
          radius: typeof child.radius === 'number' ? child.radius : 12 + Math.min(node.open_ports ?? 0, 20) * 1.1,
          inactive: node.status !== undefined ? node.status !== 'active' : false,
          badge: badges.length ? badges.join(' · ') : undefined,
          marker: encoding?.marker,
          group: isBase && display.group_by !== 'none'
            ? topologyDimensionValue(node, display.group_by) : undefined,
          tooltip: isBase ? nodeTooltip(node) : `${child.label || ''}${child.sublabel ? ` — ${child.sublabel}` : ''}\nType: ${child.device_type || child.deviceType || 'unknown'}\nClick for details · double-click to expand`,
        }
      }),
    [allNodes, display],
  )

  const graphEdges: GraphEdge[] = useMemo(() => {
    const visibleIds = new Set(allNodes.map((n) => String(n.id)))
    const base: GraphEdge[] = (data?.edges || [])
      .filter((e: TopologyEdge) => visibleIds.has(String(e.from)) && visibleIds.has(String(e.to)))
      .filter((e: TopologyEdge) => {
        if (!display.layers.edges) return false
        if (e.kind === 'service' && !display.layers.service_edges) return false
        if (e.kind === 'neighbour' && !display.layers.neighbour_edges) return false
        if (e.kind === 'flow' && !display.layers.flow_edges) return false
        if (!methodFilter) return true
        const m = (e as unknown as Record<string, unknown>).method ?? (e as unknown as Record<string, unknown>).source
        return e.kind === methodFilter || m === methodFilter
      })
      .map((e: TopologyEdge, i: number) => ({
        id: `${e.from}-${e.to}-${i}`,
        from: String(e.from),
        to: String(e.to),
        kind: e.kind,
        label: e.label,
        linkType: edgeHonesty(e),
        tooltip: edgeTooltip(e),
      }))
    const extra: GraphEdge[] = []
    for (const branch of Object.values(expanded)) {
      for (const e of branch.edges) {
        if (!visibleIds.has(String(e.from)) || !visibleIds.has(String(e.to))) continue
        const honesty = e.kind === 'confirmed' || e.kind === 'inferred' || e.kind === 'observed'
          ? (e.kind as LinkHonesty)
          : (typeof e.linkType === 'string' ? (e.linkType as LinkHonesty) : undefined)
        extra.push({
          id: e.id || `${e.from}-${e.to}-x-${extra.length}`,
          from: String(e.from),
          to: String(e.to),
          kind: e.kind || 'neighbour',
          label: e.label || '',
          linkType: honesty,
          tooltip: e.label || '',
        })
      }
    }
    return [...base, ...extra]
  }, [data, allNodes, expanded, methodFilter, display.layers])

  const byId = useMemo(() => new Map(allNodes.map((n) => [String(n.id), n])), [allNodes])
  const selected = selectedId ? byId.get(selectedId) : undefined
  const selectedEdge = selectedEdgeId ? graphEdges.find((e) => e.id === selectedEdgeId) : undefined
  const isExpanded = selectedId ? selectedId in expanded : false
  const totalNodes = allNodes.length

  /** Expand one node in place (double-click or the Expand button).
   *  A node already expanded collapses instead. Children are lazy:
   *  fetched only now, from GET /api/v1/topology/{node_id}/children.
   *  Past the 200-node cap only the requested branch is added, with
   *  a plain notice. An endpoint-shaped 404 means the backend for
   *  expand-in-place has not landed yet — the graph stays as it is
   *  and says so, instead of failing. */
  async function expandNode(nodeId: string) {
    if (nodeId in expanded) {
      collapseNode(nodeId)
      return
    }
    setExpandingId(nodeId)
    setExpandNotice('')
    try {
      const children = await getTopologyChildren(nodeId)
      if (children.nodes.length === 0) {
        setExpandNotice('Endpoint — nothing further to open on this node.')
        return
      }
      const room = NODE_CAP - totalNodes
      const toAdd = room >= children.nodes.length ? children.nodes : children.nodes.slice(0, Math.max(room, 0))
      if (toAdd.length < children.nodes.length) {
        setExpandNotice(`Showing this branch only — the 200-node limit is reached (${totalNodes + toAdd.length} of ${NODE_CAP} nodes). Collapse a branch to free space.`)
      }
      setExpanded((prev) => ({ ...prev, [nodeId]: { nodes: toAdd, edges: children.edges } }))
      setExpandPath((prev) => [...prev.filter((p) => p !== nodeId), nodeId])
      if (children.truncated || children.notice) {
        setExpandNotice(children.notice || 'Showing this branch only — the 200-node limit is reached.')
      }
    } catch (e) {
      const msg = getErrorMessage(e)
      setExpandNotice(
        msg.includes('404') || msg.includes('Not Found')
          ? 'Expand-in-place is not available yet — the backend endpoint for node children has not landed. The graph itself is unaffected.'
          : `Could not expand this node: ${msg}`,
      )
    } finally {
      setExpandingId(null)
    }
  }

  /** Collapse one node and everything expanded below it. */
  function collapseNode(nodeId: string) {
    setExpanded((prev) => {
      const next = { ...prev }
      delete next[nodeId]
      return next
    })
    setExpandPath((prev) => prev.filter((p) => p !== nodeId))
    setExpandNotice('')
  }

  /** Collapse everything below a breadcrumb step (the step itself
   *  stays expanded). */
  function collapseBelow(stepId: string) {
    const idx = expandPath.indexOf(stepId)
    if (idx === -1) return
    const keep = expandPath.slice(0, idx + 1)
    const drop = expandPath.slice(idx + 1)
    setExpanded((prev) => {
      const next = { ...prev }
      for (const id of drop) delete next[id]
      return next
    })
    setExpandPath(keep)
    setExpandNotice('')
  }

  function collapseAll() {
    setExpanded({})
    setExpandPath([])
    setExpandNotice('')
  }

  /** "Expand to endpoint": follow the first confirmed path from the
   *  selected node, hop by hop. If several confirmed children exist
   *  it offers the choice — it never guesses. */
  async function expandToEndpoint() {
    if (!selectedId) return
    const current = selectedId
    setExpandNotice('')
    setExpandChoices(null)
    try {
      const children = await getTopologyChildren(current)
      if (children.nodes.length === 0) {
        setExpandNotice('Endpoint — nothing further to open on this node.')
        return
      }
      const confirmed = children.edges.length
        ? children.nodes.filter((n) => {
            const e = children.edges.find((x) => String(x.to) === String(n.id) || String(x.from) === String(n.id))
            return !e || e.kind === 'confirmed' || (e as unknown as Record<string, unknown>).linkType === 'confirmed' || (e as unknown as Record<string, unknown>).link_type === 'confirmed'
          })
        : children.nodes
      if (confirmed.length === 0) {
        setExpandNotice('No confirmed path from this node — only inferred or observed links, which are never followed automatically.')
        return
      }
      if (confirmed.length > 1) {
        setExpandChoices({ from: current, options: confirmed })
        return
      }
      await expandNode(current)
      const next = confirmed[0]
      const nextId = String(next.id)
      setSelectedId(nextId)
      // Continue one hop at a time (bounded): the next hop expands
      // when the user taps Expand to endpoint again, or here for a
      // single-child chain.
      const grandchildren = await getTopologyChildren(nextId)
      if (grandchildren.nodes.length === 1) {
        await expandNode(nextId)
        setSelectedId(String(grandchildren.nodes[0].id))
      }
    } catch (e) {
      setExpandNotice(`Could not expand to the endpoint: ${getErrorMessage(e)}`)
    }
  }

  function exportSVG() {
    const svg = svgRef.current
    if (!svg) return
    const clone = svg.cloneNode(true) as SVGSVGElement
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
    clone.setAttribute('width', '1000')
    clone.setAttribute('height', '660')
    const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' })
    download(`mosnic-topology-${new Date().toISOString().slice(0, 10)}.svg`, blob)
  }

  function exportPNG() {
    const svg = svgRef.current
    if (!svg) return
    const clone = svg.cloneNode(true) as SVGSVGElement
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
    clone.setAttribute('width', '2000')
    clone.setAttribute('height', '1320')
    const svgBlob = new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' })
    const url = URL.createObjectURL(svgBlob)
    const img = new Image()
    img.onload = () => {
      const canvas = document.createElement('canvas')
      canvas.width = 2000
      canvas.height = 1320
      const ctx = canvas.getContext('2d')
      if (!ctx) return
      ctx.fillStyle = '#ffffff'
      ctx.fillRect(0, 0, canvas.width, canvas.height)
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height)
      URL.revokeObjectURL(url)
      canvas.toBlob((blob) => {
        if (blob) download(`mosnic-topology-${new Date().toISOString().slice(0, 10)}.png`, blob)
      }, 'image/png')
    }
    img.onerror = () => URL.revokeObjectURL(url)
    img.src = url
  }

  function exportJSON() {
    const positions = graphRef.current?.getPositions() || {}
    const payload = {
      exported_at: new Date().toISOString(),
      view,
      nodes: allNodes.map((n) => ({
        id: String(n.id),
        ip: (n as TopologyNode).ip ?? (n as TopologyChildNode).label,
        hostname: (n as TopologyNode).hostname ?? (n as TopologyChildNode).sublabel,
        os_name: (n as TopologyNode).os_name,
        mac_vendor: (n as TopologyNode).mac_vendor,
        device_type: (n as TopologyNode).device_type || (n as TopologyChildNode).device_type || 'unknown',
        status: (n as TopologyNode).status,
        subnet: (n as TopologyNode).subnet,
        open_ports: (n as TopologyNode).open_ports,
        score: (n as TopologyNode).score,
        band: (n as TopologyNode).band ?? ((n as TopologyNode).score !== undefined ? scoreBand((n as TopologyNode).score) : undefined),
        x: positions[String(n.id)]?.x ?? null,
        y: positions[String(n.id)]?.y ?? null,
      })),
      edges: graphEdges.map((e) => ({ from: e.from, to: e.to, kind: e.kind, label: e.label, link_type: e.linkType ?? null })),
      edge_meaning: data?.edge_meaning,
    }
    download(
      `mosnic-topology-${new Date().toISOString().slice(0, 10)}.json`,
      new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }),
    )
  }


  const facetOptions = (name: string) =>
    data?.display?.facets?.[name]?.values || []
  const legendRows = topologyLegend(visibleNodes, display.colour_by)
  const groupRows = display.group_by === 'none' ? []
    : topologyLegend(visibleNodes, display.group_by)
  const deviceTotal = data?.display?.totals.devices
    ?? (data?.nodes || []).filter((n) => n.type !== 'subnet').length
  const visibleDeviceCount = visibleNodes.filter((n) => n.type !== 'subnet').length

  function updateDisplay(patch: Partial<TopologyDisplayOptions>) {
    setDisplay((prev) => ({ ...prev, ...patch, preset: patch.preset || 'custom' }))
    setDisplaySaveStatus('')
  }
  function updateDisplayFilter(key: string, value: string | boolean | number) {
    setDisplay((prev) => ({
      ...prev, preset: 'custom',
      filters: { ...prev.filters, [key]: value },
    }))
    setDisplaySaveStatus('')
  }
  function clearDisplayFilters() {
    setSearch(''); setTypeFilter(''); setStatusFilter(''); setSubnetFilter('')
    setVlanFilter(''); setMethodFilter(''); setClassFilter(''); setTagFilter('')
    setDateFrom(undefined); setDateTo(undefined)
    setDisplay((prev) => ({ ...prev, filters: { ...TOPOLOGY_DISPLAY_DEFAULTS.filters } }))
  }
  async function saveDisplayDefault() {
    const payload: TopologyDisplayOptions = {
      ...display,
      layers: { ...display.layers, labels: showLabels },
      filters: {
        ...display.filters, search, status: statusFilter,
        subnet: subnetFilter, vlan: vlanFilter, method: methodFilter,
      },
    }
    try {
      await api.put('/my-settings', {
        topology_display_defaults: JSON.stringify(payload),
      })
      setDisplay(payload)
      setDisplaySaveStatus('Saved as your Topology default.')
    } catch (e) {
      setDisplaySaveStatus(`Could not save: ${getErrorMessage(e)}`)
    }
  }
  async function resetDisplayDefault() {
    try {
      await api.put('/my-settings', {
        topology_display_defaults: JSON.stringify(TOPOLOGY_DISPLAY_DEFAULTS),
      })
      setDisplay(TOPOLOGY_DISPLAY_DEFAULTS)
      clearDisplayFilters()
      setLayout('force'); setShowLabels(true)
      setDisplaySaveStatus('Topology display reset to the standard default.')
    } catch (e) {
      setDisplaySaveStatus(`Could not reset: ${getErrorMessage(e)}`)
    }
  }

  return (
    <div>
      <PageHeader
        title="Topology"
        sub={
          view === 'map'
            ? 'Map view · public IPs and line traffic'
            : loading || !data
              ? 'Network map'
              : `${totalNodes} device${totalNodes === 1 ? '' : 's'} · ${graphEdges.length} link${graphEdges.length === 1 ? '' : 's'} · ${view === 'l2' ? 'Layer 2' : view === 'l3' ? 'Layer 3' : 'Combined'} view`
        }
        actions={<><HelpGuideLink guideId="topology" />{
          <div className="flex flex-wrap gap-2" role="group" aria-label="Topology view">
            {(['combined', 'l2', 'l3', 'map'] as TopologyView[]).map((v) => (
              <Button
                key={v}
                variant={view === v ? 'primary' : 'secondary'}
                onClick={() => setView(v)}
                aria-pressed={view === v}
              >
                {v === 'combined' ? 'Combined' : v === 'l2' ? 'L2' : v === 'l3' ? 'L3' : 'Map'}
              </Button>
            ))}
          </div>
        }</>}
      />
      {view === 'map' ? (
        <TopologyMapView live={live} onLiveChange={setLive} />
      ) : loading ? (
        <Skeleton className="mt-4 h-[560px]" />
      ) : error || !data ? (
        <div className="mt-4">
          <ErrorBox message={error || 'Could not load topology'} onRetry={() => window.location.reload()} />
        </div>
      ) : (
        <>
      <Card className="mt-4">
        <CardHeader
          title="Network map"
          sub={data.edge_meaning}
          actions={
            <div className="flex flex-wrap gap-2">
              <Button variant="secondary" onClick={() => graphRef.current?.fitView()}>Fit to screen</Button>
              <Button variant="secondary" onClick={() => graphRef.current?.resetLayout()}>Reset layout</Button>
              <Button variant="secondary" onClick={exportPNG}>Export PNG</Button>
              <Button variant="secondary" onClick={exportSVG}>Export SVG</Button>
              <Button variant="secondary" onClick={exportJSON}>Export JSON</Button>
            </div>
          }
        />
        <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search IP, MAC, vendor, OS, site, source, service, CVE…"
            aria-label="Search devices"
            className="w-56 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          />
          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            aria-label="Filter by device type"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All device types</option>
            {typeOptions.map((t) => (
              <option key={t} value={t}>{DEVICE_TYPE_LABELS[t as DeviceType] || t}</option>
            ))}
          </select>
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by status"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All statuses</option>
            {statusOptions.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <select
            value={subnetFilter}
            onChange={(e) => setSubnetFilter(e.target.value)}
            aria-label="Filter by subnet"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All subnets</option>
            {subnetOptions.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <select
            value={vlanFilter}
            onChange={(e) => setVlanFilter(e.target.value)}
            aria-label="Filter by VLAN"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All VLANs</option>
            {vlanOptions.map((v) => (
              <option key={v} value={v}>VLAN {v}</option>
            ))}
          </select>
          <select
            value={methodFilter}
            onChange={(e) => setMethodFilter(e.target.value)}
            aria-label="Filter by discovery method"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All methods</option>
            {methodOptions.map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
          <select
            value={classFilter}
            onChange={(e) => setClassFilter(e.target.value)}
            aria-label="Filter by asset class"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All asset classes</option>
            <option value="Unclassified">Unclassified</option>
            {assetClasses.map((c) => (
              <option key={c.id} value={c.name}>{c.name}</option>
            ))}
          </select>
          <select
            value={tagFilter}
            onChange={(e) => setTagFilter(e.target.value)}
            aria-label="Filter by tag"
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
          >
            <option value="">All tags</option>
            {allTags.map((t) => (
              <option key={t.id} value={t.name}>{t.name} ({t.device_count})</option>
            ))}
          </select>
          <DateRangePicker
            label="Devices first seen in this range"
            from={dateFrom ?? null}
            to={dateTo ?? null}
            onChange={({ from: f, to: t }) => { setDateFrom(f); setDateTo(t) }}
          />
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input
              type="checkbox"
              checked={showLabels}
              onChange={(e) => { setShowLabels(e.target.checked); setDisplay((prev) => ({ ...prev, layers: { ...prev.layers, labels: e.target.checked } })) }}
              className="h-4 w-4 accent-teal-600"
            />
            Labels
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input
              type="checkbox"
              checked={live}
              onChange={(e) => setLive(e.target.checked)}
              className="h-4 w-4 accent-teal-600"
            />
            Live updates (30 s)
          </label>
          <label className="text-xs text-slate-600 dark:text-slate-300">
            Layout
            <select
              value={layout}
              onChange={(e) => setLayout(e.target.value as GraphLayout)}
              aria-label="Graph layout"
              className="ml-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
            >
              <option value="force">Force-directed</option>
              <option value="hierarchical">Hierarchical</option>
              <option value="grid">Grid</option>
              <option value="grouped">Grouped</option>
            </select>
          </label>
          <label className="text-xs text-slate-600 dark:text-slate-300">
            Icons
            <select
              value={iconSet}
              onChange={(e) => setIconSet(e.target.value as IconSetId)}
              aria-label="Topology icon set"
              className="ml-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
            >
              <option value="standard">Standard / generic</option>
              <option value="cisco">Cisco stencils</option>
              <option value="graphic">Graphic</option>
            </select>
          </label>
          <Button variant="secondary" onClick={() => load(false)}>Refresh now</Button>
          {lastUpdated && (
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Updated {lastUpdated.toLocaleTimeString()}
            </span>
          )}
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Drag a node to move it (it stays put) · drag background to pan · scroll to zoom · click a node for details · double-click to expand it in place
          </span>
        </div>
        <details className="border-b border-slate-200 px-5 py-3 dark:border-slate-800" open>
          <summary className="cursor-pointer text-sm font-semibold">
            Display options — {visibleDeviceCount} of {deviceTotal} devices shown
            {data.display ? ` · ${data.display.totals.vulnerable_devices} with findings · ${data.display.totals.kev_devices} KEV${data.display.totals.kev_available ? '' : ' (KEV data unavailable)'}` : ''}
          </summary>
          <div className="mt-3 flex flex-wrap items-end gap-3">
            <label className="text-xs">Preset
              <select aria-label="Topology display preset" className={mapSelectCls + ' ml-2'}
                value={display.preset}
                onChange={(e) => {
                  const next = applyTopologyPreset(display, e.target.value as TopologyDisplayOptions['preset'])
                  setDisplay(next)
                  setLayout(next.group_by === 'none' ? 'force' : 'grouped')
                }}>
                <option value="default">Standard</option>
                <option value="inventory">Inventory</option>
                <option value="risk">Risk</option>
                <option value="services">Services</option>
                <option value="discovery">Discovery</option>
                <option value="custom">Custom</option>
              </select>
            </label>
            <label className="text-xs">Label
              <select aria-label="Node label" className={mapSelectCls + ' ml-2'} value={display.label_field}
                onChange={(e) => updateDisplay({ label_field: e.target.value as TopologyLabelField })}>
                {[['ip','IP'],['hostname','Hostname'],['hostname_ip','Hostname + IP'],['vendor','Vendor / manufacturer'],['mac','MAC'],['subnet','Subnet'],['status','Status'],['class','Device class'],['site','Site'],['os','OS'],['vulnerability','Vulnerability'],['services','Services']].map(([v,l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </label>
            <label className="text-xs">Sub-label
              <select aria-label="Node sub-label" className={mapSelectCls + ' ml-2'} value={display.sublabel_field}
                onChange={(e) => updateDisplay({ sublabel_field: e.target.value as TopologySublabelField })}>
                {[['hostname','Hostname'],['ip','IP'],['vendor','Vendor / manufacturer'],['mac','MAC'],['subnet','Subnet'],['os','OS'],['status','Status'],['class','Device class'],['site','Site'],['source','Source'],['scan_profile','Scan / profile'],['vulnerability','Vulnerability'],['services','Services'],['none','None']].map(([v,l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </label>
            <label className="text-xs">Colour by
              <select aria-label="Colour by" className={mapSelectCls + ' ml-2'} value={display.colour_by}
                onChange={(e) => updateDisplay({ colour_by: e.target.value as TopologyDimension })}>
                {[['score','Posture score'],['status','Status'],['subnet','Subnet'],['vendor','Vendor / manufacturer'],['device_class','Device class'],['device_type','Device type'],['os','OS'],['site','Site'],['vulnerability','Vulnerability severity'],['kev','KEV'],['source','Source'],['scan_profile','Scan / profile'],['service','Services']].map(([v,l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </label>
            <label className="text-xs">Group by
              <select aria-label="Group by" className={mapSelectCls + ' ml-2'} value={display.group_by}
                onChange={(e) => {
                  const group = e.target.value as TopologyGroupDimension
                  updateDisplay({ group_by: group })
                  setLayout(group === 'none' ? 'force' : 'grouped')
                }}>
                <option value="none">No grouping</option>
                {[['status','Status'],['subnet','Subnet'],['vendor','Vendor / manufacturer'],['device_class','Device class'],['device_type','Device type'],['os','OS'],['site','Site'],['vulnerability','Vulnerability severity'],['kev','KEV'],['source','Source'],['scan_profile','Scan / profile'],['service','Services']].map(([v,l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </label>
            <Button variant="secondary" onClick={() => void saveDisplayDefault()}>Save as my default</Button>
            <Button variant="secondary" onClick={() => void resetDisplayDefault()}>Reset default</Button>
            <Button variant="secondary" onClick={clearDisplayFilters}>Clear filters</Button>
            {displaySaveStatus && <span role="status" className="text-xs">{displaySaveStatus}</span>}
          </div>
          <div className="mt-3 flex flex-wrap gap-x-4 gap-y-2 text-xs">
            <span className="font-semibold">Badges:</span>
            {([['vulnerability','Vulnerability'],['kev','KEV'],['ports','Ports'],['services','Services'],['status','Status'],['source','Source'],['class','Class'],['site','Site'],['drift','Drift']] as [TopologyBadge,string][]).map(([badge,label]) => (
              <label key={badge} className="inline-flex items-center gap-1">
                <input type="checkbox" className="accent-teal-600" checked={display.badges.includes(badge)}
                  onChange={(e) => updateDisplay({ badges: e.target.checked ? [...display.badges, badge].slice(0,6) : display.badges.filter((b) => b !== badge) })} />
                {label}
              </label>
            ))}
            <span className="font-semibold">Layers:</span>
            {([['labels','Labels'],['badges','Badges'],['edges','All links'],['subnet_nodes','Subnet nodes'],['service_edges','Service links'],['neighbour_edges','Neighbour links'],['flow_edges','Flow links']] as [keyof TopologyDisplayOptions['layers'],string][]).map(([layer,label]) => (
              <label key={layer} className="inline-flex items-center gap-1">
                <input type="checkbox" className="accent-teal-600" checked={display.layers[layer]}
                  onChange={(e) => {
                    setDisplay((prev) => ({ ...prev, preset: 'custom', layers: { ...prev.layers, [layer]: e.target.checked } }))
                    if (layer === 'labels') setShowLabels(e.target.checked)
                  }} />
                {label}
              </label>
            ))}
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            {([
              ['vendor','Vendor / manufacturer','vendor'],['site','Site','site'],
              ['os','OS','os'],['profile','Scan profile','scan_profile'],
              ['source','Source','source'],['service','Service','service'],
              ['port','Port','port'],['severity','Worst severity','severity'],
            ] as const).map(([key,label,facet]) => (
              <select key={key} aria-label={`Filter by ${label}`} className={mapSelectCls}
                value={String(display.filters[key])}
                onChange={(e) => updateDisplayFilter(key, e.target.value)}>
                <option value="">All {label.toLowerCase()}</option>
                {facetOptions(facet).map((o) => (
                  <option key={o.value} value={o.value}>{o.value} ({o.count})</option>
                ))}
              </select>
            ))}
            <input aria-label="Filter by MAC" placeholder="MAC contains…" className={mapSelectCls}
              value={display.filters.mac} onChange={(e) => updateDisplayFilter('mac', e.target.value)} />
            <input aria-label="Filter by scan ID" placeholder="Scan ID" className={mapSelectCls}
              value={display.filters.scan_id} onChange={(e) => updateDisplayFilter('scan_id', e.target.value)} />
            <label className="inline-flex items-center gap-1 text-xs">
              <input type="checkbox" className="accent-teal-600" checked={display.filters.kev_only}
                onChange={(e) => updateDisplayFilter('kev_only', e.target.checked)} /> KEV only
            </label>
            <label className="text-xs">Minimum findings
              <input type="number" min={0} aria-label="Minimum vulnerability count"
                className={mapSelectCls + ' ml-2 w-24'} value={display.filters.min_vulnerabilities}
                onChange={(e) => updateDisplayFilter('min_vulnerabilities', Math.max(0, Number(e.target.value) || 0))} />
            </label>
          </div>
          {groupRows.length > 0 && (
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Groups: {groupRows.map((g) => `${g.marker} ${g.value} (${g.count})`).join(' · ')}
            </p>
          )}
        </details>
        {expandPath.length > 0 && (
          <nav aria-label="Expansion path" className="flex flex-wrap items-center gap-1 border-b border-slate-200 px-5 py-2 text-sm dark:border-slate-800">
            <span className="text-slate-500 dark:text-slate-400">Expanded:</span>
            {expandPath.map((stepId, i) => {
              const node = byId.get(stepId)
              const label = node ? ((node as TopologyNode).hostname || (node as TopologyNode).ip || (node as TopologyChildNode).label || stepId) : stepId
              return (
                <span key={stepId} className="flex items-center gap-1">
                  {i > 0 && <span aria-hidden="true">→</span>}
                  <button
                    type="button"
                    onClick={() => collapseBelow(stepId)}
                    className="rounded px-1 font-medium text-teal-700 hover:underline dark:text-teal-300"
                    title={`Collapse everything below ${label}`}
                  >
                    {label}
                  </button>
                </span>
              )
            })}
            <Button variant="secondary" onClick={collapseAll}>Collapse all</Button>
          </nav>
        )}
        {expandNotice && (
          <p role="status" className="border-b border-slate-200 bg-amber-50 px-5 py-2 text-sm text-amber-800 dark:border-slate-800 dark:bg-amber-950 dark:text-amber-200">
            {expandNotice}
          </p>
        )}
        {totalNodes >= NODE_CAP && (
          <p role="status" className="border-b border-slate-200 bg-amber-50 px-5 py-2 text-sm text-amber-800 dark:border-slate-800 dark:bg-amber-950 dark:text-amber-200">
            Showing {NODE_CAP} of {totalNodes} nodes — the 200-node limit. Collapse a branch to see more.
          </p>
        )}
        {data.nodes.length === 0 ? (
          <EmptyState
            title="No devices to map yet"
            sub="Run a scan first — discovered devices will appear here, grouped by subnet."
          />
        ) : visibleNodes.length === 0 ? (
          <EmptyState title="No devices match the filters" sub={`0 of ${deviceTotal} devices match. Clear the search or filters in Display options to see the full map.`} />
        ) : (
          <div className="relative">
            <ForceGraph
              ref={graphRef}
              svgRef={svgRef}
              nodes={graphNodes}
              edges={graphEdges}
              showLabels={showLabels && display.layers.labels}
              selectedId={selectedId}
              selectedEdgeId={selectedEdgeId}
              layout={layout}
              iconSet={iconSet}
              onNodeClick={(id) => { setSelectedId(id); setSelectedEdgeId(null) }}
              onNodeDoubleClick={(id) => { setSelectedId(id); void expandNode(id) }}
              onEdgeClick={(edgeId) => { setSelectedEdgeId(edgeId); setSelectedId(null) }}
            />
            {expandChoices && (
              <div className="absolute left-4 top-16 w-80 rounded-xl border border-slate-200 bg-white p-4 shadow-lg dark:border-slate-700 dark:bg-slate-900" role="dialog" aria-label="Choose a path">
                <p className="text-sm font-semibold">Several confirmed paths from here — which one?</p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">MosNIC never guesses a path. Pick one to expand.</p>
                <ul className="mt-3 space-y-2">
                  {expandChoices.options.map((o) => (
                    <li key={String(o.id)}>
                      <Button
                        variant="secondary"
                        onClick={() => {
                          const from = expandChoices.from
                          setExpandChoices(null)
                          void expandNode(from).then(() => {
                            setSelectedId(String(o.id))
                            void expandNode(String(o.id))
                          })
                        }}
                      >
                        {o.label || String(o.id)}
                      </Button>
                    </li>
                  ))}
                </ul>
                <div className="mt-3">
                  <Button variant="secondary" onClick={() => setExpandChoices(null)}>Cancel</Button>
                </div>
              </div>
            )}
            {selected && (
              <div className="absolute right-4 top-4 w-72 rounded-xl border border-slate-200 bg-white p-4 shadow-lg dark:border-slate-700 dark:bg-slate-900">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <p className="font-semibold">{(selected as TopologyNode).hostname || (selected as TopologyChildNode).label || (selected as TopologyNode).ip}</p>
                    <p className="font-mono text-sm text-slate-500 dark:text-slate-400">{(selected as TopologyNode).ip || ''}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedId(null)}
                    aria-label="Close details"
                    className="rounded px-2 py-1 text-lg leading-none text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    ×
                  </button>
                </div>
                <dl className="mt-3 space-y-1.5 text-sm">
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Status</dt>
                    <dd className="font-medium">{(selected as TopologyNode).status || '—'}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Device type</dt>
                    <dd className="font-medium">
                      {DEVICE_TYPE_LABELS[(((selected as TopologyNode).device_type || (selected as TopologyChildNode).device_type || 'unknown') as DeviceType)] || 'Unknown'}
                      <span className="ml-1 text-xs text-slate-500">(inferred)</span>
                    </dd>
                  </div>
                  {(selected as TopologyNode).os_name && (
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-500 dark:text-slate-400">Operating system</dt>
                      <dd className="font-medium">{(selected as TopologyNode).os_name}</dd>
                    </div>
                  )}
                  {(selected as TopologyNode).mac_vendor && (
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-500 dark:text-slate-400">Vendor</dt>
                      <dd className="font-medium">{(selected as TopologyNode).mac_vendor}</dd>
                    </div>
                  )}
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Subnet</dt>
                    <dd className="font-mono font-medium">{(selected as TopologyNode).subnet || '—'}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Open ports</dt>
                    <dd className="font-medium">{(selected as TopologyNode).open_ports ?? '—'}</dd>
                  </div>
                  {typeof (selected as TopologyNode).drift_open === 'number' && (
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-500 dark:text-slate-400">Config drift</dt>
                      <dd className="font-medium">
                        {(selected as TopologyNode).drift_open === 0
                          ? 'None open'
                          : `${(selected as TopologyNode).drift_open} open (worst: ${(selected as TopologyNode).drift_worst ?? '—'})`}
                      </dd>
                    </div>
                  )}
                  {(selected as TopologyNode).mac_address && (
                    <div className="flex justify-between gap-2"><dt className="text-slate-500 dark:text-slate-400">MAC</dt><dd className="font-mono font-medium">{(selected as TopologyNode).mac_address}</dd></div>
                  )}
                  {(selected as TopologyNode).site && (
                    <div className="flex justify-between gap-2"><dt className="text-slate-500 dark:text-slate-400">Site</dt><dd className="font-medium">{(selected as TopologyNode).site}</dd></div>
                  )}
                  {!!(selected as TopologyNode).services?.length && (
                    <div className="flex justify-between gap-2"><dt className="text-slate-500 dark:text-slate-400">Services</dt><dd className="text-right font-medium">{(selected as TopologyNode).services!.join(', ')}</dd></div>
                  )}
                  {!!(selected as TopologyNode).sources?.length && (
                    <div className="flex justify-between gap-2"><dt className="text-slate-500 dark:text-slate-400">Sources</dt><dd className="text-right font-medium">{(selected as TopologyNode).sources!.join(', ')}</dd></div>
                  )}
                  {((selected as TopologyNode).latest_scan_profile || (selected as TopologyNode).latest_scan_type) && (
                    <div className="flex justify-between gap-2"><dt className="text-slate-500 dark:text-slate-400">Latest scan</dt><dd className="text-right font-medium">{(selected as TopologyNode).latest_scan_profile || (selected as TopologyNode).latest_scan_type}</dd></div>
                  )}
                  {typeof (selected as TopologyNode).vulnerability_count === 'number' && (
                    <div className="flex justify-between gap-2"><dt className="text-slate-500 dark:text-slate-400">Findings</dt><dd className="font-medium">{(selected as TopologyNode).vulnerability_count}{(selected as TopologyNode).vulnerability_worst ? ` (worst ${(selected as TopologyNode).vulnerability_worst})` : ''}{(selected as TopologyNode).kev_count ? ` · KEV ${(selected as TopologyNode).kev_count}` : ''}</dd></div>
                  )}
                  {(selected as TopologyNode).score !== undefined && (
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-slate-500 dark:text-slate-400">Posture score</dt>
                      <dd><ScoreBadge score={(selected as TopologyNode).score} band={(selected as TopologyNode).band} /></dd>
                    </div>
                  )}
                </dl>
                <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                  Hover (or focus) a node for live data — hostname, IPs, MAC, vendor/model, switch/port, VLANs, neighbours, status, last seen. No secrets are ever shown.
                </p>
                <div className="mt-4 flex flex-wrap gap-2">
                  <Button
                    onClick={() => void expandNode(String(selected.id))}
                    disabled={expandingId === String(selected.id)}
                  >
                    {expandingId === String(selected.id) ? 'Expanding…' : isExpanded ? 'Collapse' : 'Expand'}
                  </Button>
                  <Button variant="secondary" onClick={() => void expandToEndpoint()} disabled={expandingId !== null}>
                    Expand to endpoint
                  </Button>
                  {(selected as TopologyNode).id !== undefined && (
                    <Button variant="secondary" onClick={() => navigate(`/devices/${selected.id}`)}>Open host detail</Button>
                  )}
                  <Button variant="secondary" onClick={() => setSelectedId(null)}>Close</Button>
                </div>
              </div>
            )}
            {selectedEdge && (
              <div className="absolute bottom-4 left-4 w-80 rounded-xl border border-slate-200 bg-white p-4 shadow-lg dark:border-slate-700 dark:bg-slate-900">
                <div className="flex items-start justify-between gap-2">
                  <p className="font-semibold">Link evidence</p>
                  <button
                    type="button"
                    onClick={() => setSelectedEdgeId(null)}
                    aria-label="Close link evidence"
                    className="rounded px-2 py-1 text-lg leading-none text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
                  >
                    ×
                  </button>
                </div>
                <dl className="mt-2 space-y-1.5 text-sm">
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Link</dt>
                    <dd className="font-medium">{selectedEdge.label || `${selectedEdge.from} → ${selectedEdge.to}`}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Honesty</dt>
                    <dd className="font-medium">{selectedEdge.linkType ?? '—'}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Kind</dt>
                    <dd className="font-medium">{selectedEdge.kind}</dd>
                  </div>
                </dl>
                <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                  Confirmed = CDP/LLDP advertisement or FDB entry. Inferred = same subnet + ARP only. Observed = flow only — never upgrades a link.
                </p>
              </div>
            )}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-4 border-t border-slate-200 px-5 py-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-300">
          <span className="font-semibold">Legend:</span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-teal-600" aria-hidden="true" />
            Confirmed — CDP/LLDP or FDB (solid)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-slate-400" style={{ borderTop: '2px dashed #94a3b8' }} aria-hidden="true" />
            Inferred — ARP only (dashed, muted)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-slate-400" style={{ borderTop: '2px dotted #94a3b8' }} aria-hidden="true" />
            Observed — flow only (dotted)
          </span>
          {display.colour_by === 'score'
            ? (Object.keys(SCORE_COLORS) as (keyof typeof SCORE_COLORS)[]).map((b) => (
              <span key={b} className="inline-flex items-center gap-1.5">
                <span className="inline-block h-3 w-3 rounded-full" style={{ backgroundColor: SCORE_COLORS[b] }} aria-hidden="true" />
                Score {SCORE_LABELS[b]} ({b === 'good' ? '80–100' : b === 'fair' ? '60–79' : b === 'poor' ? '40–59' : '0–39'})
              </span>
            ))
            : legendRows.map((row) => (
              <span key={row.value} className="inline-flex items-center gap-1.5">
                <span className="inline-flex h-4 w-4 items-center justify-center rounded-full text-[9px] font-bold text-white"
                  style={{ backgroundColor: row.colour }} aria-hidden="true">{row.marker}</span>
                {row.value} ({row.count})
              </span>
            ))}
          <span className="inline-flex items-center gap-2">
            {(Object.keys(DEVICE_TYPE_LABELS) as DeviceType[]).map((t) => (
              <span key={t} className="inline-flex items-center gap-1">
                <span className="inline-flex h-4 w-4 items-center justify-center rounded-full bg-slate-500">
                  <svg viewBox="0 0 24 24" className="h-3 w-3"><NodeIcon type={t} variant={iconSet} /></svg>
                </span>
                {DEVICE_TYPE_LABELS[t]}
              </span>
            ))}
          </span>
          <span>Node size = open-port count · dashed outline = not active · device type is inferred from OS / vendor / open services · expanded nodes are session-only and reset on reload</span>
        </div>
      </Card>
      {data.edges.length === 0 && data.nodes.length > 1 && (
        <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
          No links to show: no two devices share a /24 subnet or a service on the same port. Nodes are shown unlinked — no links are invented.
        </p>
      )}
        </>
      )}
    </div>
  )
}

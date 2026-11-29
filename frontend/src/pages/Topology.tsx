/** Topology — force-directed network map (A4 rebuild, 2026-11-28).
 *
 * Replaces the old hand-rolled static ring SVG with a live
 * d3-force simulation (see components/ForceGraph.tsx): nodes are
 * freely draggable and stay where dropped, links follow the nodes
 * as the simulation runs, pan/zoom, fit-to-screen and reset layout.
 * Nodes carry an OS/vendor-type icon (server, switch/router,
 * printer, workstation, mobile, IoT, unknown — inline SVG, no
 * emoji) and an inferred device type from the backend classifier.
 *
 * Edges are HONEST — built by GET /topology from real data only:
 * "same subnet" links devices in the same /24; "shares
 * <service>:<port>" links devices with the same service open on
 * the same port. Devices with neither appear unlinked, and the page
 * states what edges mean. Nothing here invents a link.
 *
 * Export: PNG (rasterised current view), SVG (the live SVG as-is)
 * and JSON (nodes with positions + edges).
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, buildQuery, getErrorMessage } from '../api/client'
import type { AssetClass, DeviceType, TagInfo, TopologyEdge, TopologyNode, TopologyResponse } from '../api/types'
import { DEVICE_TYPE_LABELS } from '../api/types'
import { Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { SCORE_COLORS, SCORE_LABELS, ScoreBadge, scoreBand } from '../components/Posture'
import ForceGraph, { NodeIcon } from '../components/ForceGraph'
import type { ForceGraphHandle, GraphEdge, GraphNode } from '../components/ForceGraph'

const POLL_MS = 30000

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

export default function Topology() {
  const navigate = useNavigate()
  const [data, setData] = useState<TopologyResponse | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState('')
  const [statusFilter, setStatusFilter] = useState('')
  const [subnetFilter, setSubnetFilter] = useState('')
  // A10: server-side class/tag filters (GET /topology?asset_class=&tag=).
  const [classFilter, setClassFilter] = useState('')
  const [tagFilter, setTagFilter] = useState('')
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [live, setLive] = useState(true)
  const [showLabels, setShowLabels] = useState(true)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const svgRef = useRef<SVGSVGElement>(null)
  const graphRef = useRef<ForceGraphHandle>(null)

  const load = useCallback(async (initial: boolean) => {
    try {
      const d = await api.get<TopologyResponse>(
        `/topology${buildQuery({ asset_class: classFilter || undefined, tag: tagFilter || undefined })}`,
      )
      setData(d)
      setLastUpdated(new Date())
    } catch (e) {
      if (initial) setError(getErrorMessage(e))
      // On a poll failure keep the old graph and try again next tick.
    } finally {
      if (initial) setLoading(false)
    }
  }, [classFilter, tagFilter])

  useEffect(() => {
    load(true)
  }, [load])

  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
  }, [])

  // Live refresh: poll, but never disturb pan/zoom/drag positions —
  // ForceGraph reuses simulation nodes keyed by device id.
  useEffect(() => {
    if (!live) return
    const t = window.setInterval(() => {
      if (!document.hidden) load(false)
    }, POLL_MS)
    return () => window.clearInterval(t)
  }, [live, load])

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

  const visibleNodes: TopologyNode[] = useMemo(() => {
    const q = search.trim().toLowerCase()
    return (data?.nodes || []).filter((n) => {
      if (q && !(n.ip.toLowerCase().includes(q) || (n.hostname || '').toLowerCase().includes(q))) return false
      if (typeFilter && (n.device_type || 'unknown') !== typeFilter) return false
      if (statusFilter && n.status !== statusFilter) return false
      if (subnetFilter && n.subnet !== subnetFilter) return false
      return true
    })
  }, [data, search, typeFilter, statusFilter, subnetFilter])

  const graphNodes: GraphNode[] = useMemo(
    () =>
      visibleNodes.map((n) => ({
        id: String(n.id),
        label: n.ip,
        sublabel: n.hostname || null,
        deviceType: (n.device_type || 'unknown') as DeviceType,
        color: nodeColor(n),
        radius: 12 + Math.min(n.open_ports, 20) * 1.1,
        inactive: n.status !== 'active',
      })),
    [visibleNodes],
  )

  const graphEdges: GraphEdge[] = useMemo(() => {
    const visibleIds = new Set(visibleNodes.map((n) => String(n.id)))
    return (data?.edges || [])
      .filter((e: TopologyEdge) => visibleIds.has(String(e.from)) && visibleIds.has(String(e.to)))
      .map((e: TopologyEdge, i: number) => ({
        id: `${e.from}-${e.to}-${i}`,
        from: String(e.from),
        to: String(e.to),
        kind: e.kind,
        label: e.label,
      }))
  }, [data, visibleNodes])

  const byId = useMemo(() => new Map(visibleNodes.map((n) => [String(n.id), n])), [visibleNodes])
  const selected = selectedId ? byId.get(selectedId) : undefined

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
      nodes: visibleNodes.map((n) => ({
        id: String(n.id),
        ip: n.ip,
        hostname: n.hostname,
        os_name: n.os_name,
        mac_vendor: n.mac_vendor,
        device_type: n.device_type || 'unknown',
        status: n.status,
        subnet: n.subnet,
        open_ports: n.open_ports,
        score: n.score,
        band: n.band ?? scoreBand(n.score),
        x: positions[String(n.id)]?.x ?? null,
        y: positions[String(n.id)]?.y ?? null,
      })),
      edges: (data?.edges || [])
        .filter((e: TopologyEdge) => byId.has(String(e.from)) && byId.has(String(e.to)))
        .map((e: TopologyEdge) => ({ from: String(e.from), to: String(e.to), kind: e.kind, label: e.label })),
      edge_meaning: data?.edge_meaning,
    }
    download(
      `mosnic-topology-${new Date().toISOString().slice(0, 10)}.json`,
      new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }),
    )
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Topology" sub="Network map" />
        <Skeleton className="mt-4 h-[560px]" />
      </div>
    )
  }
  if (error || !data) return <ErrorBox message={error || 'Could not load topology'} onRetry={() => window.location.reload()} />

  return (
    <div>
      <PageHeader
        title="Topology"
        sub={`${data.nodes.length} device${data.nodes.length === 1 ? '' : 's'} · ${data.edges.length} link${data.edges.length === 1 ? '' : 's'} · force-directed graph`}
      />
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
            placeholder="Search IP or hostname…"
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
          {/* A10: server-side class/tag filters. */}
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
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-600 dark:text-slate-300">
            <input
              type="checkbox"
              checked={showLabels}
              onChange={(e) => setShowLabels(e.target.checked)}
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
          <Button variant="secondary" onClick={() => load(false)}>Refresh now</Button>
          {lastUpdated && (
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Updated {lastUpdated.toLocaleTimeString()}
            </span>
          )}
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Drag a node to move it (it stays put) · drag background to pan · scroll to zoom · click a node for details · double-click for host detail
          </span>
        </div>
        {data.nodes.length === 0 ? (
          <EmptyState
            title="No devices to map yet"
            sub="Run a scan first — discovered devices will appear here, grouped by subnet."
          />
        ) : visibleNodes.length === 0 ? (
          <EmptyState title="No devices match the filters" sub="Clear the search or filters to see the full map." />
        ) : (
          <div className="relative">
            <ForceGraph
              ref={graphRef}
              svgRef={svgRef}
              nodes={graphNodes}
              edges={graphEdges}
              showLabels={showLabels}
              selectedId={selectedId}
              onNodeClick={(id) => setSelectedId(id)}
              onNodeDoubleClick={(id) => navigate(`/devices/${id}`)}
            />
            {selected && (
              <div className="absolute right-4 top-4 w-72 rounded-xl border border-slate-200 bg-white p-4 shadow-lg dark:border-slate-700 dark:bg-slate-900">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <p className="font-semibold">{selected.hostname || selected.ip}</p>
                    <p className="font-mono text-sm text-slate-500 dark:text-slate-400">{selected.ip}</p>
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
                    <dd className="font-medium">{selected.status}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Device type</dt>
                    <dd className="font-medium">
                      {DEVICE_TYPE_LABELS[(selected.device_type || 'unknown') as DeviceType] || selected.device_type}
                      <span className="ml-1 text-xs text-slate-500">(inferred)</span>
                    </dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Operating system</dt>
                    <dd className="font-medium">{selected.os_name || 'Unknown'}</dd>
                  </div>
                  {selected.mac_vendor && (
                    <div className="flex justify-between gap-2">
                      <dt className="text-slate-500 dark:text-slate-400">Vendor</dt>
                      <dd className="font-medium">{selected.mac_vendor}</dd>
                    </div>
                  )}
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Subnet</dt>
                    <dd className="font-mono font-medium">{selected.subnet}</dd>
                  </div>
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Open ports</dt>
                    <dd className="font-medium">{selected.open_ports}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Posture score</dt>
                    <dd><ScoreBadge score={selected.score} band={selected.band} /></dd>
                  </div>
                </dl>
                <div className="mt-4 flex gap-2">
                  <Button onClick={() => navigate(`/devices/${selected.id}`)}>Open host detail</Button>
                  <Button variant="secondary" onClick={() => setSelectedId(null)}>Close</Button>
                </div>
              </div>
            )}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-4 border-t border-slate-200 px-5 py-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-300">
          <span className="font-semibold">Legend:</span>
          {(Object.keys(SCORE_COLORS) as (keyof typeof SCORE_COLORS)[]).map((b) => (
            <span key={b} className="inline-flex items-center gap-1.5">
              <span className="inline-block h-3 w-3 rounded-full" style={{ backgroundColor: SCORE_COLORS[b] }} aria-hidden="true" />
              Score {SCORE_LABELS[b]} ({b === 'good' ? '80–100' : b === 'fair' ? '60–79' : b === 'poor' ? '40–59' : '0–39'})
            </span>
          ))}
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-slate-400" style={{ borderTop: '2px dashed #94a3b8' }} aria-hidden="true" />
            Same subnet (/24)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-5 bg-teal-600" aria-hidden="true" />
            Shares a service:port
          </span>
          <span className="inline-flex items-center gap-2">
            {(Object.keys(DEVICE_TYPE_LABELS) as DeviceType[]).map((t) => (
              <span key={t} className="inline-flex items-center gap-1">
                <span className="inline-flex h-4 w-4 items-center justify-center rounded-full bg-slate-500">
                  <svg viewBox="0 0 24 24" className="h-3 w-3"><NodeIcon type={t} /></svg>
                </span>
                {DEVICE_TYPE_LABELS[t]}
              </span>
            ))}
          </span>
          <span>Node size = open-port count · dashed outline = not active · device type is inferred from OS / vendor / open services</span>
        </div>
      </Card>
      {data.edges.length === 0 && data.nodes.length > 1 && (
        <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
          No links to show: no two devices share a /24 subnet or a service on the same port. Nodes are shown unlinked — no links are invented.
        </p>
      )}
    </div>
  )
}

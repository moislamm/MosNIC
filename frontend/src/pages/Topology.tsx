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
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, buildQuery, getErrorMessage } from '../api/client'
import type { AssetClass, DeviceType, TagInfo, TopologyEdge, TopologyNode, TopologyResponse } from '../api/types'
import { DEVICE_TYPE_LABELS } from '../api/types'
import { Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { SCORE_COLORS, SCORE_LABELS, ScoreBadge, scoreBand } from '../components/Posture'
import ForceGraph, { NodeIcon, type GraphLayout, type GraphEdge, type GraphNode, type LinkHonesty } from '../components/ForceGraph'
import DateRangePicker from '../components/DateRangePicker'
import type { ForceGraphHandle } from '../components/ForceGraph'
import { getTopologyChildren, type TopologyChildEdge, type TopologyChildNode } from '../api/discovery'
import { storedIconSet, type IconSetId } from '../theme'

const POLL_MS = 30000
const NODE_CAP = 200

type TopologyView = 'l2' | 'l3' | 'combined'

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

  const load = useCallback(async (initial: boolean) => {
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
      })
      .catch(() => undefined)
  }, [])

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
    const q = search.trim().toLowerCase()
    return (data?.nodes || []).filter((n) => {
      if (q && !(n.ip.toLowerCase().includes(q) || (n.hostname || '').toLowerCase().includes(q))) return false
      if (typeFilter && (n.device_type || 'unknown') !== typeFilter) return false
      if (statusFilter && n.status !== statusFilter) return false
      if (subnetFilter && n.subnet !== subnetFilter) return false
      if (vlanFilter) {
        const v = (n as unknown as Record<string, unknown>).vlans
        if (!Array.isArray(v) || !v.map(String).includes(vlanFilter)) return false
      }
      return true
    })
  }, [data, search, typeFilter, statusFilter, subnetFilter, vlanFilter])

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
        return {
          id: String(n.id),
          label: child.label || node.ip || String(n.id),
          sublabel: child.sublabel ?? node.hostname ?? null,
          deviceType: ((child.device_type || child.deviceType || node.device_type || 'unknown') as DeviceType),
          color: isBase ? nodeColor(node) : (typeof child.color === 'string' ? child.color : '#64748b'),
          radius: typeof child.radius === 'number' ? child.radius : 12 + Math.min(node.open_ports ?? 0, 20) * 1.1,
          inactive: node.status !== undefined ? node.status !== 'active' : false,
          tooltip: isBase ? nodeTooltip(node) : `${child.label || ''}${child.sublabel ? ` — ${child.sublabel}` : ''}\nType: ${child.device_type || child.deviceType || 'unknown'}\nClick for details · double-click to expand`,
        }
      }),
    [allNodes],
  )

  const graphEdges: GraphEdge[] = useMemo(() => {
    const visibleIds = new Set(allNodes.map((n) => String(n.id)))
    const base: GraphEdge[] = (data?.edges || [])
      .filter((e: TopologyEdge) => visibleIds.has(String(e.from)) && visibleIds.has(String(e.to)))
      .filter((e: TopologyEdge) => {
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
  }, [data, allNodes, expanded, methodFilter])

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

  if (loading) {
    return (
      <div>
        <PageHeader title="Topology" sub="Network map"
          actions={<HelpGuideLink guideId="topology" />}
        />
        <Skeleton className="mt-4 h-[560px]" />
      </div>
    )
  }
  if (error || !data) return <ErrorBox message={error || 'Could not load topology'} onRetry={() => window.location.reload()} />

  return (
    <div>
      <PageHeader
        title="Topology"
        sub={`${totalNodes} device${totalNodes === 1 ? '' : 's'} · ${graphEdges.length} link${graphEdges.length === 1 ? '' : 's'} · ${view === 'l2' ? 'Layer 2' : view === 'l3' ? 'Layer 3' : 'Combined'} view`}
        actions={<><HelpGuideLink guideId="topology" />{
          <div className="flex flex-wrap gap-2" role="group" aria-label="Topology view">
            {(['combined', 'l2', 'l3'] as TopologyView[]).map((v) => (
              <Button
                key={v}
                variant={view === v ? 'primary' : 'secondary'}
                onClick={() => setView(v)}
                aria-pressed={view === v}
              >
                {v === 'combined' ? 'Combined' : v === 'l2' ? 'L2' : 'L3'}
              </Button>
            ))}
          </div>
        }</>}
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
          {(Object.keys(SCORE_COLORS) as (keyof typeof SCORE_COLORS)[]).map((b) => (
            <span key={b} className="inline-flex items-center gap-1.5">
              <span className="inline-block h-3 w-3 rounded-full" style={{ backgroundColor: SCORE_COLORS[b] }} aria-hidden="true" />
              Score {SCORE_LABELS[b]} ({b === 'good' ? '80–100' : b === 'fair' ? '60–79' : b === 'poor' ? '40–59' : '0–39'})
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
    </div>
  )
}

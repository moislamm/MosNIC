/** Force-directed network graph (A4 topology rebuild, 2026-11-28).
 *
 * d3-force (12 kB minified) runs the simulation; rendering is plain
 * SVG owned by React. Positions are applied to the DOM directly on
 * each simulation tick (via element refs) instead of through React
 * state, so a 500-node graph does not re-render 60x/second — the sim
 * settles in a few seconds and then stops on its own (alpha decay).
 *
 * Interaction:
 *  - Drag a node: it follows the pointer (fx/fy pinned while held)
 *    and STAYS where dropped — the pin is kept after release, and
 *    the simulation keeps running around it, so links follow fluidly.
 *  - Drag the background to pan; mouse wheel zooms to the cursor.
 *  - Click (no drag) selects a node; double-click opens host detail.
 *  - Positions survive data refreshes: simulation nodes are keyed by
 *    id and reused across renders; only genuinely new devices are
 *    placed (near the centre) and removed ones dropped.
 *
 * Edges come from the parent (GET /topology) and are honest — only
 * same-subnet / shared-service links the backend actually computed.
 * This component never invents links.
 */
import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useRef,
  useState,
} from 'react'
import {
  forceCenter,
  forceCollide,
  forceLink,
  forceManyBody,
  forceSimulation,
  forceX,
  forceY,
} from 'd3-force'
import type { Simulation, SimulationLinkDatum, SimulationNodeDatum } from 'd3-force'
import type { DeviceType } from '../api/types'

export interface GraphNode {
  id: string
  label: string
  sublabel?: string | null
  /** DeviceType for topology nodes; 1.10.0 engine graphs pass their
   *  own kinds here (domain/host/ip/email/url/port/technology/
   *  finding/path/community/...) — see NodeIcon below. */
  deviceType: DeviceType | string
  /** Fill colour (posture band). */
  color: string
  radius: number
  /** Dashed outline when not active. */
  inactive?: boolean
}

export interface GraphEdge {
  id: string
  from: string
  to: string
  kind: 'subnet' | 'service' | string
  label: string
}

export interface ForceGraphHandle {
  /** Current node positions in world coords (for JSON export). */
  getPositions: () => Record<string, { x: number; y: number }>
  fitView: () => void
  resetLayout: () => void
}

interface ForceGraphProps {
  nodes: GraphNode[]
  edges: GraphEdge[]
  showLabels: boolean
  selectedId: string | null
  onNodeClick: (id: string) => void
  onNodeDoubleClick: (id: string) => void
  /** The parent keeps this ref for SVG/PNG export (serialisation). */
  svgRef: React.RefObject<SVGSVGElement>
}

interface SimNode extends SimulationNodeDatum {
  id: string
  datum: GraphNode
}

interface SimLink extends SimulationLinkDatum<SimNode> {
  edge: GraphEdge
}

const WORLD_W = 1000
const WORLD_H = 660
const MIN_ZOOM = 0.25
const MAX_ZOOM = 4
const CLICK_TOLERANCE_PX = 5

/** Inline SVG icons (24x24 box, white fill) per device type. No emoji. */
export function NodeIcon({ type }: { type: DeviceType | string }) {
  const f = '#ffffff'
  switch (type) {
    case 'server':
      return (
        <g fill={f}>
          <rect x="5" y="3" width="14" height="5" rx="1" />
          <rect x="5" y="10" width="14" height="5" rx="1" />
          <rect x="5" y="17" width="14" height="4" rx="1" />
          <circle cx="8" cy="5.5" r="1" fill="#0f172a" />
          <circle cx="8" cy="12.5" r="1" fill="#0f172a" />
          <circle cx="8" cy="19" r="1" fill="#0f172a" />
        </g>
      )
    case 'switch_router':
      return (
        <g fill={f}>
          <rect x="2" y="8" width="20" height="8" rx="2" />
          <path d="M6 4 L9 7 L6 10 Z" />
          <path d="M18 14 L15 17 L18 20 Z" />
          <circle cx="12" cy="12" r="1.4" fill="#0f172a" />
        </g>
      )
    case 'printer':
      return (
        <g fill={f}>
          <rect x="4" y="9" width="16" height="8" rx="1.5" />
          <rect x="7" y="3" width="10" height="5" rx="1" />
          <rect x="7" y="15" width="10" height="6" rx="1" fill="#e2e8f0" />
        </g>
      )
    case 'workstation':
      return (
        <g fill={f}>
          <rect x="3" y="4" width="18" height="12" rx="1.5" />
          <rect x="10" y="17" width="4" height="3" />
          <rect x="7" y="20" width="10" height="1.6" rx="0.8" />
        </g>
      )
    case 'mobile':
      return (
        <g fill={f}>
          <rect x="8" y="2" width="8" height="20" rx="2" />
          <rect x="10" y="19" width="4" height="1.4" rx="0.7" fill="#0f172a" />
        </g>
      )
    case 'iot':
      return (
        <g fill={f}>
          <circle cx="12" cy="10" r="6" />
          <rect x="10" y="17" width="4" height="3" rx="1" />
          <circle cx="12" cy="2.5" r="1.2" />
          <circle cx="4.5" cy="6" r="1.2" />
          <circle cx="19.5" cy="6" r="1.2" />
        </g>
      )
    // --- 1.10.0 engine-graph node kinds (backend/app/services/
    // engine_graph.py KIND_COLORS). Distinct glyphs, same 24x24 box.
    case 'domain':
      return (
        <g fill="none" stroke={f} strokeWidth="1.8">
          <circle cx="12" cy="12" r="8" />
          <ellipse cx="12" cy="12" rx="3.5" ry="8" />
          <path d="M4 12 h16" />
        </g>
      )
    case 'host':
      return (
        <g fill={f}>
          <rect x="3" y="4" width="18" height="12" rx="1.5" />
          <rect x="10" y="17" width="4" height="3" />
          <rect x="7" y="20" width="10" height="1.6" rx="0.8" />
        </g>
      )
    case 'ip':
      return (
        <text x="12" y="16.5" textAnchor="middle" fontSize="9" fontWeight="800" fill={f}>
          IP
        </text>
      )
    case 'email':
      return (
        <text x="12" y="17" textAnchor="middle" fontSize="14" fontWeight="700" fill={f}>
          @
        </text>
      )
    case 'url':
      return (
        <g fill="none" stroke={f} strokeWidth="1.8">
          <circle cx="9" cy="15" r="3.5" />
          <circle cx="15" cy="9" r="3.5" />
          <path d="M11.5 12.5 l1 -1" />
        </g>
      )
    case 'port':
      return (
        <g fill={f}>
          <rect x="8" y="9" width="8" height="10" rx="1.5" />
          <rect x="9.5" y="4" width="1.8" height="5" />
          <rect x="12.7" y="4" width="1.8" height="5" />
        </g>
      )
    case 'technology':
      return (
        <g fill={f}>
          <circle cx="12" cy="12" r="5" />
          <rect x="11" y="2" width="2" height="4" rx="1" />
          <rect x="11" y="18" width="2" height="4" rx="1" />
          <rect x="2" y="11" width="4" height="2" rx="1" />
          <rect x="18" y="11" width="4" height="2" rx="1" />
        </g>
      )
    case 'finding':
      return (
        <g fill={f}>
          <path d="M12 3 L21 20 L3 20 Z" />
          <rect x="11.2" y="9" width="1.6" height="6" fill="#dc2626" />
          <circle cx="12" cy="17.5" r="1" fill="#dc2626" />
        </g>
      )
    case 'path':
      return (
        <g fill={f}>
          <path d="M3 6 h6 l2 2 h10 v11 a1.5 1.5 0 0 1 -1.5 1.5 h-15 a1.5 1.5 0 0 1 -1.5 -1.5 z" />
        </g>
      )
    case 'community':
      return (
        <g fill={f}>
          <circle cx="8" cy="12" r="4.5" />
          <circle cx="8" cy="12" r="1.6" fill="#dc2626" />
          <rect x="11" y="10.8" width="9" height="2.4" rx="1" />
          <rect x="17" y="13" width="1.8" height="3" />
          <rect x="20" y="13" width="1.8" height="3" />
        </g>
      )
    case 'param':
      return (
        <text x="12" y="17" textAnchor="middle" fontSize="15" fontWeight="700" fill={f}>
          ?
        </text>
      )
    case 'oid':
      return (
        <g fill={f}>
          <rect x="5" y="5" width="14" height="2" rx="1" />
          <rect x="5" y="11" width="14" height="2" rx="1" />
          <rect x="5" y="17" width="9" height="2" rx="1" />
        </g>
      )
    case 'vhost':
      return (
        <g fill="none" stroke={f} strokeWidth="1.8">
          <rect x="4" y="5" width="16" height="6" rx="1" />
          <rect x="4" y="13" width="16" height="6" rx="1" />
        </g>
      )
    case 'asn':
      return (
        <g fill={f}>
          <rect x="5" y="4" width="14" height="17" rx="1" />
          <rect x="8" y="8" width="2.5" height="2.5" fill="#64748b" />
          <rect x="13.5" y="8" width="2.5" height="2.5" fill="#64748b" />
          <rect x="8" y="13" width="2.5" height="2.5" fill="#64748b" />
          <rect x="13.5" y="13" width="2.5" height="2.5" fill="#64748b" />
        </g>
      )
    case 'name':
      return (
        <g fill={f}>
          <circle cx="12" cy="8" r="4" />
          <path d="M4 21 c0 -4.5 3.5 -7 8 -7 s8 2.5 8 7 z" />
        </g>
      )
    default:
      return (
        <text x="12" y="17" textAnchor="middle" fontSize="15" fontWeight="700" fill={f}>
          ?
        </text>
      )
  }
}

const ForceGraph = forwardRef<ForceGraphHandle, ForceGraphProps>(function ForceGraph(
  { nodes, edges, showLabels, selectedId, onNodeClick, onNodeDoubleClick, svgRef },
  ref,
) {
  const [transform, setTransform] = useState({ k: 1, x: 0, y: 0 })
  const simRef = useRef<Simulation<SimNode, SimLink> | null>(null)
  const simNodesRef = useRef<Map<string, SimNode>>(new Map())
  const nodeElsRef = useRef<Map<string, SVGGElement>>(new Map())
  const edgeElsRef = useRef<Map<string, SVGLineElement>>(new Map())
  const edgeLabelElsRef = useRef<Map<string, SVGTextElement>>(new Map())
  const dragRef = useRef<{
    kind: 'pan' | 'node'
    px: number
    py: number
    tx: number
    ty: number
    node?: SimNode
    startX?: number
    startY?: number
    moved: boolean
  } | null>(null)
  const transformRef = useRef(transform)
  transformRef.current = transform

  /** Apply current simulation positions straight to the DOM. */
  const applyPositions = useCallback(() => {
    for (const sn of simNodesRef.current.values()) {
      const el = nodeElsRef.current.get(sn.id)
      if (el && sn.x !== undefined && sn.y !== undefined) {
        el.setAttribute('transform', `translate(${sn.x} ${sn.y})`)
      }
    }
    const sim = simRef.current
    if (!sim) return
    for (const link of (sim.force('link') as ReturnType<typeof forceLink<SimNode, SimLink>> | null)?.links() || []) {
      const a = link.source as SimNode
      const b = link.target as SimNode
      const el = edgeElsRef.current.get(link.edge.id)
      if (el && a.x !== undefined && a.y !== undefined && b.x !== undefined && b.y !== undefined) {
        el.setAttribute('x1', String(a.x))
        el.setAttribute('y1', String(a.y))
        el.setAttribute('x2', String(b.x))
        el.setAttribute('y2', String(b.y))
      }
      const lab = edgeLabelElsRef.current.get(link.edge.id)
      if (lab && a.x !== undefined && a.y !== undefined && b.x !== undefined && b.y !== undefined) {
        lab.setAttribute('x', String((a.x + b.x) / 2))
        lab.setAttribute('y', String((a.y + b.y) / 2 - 4))
      }
    }
  }, [])

  // (Re)build / reconcile the simulation when the visible graph changes.
  useEffect(() => {
    const byId = simNodesRef.current
    const seen = new Set<string>()
    const list: SimNode[] = []
    nodes.forEach((n, i) => {
      seen.add(n.id)
      let sn = byId.get(n.id)
      if (!sn) {
        // New node: start on a ring near the centre; the sim spreads it.
        const angle = (2 * Math.PI * i) / Math.max(nodes.length, 1)
        sn = {
          id: n.id,
          datum: n,
          x: WORLD_W / 2 + 90 * Math.cos(angle) + (Math.random() - 0.5) * 30,
          y: WORLD_H / 2 + 90 * Math.sin(angle) + (Math.random() - 0.5) * 30,
        }
        byId.set(n.id, sn)
      } else {
        sn.datum = n
      }
      list.push(sn)
    })
    for (const id of [...byId.keys()]) {
      if (!seen.has(id)) byId.delete(id)
    }
    const links: SimLink[] = []
    for (const e of edges) {
      const a = byId.get(e.from)
      const b = byId.get(e.to)
      if (a && b) links.push({ source: a, target: b, edge: e })
    }
    const n = list.length
    let sim = simRef.current
    if (!sim) {
      sim = forceSimulation<SimNode, SimLink>(list)
        .force('link', forceLink<SimNode, SimLink>(links)
          .id((d) => d.id)
          .distance(75)
          .strength((l) => (l.edge.kind === 'service' ? 0.9 : 0.4)))
        .force('charge', forceManyBody().strength(n > 200 ? -60 : -160))
        .force('center', forceCenter(WORLD_W / 2, WORLD_H / 2))
        .force('x', forceX(WORLD_W / 2).strength(0.06))
        .force('y', forceY(WORLD_H / 2).strength(0.06))
        .force('collide', forceCollide<SimNode>().radius((d) => d.datum.radius + 8).strength(0.8))
        .alphaDecay(0.0228)
        .on('tick', applyPositions)
        .on('end', applyPositions)
      simRef.current = sim
    } else {
      sim.nodes(list)
      const linkForce = sim.force('link') as ReturnType<typeof forceLink<SimNode, SimLink>>
      linkForce.links(links)
      const charge = sim.force('charge') as ReturnType<typeof forceManyBody>
      charge.strength(n > 200 ? -60 : -160)
      const collide = sim.force('collide') as ReturnType<typeof forceCollide<SimNode>>
      collide.radius((d: SimNode) => d.datum.radius + 8)
      sim.alpha(Math.max(sim.alpha(), 0.5)).restart()
    }
    applyPositions()
    return () => {
      // Do not stop the sim on unmount cleanup of this effect — the
      // same sim is reused across data changes; it is stopped on
      // component unmount below.
    }
  }, [nodes, edges, applyPositions])

  // Stop the simulation on unmount.
  useEffect(() => {
    return () => {
      simRef.current?.stop()
    }
  }, [])

  // Wheel zoom to the cursor (native listener: React onWheel is passive).
  useEffect(() => {
    const el = svgRef.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      e.preventDefault()
      const rect = el.getBoundingClientRect()
      const mx = e.clientX - rect.left
      const my = e.clientY - rect.top
      const factor = e.deltaY < 0 ? 1.15 : 1 / 1.15
      setTransform((t) => {
        const k = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, t.k * factor))
        const wx = (mx - t.x) / t.k
        const wy = (my - t.y) / t.k
        return { k, x: mx - wx * k, y: my - wy * k }
      })
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [svgRef])

  const fitView = useCallback(() => {
    const pts = [...simNodesRef.current.values()].filter(
      (s) => s.x !== undefined && s.y !== undefined,
    ) as { x: number; y: number }[]
    const el = svgRef.current
    if (!el) return
    if (pts.length === 0) {
      setTransform({ k: 1, x: 0, y: 0 })
      return
    }
    const rect = el.getBoundingClientRect()
    const pad = 60
    const minX = Math.min(...pts.map((p) => p.x)) - pad
    const maxX = Math.max(...pts.map((p) => p.x)) + pad
    const minY = Math.min(...pts.map((p) => p.y)) - pad
    const maxY = Math.max(...pts.map((p) => p.y)) + pad
    const k = Math.min(
      MAX_ZOOM,
      Math.max(MIN_ZOOM, Math.min(rect.width / Math.max(maxX - minX, 1), rect.height / Math.max(maxY - minY, 1))),
    )
    setTransform({
      k,
      x: (rect.width - (maxX - minX) * k) / 2 - minX * k,
      y: (rect.height - (maxY - minY) * k) / 2 - minY * k,
    })
  }, [svgRef])

  const resetLayout = useCallback(() => {
    for (const sn of simNodesRef.current.values()) {
      sn.fx = undefined
      sn.fy = undefined
    }
    simRef.current?.alpha(1).restart()
    setTransform({ k: 1, x: 0, y: 0 })
  }, [])

  useImperativeHandle(ref, () => ({
    getPositions: () => {
      const out: Record<string, { x: number; y: number }> = {}
      for (const sn of simNodesRef.current.values()) {
        if (sn.x !== undefined && sn.y !== undefined) out[sn.id] = { x: sn.x, y: sn.y }
      }
      return out
    },
    fitView,
    resetLayout,
  }), [fitView, resetLayout])

  function zoom(f: number) {
    setTransform((t) => ({ ...t, k: Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, t.k * f)) }))
  }

  function onBackgroundPointerDown(e: React.PointerEvent) {
    dragRef.current = { kind: 'pan', px: e.clientX, py: e.clientY, tx: transform.x, ty: transform.y, moved: false }
    ;(e.currentTarget as Element).setPointerCapture?.(e.pointerId)
  }

  function onNodePointerDown(e: React.PointerEvent, sn: SimNode) {
    e.stopPropagation()
    dragRef.current = {
      kind: 'node', px: e.clientX, py: e.clientY,
      tx: 0, ty: 0, node: sn,
      startX: sn.x ?? WORLD_W / 2, startY: sn.y ?? WORLD_H / 2, moved: false,
    }
    // Pin the node at its current spot and reheat the sim so its links
    // follow fluidly while it is dragged.
    sn.fx = sn.x
    sn.fy = sn.y
    simRef.current?.alphaTarget(0.3).restart()
    ;(e.currentTarget as Element).setPointerCapture?.(e.pointerId)
  }

  function onPointerMove(e: React.PointerEvent) {
    const d = dragRef.current
    if (!d) return
    if (d.kind === 'pan') {
      if (Math.abs(e.clientX - d.px) > 2 || Math.abs(e.clientY - d.py) > 2) d.moved = true
      setTransform((t) => ({ ...t, x: d.tx + (e.clientX - d.px), y: d.ty + (e.clientY - d.py) }))
      return
    }
    const sn = d.node
    if (!sn) return
    const k = transformRef.current.k
    const dx = (e.clientX - d.px) / k
    const dy = (e.clientY - d.py) / k
    if (Math.abs(e.clientX - d.px) > CLICK_TOLERANCE_PX || Math.abs(e.clientY - d.py) > CLICK_TOLERANCE_PX) d.moved = true
    if (d.moved) {
      sn.fx = (d.startX ?? 0) + dx
      sn.fy = (d.startY ?? 0) + dy
      sn.x = sn.fx
      sn.y = sn.fy
      applyPositions()
    }
  }

  function onPointerUp() {
    const d = dragRef.current
    dragRef.current = null
    if (!d) return
    if (d.kind === 'node') {
      simRef.current?.alphaTarget(0)
      // fx/fy are deliberately LEFT pinned: a dropped node stays
      // where it was dropped. resetLayout() clears the pins.
      if (!d.moved && d.node) onNodeClick(d.node.id)
    }
  }

  const byId = new Map(nodes.map((n) => [n.id, n]))

  return (
    <div className="relative">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${WORLD_W} ${WORLD_H}`}
        className="h-[560px] w-full touch-none select-none"
        role="img"
        aria-label="Network topology graph — force-directed, drag nodes to rearrange"
        onPointerDown={onBackgroundPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerLeave={onPointerUp}
      >
        <g transform={`translate(${transform.x} ${transform.y}) scale(${transform.k})`}>
          {edges.map((e) => {
            const a = byId.get(e.from)
            const b = byId.get(e.to)
            if (!a || !b) return null
            const snA = simNodesRef.current.get(e.from)
            const snB = simNodesRef.current.get(e.to)
            return (
              <g key={e.id}>
                <line
                  ref={(el) => {
                    if (el) edgeElsRef.current.set(e.id, el)
                    else edgeElsRef.current.delete(e.id)
                  }}
                  x1={snA?.x ?? WORLD_W / 2}
                  y1={snA?.y ?? WORLD_H / 2}
                  x2={snB?.x ?? WORLD_W / 2}
                  y2={snB?.y ?? WORLD_H / 2}
                  stroke={e.kind === 'service' ? '#0d9488' : e.kind === 'neighbour' ? '#7c3aed' : '#94a3b8'}
                  strokeWidth={e.kind === 'service' || e.kind === 'neighbour' ? 2 : 1}
                  strokeDasharray={e.kind === 'subnet' ? '5 4' : undefined}
                  opacity={0.7}
                >
                  <title>{e.label}</title>
                </line>
                {/* Edge labels: 'service' edges (topology) AND engine
                 *  edge kinds (subdomain / resolves / email /
                 *  technology / ...) render their label when labels
                 *  are on. 'subnet' edges never render a label (as
                 *  before — the Topology page passes subnet labels
                 *  that must stay hidden). */}
                {showLabels && e.kind !== 'subnet' && e.label && (
                  <text
                    ref={(el) => {
                      if (el) edgeLabelElsRef.current.set(e.id, el)
                      else edgeLabelElsRef.current.delete(e.id)
                    }}
                    x={((snA?.x ?? 0) + (snB?.x ?? 0)) / 2}
                    y={((snA?.y ?? 0) + (snB?.y ?? 0)) / 2 - 4}
                    textAnchor="middle"
                    fontSize={10}
                    fill={e.kind === 'service' ? '#0d9488' : '#475569'}
                  >
                    {e.label}
                  </text>
                )}
              </g>
            )
          })}
          {nodes.map((n) => {
            const sn = simNodesRef.current.get(n.id)
            const isSelected = selectedId === n.id
            return (
              <g
                key={n.id}
                ref={(el) => {
                  if (el) nodeElsRef.current.set(n.id, el)
                  else nodeElsRef.current.delete(n.id)
                }}
                transform={`translate(${sn?.x ?? WORLD_W / 2} ${sn?.y ?? WORLD_H / 2})`}
                onPointerDown={(e) => {
                  const s = simNodesRef.current.get(n.id)
                  if (s) onNodePointerDown(e, s)
                }}
                onDoubleClick={() => onNodeDoubleClick(n.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    onNodeClick(n.id)
                  }
                }}
                className="cursor-grab active:cursor-grabbing"
                role="button"
                tabIndex={0}
                aria-label={`${n.label}, ${n.deviceType}, ${n.sublabel || ''}`}
              >
                <title>
                  {n.label}
                  {n.sublabel ? ` — ${n.sublabel}` : ''}
                  {`\nType: ${n.deviceType} (inferred)\nClick for details · double-click for host detail`}
                </title>
                <circle
                  r={n.radius}
                  fill={n.color}
                  fillOpacity={isSelected ? 1 : 0.85}
                  stroke={isSelected ? '#0f172a' : n.inactive ? '#94a3b8' : '#0f172a'}
                  strokeWidth={isSelected ? 3.5 : 1.5}
                  strokeDasharray={n.inactive ? '4 3' : undefined}
                />
                <g transform={`translate(-8 -8) scale(${16 / 24})`}>
                  <NodeIcon type={n.deviceType} />
                </g>
                {showLabels && (
                  <>
                    <text y={n.radius + 14} textAnchor="middle" fontSize={11} fontWeight={600} fill="#334155">
                      {n.label}
                    </text>
                    {n.sublabel && (
                      <text y={-n.radius - 6} textAnchor="middle" fontSize={10} fill="#64748b">
                        {n.sublabel}
                      </text>
                    )}
                  </>
                )}
              </g>
            )
          })}
        </g>
      </svg>
      <div className="absolute left-4 top-3 flex gap-2">
        <button
          type="button"
          onClick={() => zoom(1.25)}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-sm shadow-sm dark:border-slate-700 dark:bg-slate-900"
          aria-label="Zoom in"
        >
          +
        </button>
        <button
          type="button"
          onClick={() => zoom(1 / 1.25)}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-sm shadow-sm dark:border-slate-700 dark:bg-slate-900"
          aria-label="Zoom out"
        >
          −
        </button>
        <button
          type="button"
          onClick={fitView}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-sm shadow-sm dark:border-slate-700 dark:bg-slate-900"
        >
          Fit to screen
        </button>
        <button
          type="button"
          onClick={resetLayout}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-sm shadow-sm dark:border-slate-700 dark:bg-slate-900"
        >
          Reset layout
        </button>
      </div>
    </div>
  )
})

export default ForceGraph

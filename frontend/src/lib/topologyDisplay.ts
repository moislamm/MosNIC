export type TopologyDisplayPreset =
  | 'default' | 'inventory' | 'risk' | 'services' | 'discovery' | 'custom'
export type TopologyLabelField =
  | 'ip' | 'hostname' | 'hostname_ip' | 'vendor' | 'mac' | 'subnet'
  | 'status' | 'class' | 'site' | 'os' | 'vulnerability' | 'services'
export type TopologySublabelField =
  | 'hostname' | 'ip' | 'vendor' | 'mac' | 'subnet' | 'os' | 'status'
  | 'class' | 'site' | 'source' | 'scan_profile' | 'vulnerability'
  | 'services' | 'none'
export type TopologyDimension =
  | 'score' | 'status' | 'subnet' | 'vendor' | 'device_class'
  | 'device_type' | 'os' | 'site' | 'vulnerability' | 'kev' | 'source'
  | 'scan_profile' | 'service'
export type TopologyGroupDimension = 'none' | Exclude<TopologyDimension, 'score'>
export type TopologyBadge =
  | 'vulnerability' | 'kev' | 'ports' | 'services' | 'status' | 'source'
  | 'class' | 'site' | 'drift'

export interface TopologyDisplayFilters {
  search: string
  subnet: string
  vendor: string
  mac: string
  scan_id: string
  profile: string
  source: string
  severity: string
  device_class: string
  status: string
  site: string
  os: string
  port: string
  service: string
  vlan: string
  method: string
  kev_only: boolean
  min_vulnerabilities: number
}

export interface TopologyDisplayOptions {
  preset: TopologyDisplayPreset
  label_field: TopologyLabelField
  sublabel_field: TopologySublabelField
  colour_by: TopologyDimension
  group_by: TopologyGroupDimension
  badges: TopologyBadge[]
  layers: {
    labels: boolean
    badges: boolean
    edges: boolean
    subnet_nodes: boolean
    service_edges: boolean
    neighbour_edges: boolean
    flow_edges: boolean
  }
  filters: TopologyDisplayFilters
}

export const TOPOLOGY_DISPLAY_DEFAULTS: TopologyDisplayOptions = {
  preset: 'default',
  label_field: 'ip',
  sublabel_field: 'hostname',
  colour_by: 'score',
  group_by: 'none',
  badges: ['vulnerability', 'kev'],
  layers: {
    labels: true, badges: true, edges: true, subnet_nodes: true,
    service_edges: true, neighbour_edges: true, flow_edges: true,
  },
  filters: {
    search: '', subnet: '', vendor: '', mac: '', scan_id: '', profile: '',
    source: '', severity: '', device_class: '', status: '', site: '', os: '',
    port: '', service: '', vlan: '', method: '', kev_only: false,
    min_vulnerabilities: 0,
  },
}

const PRESETS: Record<string, Partial<TopologyDisplayOptions>> = {
  inventory: {
    label_field: 'hostname_ip', sublabel_field: 'vendor',
    colour_by: 'device_class', group_by: 'subnet',
    badges: ['status', 'class', 'site'],
  },
  risk: {
    label_field: 'hostname_ip', sublabel_field: 'vulnerability',
    colour_by: 'vulnerability', group_by: 'vulnerability',
    badges: ['vulnerability', 'kev', 'drift'],
  },
  services: {
    label_field: 'ip', sublabel_field: 'services',
    colour_by: 'service', group_by: 'service',
    badges: ['ports', 'services'],
  },
  discovery: {
    label_field: 'hostname_ip', sublabel_field: 'source',
    colour_by: 'source', group_by: 'scan_profile',
    badges: ['source', 'status'],
  },
}

const LABELS = new Set(['ip', 'hostname', 'hostname_ip', 'vendor', 'mac',
  'subnet', 'status', 'class', 'site', 'os', 'vulnerability', 'services'])
const SUBLABELS = new Set(['hostname', 'ip', 'vendor', 'mac', 'subnet', 'os',
  'status', 'class', 'site', 'source', 'scan_profile', 'vulnerability',
  'services', 'none'])
const DIMENSIONS = new Set(['score', 'status', 'subnet', 'vendor',
  'device_class', 'device_type', 'os', 'site', 'vulnerability', 'kev',
  'source', 'scan_profile', 'service'])
const BADGES = new Set(['vulnerability', 'kev', 'ports', 'services', 'status',
  'source', 'class', 'site', 'drift'])

function cloneDefaults(): TopologyDisplayOptions {
  return JSON.parse(JSON.stringify(TOPOLOGY_DISPLAY_DEFAULTS))
}

export function parseTopologyDisplayOptions(value: unknown): TopologyDisplayOptions {
  let raw: Record<string, unknown> = {}
  if (typeof value === 'string' && value.trim()) {
    try { raw = JSON.parse(value) } catch { raw = {} }
  } else if (value && typeof value === 'object') {
    raw = value as Record<string, unknown>
  }
  const out = cloneDefaults()
  const preset = String(raw.preset || 'default')
  if (['default', 'inventory', 'risk', 'services', 'discovery', 'custom'].includes(preset)) {
    out.preset = preset as TopologyDisplayPreset
    Object.assign(out, JSON.parse(JSON.stringify(PRESETS[preset] || {})))
  }
  if (LABELS.has(String(raw.label_field))) out.label_field = raw.label_field as TopologyLabelField
  if (SUBLABELS.has(String(raw.sublabel_field))) out.sublabel_field = raw.sublabel_field as TopologySublabelField
  if (DIMENSIONS.has(String(raw.colour_by))) out.colour_by = raw.colour_by as TopologyDimension
  if (raw.group_by === 'none' || DIMENSIONS.has(String(raw.group_by))) {
    out.group_by = (raw.group_by === 'score' ? 'none' : raw.group_by) as TopologyGroupDimension
  }
  if (Array.isArray(raw.badges)) {
    out.badges = [...new Set(raw.badges.map(String).filter((b) => BADGES.has(b)))]
      .slice(0, 6) as TopologyBadge[]
  }
  if (raw.layers && typeof raw.layers === 'object') {
    for (const key of Object.keys(out.layers) as (keyof typeof out.layers)[]) {
      const v = (raw.layers as Record<string, unknown>)[key]
      if (typeof v === 'boolean') out.layers[key] = v
    }
  }
  if (raw.filters && typeof raw.filters === 'object') {
    const filters = raw.filters as Record<string, unknown>
    for (const key of Object.keys(out.filters) as (keyof TopologyDisplayFilters)[]) {
      if (key === 'kev_only') {
        if (typeof filters[key] === 'boolean') out.filters.kev_only = filters[key] as boolean
      } else if (key === 'min_vulnerabilities') {
        const n = Number(filters[key])
        if (Number.isFinite(n) && n >= 0) out.filters.min_vulnerabilities = Math.min(100000, Math.floor(n))
      } else if (filters[key] != null) {
        out.filters[key] = String(filters[key]).slice(0, 200) as never
      }
    }
  }
  return out
}

export function applyTopologyPreset(
  current: TopologyDisplayOptions, preset: TopologyDisplayPreset,
): TopologyDisplayOptions {
  const next = parseTopologyDisplayOptions({ preset })
  // A preset changes presentation, not the operator's current filters.
  next.filters = { ...current.filters }
  return next
}

export interface TopologyDisplayNode {
  id: string | number
  ip?: string
  hostname?: string | null
  mac_address?: string | null
  mac_vendor?: string | null
  vendor?: string | null
  manufacturer?: string | null
  subnet?: string | null
  status?: string | null
  os_name?: string | null
  asset_class?: string | null
  device_type?: string | null
  site?: string | null
  score?: number
  band?: string
  open_ports?: number
  ports?: { port: number; protocol?: string; service_name?: string | null }[]
  services?: string[]
  sources?: string[]
  scans?: { id: string; profile?: string | null; scan_type?: string | null }[]
  latest_scan_id?: string | null
  latest_scan_profile?: string | null
  latest_scan_type?: string | null
  vulnerability_count?: number
  vulnerability_worst?: string | null
  kev_count?: number
  kev_available?: boolean
  cve_ids?: string[]
  vlans?: number[]
  drift_open?: number
  tags?: string[]
  type?: string
}

const unknown = (value: unknown) => {
  const text = value == null ? '' : String(value).trim()
  return text || 'Unknown'
}

export function topologyDimensionValue(
  node: TopologyDisplayNode, dimension: TopologyDimension,
): string {
  switch (dimension) {
    case 'score': return node.band ? `${node.band} (${node.score ?? '—'})` : 'Unknown'
    case 'status': return unknown(node.status)
    case 'subnet': return unknown(node.subnet)
    case 'vendor': return unknown(node.vendor || node.mac_vendor || node.manufacturer)
    case 'device_class': return unknown(node.asset_class || 'Unclassified')
    case 'device_type': return unknown(node.device_type)
    case 'os': return unknown(node.os_name)
    case 'site': return unknown(node.site || 'Unassigned')
    case 'vulnerability':
      return node.vulnerability_count
        ? `${unknown(node.vulnerability_worst)} (${node.vulnerability_count})`
        : 'none (0)'
    case 'kev':
      if (!node.kev_available) return 'KEV unknown'
      return node.kev_count ? `KEV (${node.kev_count})` : 'No KEV match'
    case 'source': return node.sources?.length ? node.sources.join(', ') : 'Unknown'
    case 'scan_profile':
      return unknown(node.latest_scan_profile || node.latest_scan_type)
    case 'service': return node.services?.length ? node.services.join(', ') : 'No services'
  }
}

export function topologyLabel(node: TopologyDisplayNode, field: TopologyLabelField): string {
  switch (field) {
    case 'hostname': return unknown(node.hostname || node.ip)
    case 'hostname_ip': return node.hostname ? `${node.hostname} · ${node.ip}` : unknown(node.ip)
    case 'vendor': return topologyDimensionValue(node, 'vendor')
    case 'mac': return unknown(node.mac_address || node.ip)
    case 'subnet': return topologyDimensionValue(node, 'subnet')
    case 'status': return topologyDimensionValue(node, 'status')
    case 'class': return topologyDimensionValue(node, 'device_class')
    case 'site': return topologyDimensionValue(node, 'site')
    case 'os': return topologyDimensionValue(node, 'os')
    case 'vulnerability': return topologyDimensionValue(node, 'vulnerability')
    case 'services': return topologyDimensionValue(node, 'service')
    default: return unknown(node.ip)
  }
}

export function topologySublabel(
  node: TopologyDisplayNode, field: TopologySublabelField,
): string | undefined {
  if (field === 'none') return undefined
  if (field === 'hostname') return node.hostname || undefined
  if (field === 'ip') return node.ip
  if (field === 'mac') return node.mac_address || undefined
  if (field === 'class') return topologyDimensionValue(node, 'device_class')
  if (field === 'source') return topologyDimensionValue(node, 'source')
  if (field === 'scan_profile') return topologyDimensionValue(node, 'scan_profile')
  return topologyLabel(node, field as TopologyLabelField)
}

export function topologyBadges(
  node: TopologyDisplayNode, badges: TopologyBadge[],
): string[] {
  const out: string[] = []
  for (const badge of badges) {
    if (badge === 'vulnerability' && node.vulnerability_count) {
      out.push(`${node.vulnerability_worst || 'vuln'} ${node.vulnerability_count}`)
    } else if (badge === 'kev' && node.kev_count) {
      out.push(`KEV ${node.kev_count}`)
    } else if (badge === 'ports' && node.open_ports) {
      out.push(`${node.open_ports} ports`)
    } else if (badge === 'services' && node.services?.length) {
      out.push(node.services.slice(0, 2).join('/'))
    } else if (badge === 'status' && node.status) {
      out.push(node.status)
    } else if (badge === 'source' && node.sources?.length) {
      out.push(node.sources[0])
    } else if (badge === 'class' && node.asset_class) {
      out.push(node.asset_class)
    } else if (badge === 'site' && node.site && node.site !== 'Unassigned') {
      out.push(node.site)
    } else if (badge === 'drift' && node.drift_open) {
      out.push(`drift ${node.drift_open}`)
    }
  }
  return out.slice(0, 3)
}

const PALETTE = ['#2f9e8f', '#4f83cc', '#d97706', '#8b5cf6', '#db2777',
  '#65a30d', '#0891b2', '#b45309', '#475569', '#dc2626', '#0f766e', '#7c3aed']
const MARKERS = ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'J', 'K', 'L', 'M']

export function topologyEncoding(value: string): { colour: string; marker: string } {
  let hash = 0
  for (const ch of value.toLowerCase()) hash = ((hash << 5) - hash + ch.charCodeAt(0)) | 0
  const idx = Math.abs(hash) % PALETTE.length
  return { colour: PALETTE[idx], marker: MARKERS[idx] }
}

function includes(haystack: unknown, needle: string): boolean {
  return !needle || String(haystack ?? '').toLowerCase().includes(needle.toLowerCase())
}

export function topologyNodeMatches(
  node: TopologyDisplayNode, filters: TopologyDisplayFilters,
): boolean {
  if (node.type === 'subnet') return true
  const search = filters.search.trim().toLowerCase()
  if (search) {
    const haystack = [
      node.ip, node.hostname, node.mac_address, node.mac_vendor, node.vendor,
      node.subnet, node.status, node.os_name, node.asset_class,
      node.device_type, node.site, node.latest_scan_id,
      node.latest_scan_profile, node.latest_scan_type,
      ...(node.sources || []), ...(node.services || []),
      ...(node.cve_ids || []), ...(node.tags || []),
      ...(node.ports || []).map((p) => `${p.port}/${p.protocol || 'tcp'} ${p.service_name || ''}`),
      ...(node.vlans || []).map((v) => `vlan ${v}`),
    ].join(' ').toLowerCase()
    if (!haystack.includes(search)) return false
  }
  if (!includes(node.subnet, filters.subnet)) return false
  if (!includes(node.vendor || node.mac_vendor, filters.vendor)) return false
  if (!includes(node.mac_address, filters.mac)) return false
  if (filters.scan_id && !(node.scans || []).some((s) => s.id === filters.scan_id)
      && node.latest_scan_id !== filters.scan_id) return false
  if (!includes(node.latest_scan_profile || node.latest_scan_type, filters.profile)) return false
  if (filters.source && !(node.sources || []).some((s) => includes(s, filters.source))) return false
  if (filters.severity) {
    const worst = node.vulnerability_count ? (node.vulnerability_worst || '') : 'none'
    if (worst !== filters.severity) return false
  }
  if (!includes(node.asset_class || 'Unclassified', filters.device_class)) return false
  if (!includes(node.status, filters.status)) return false
  if (!includes(node.site || 'Unassigned', filters.site)) return false
  if (!includes(node.os_name, filters.os)) return false
  if (filters.port && !(node.ports || []).some((p) => String(p.port) === filters.port)) return false
  if (filters.service && !(node.services || []).some((s) => includes(s, filters.service))) return false
  if (filters.vlan && !(node.vlans || []).some((v) => String(v) === filters.vlan)) return false
  if (filters.kev_only && !node.kev_count) return false
  if ((node.vulnerability_count || 0) < filters.min_vulnerabilities) return false
  return true
}

export function topologyLegend(
  nodes: TopologyDisplayNode[], dimension: TopologyDimension,
): { value: string; count: number; colour: string; marker: string }[] {
  const counts = new Map<string, number>()
  for (const node of nodes) {
    if (node.type === 'subnet') continue
    const value = topologyDimensionValue(node, dimension)
    counts.set(value, (counts.get(value) || 0) + 1)
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 24)
    .map(([value, count]) => ({ value, count, ...topologyEncoding(value) }))
}

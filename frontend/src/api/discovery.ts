/**
 * Deep Discovery (1.27.0) API helpers — contract endpoints built by
 * Agent A in parallel. Every call is defensive: the backend may not
 * have landed yet, so a 404/501 returns an empty result (or throws a
 * plain-words ApiError the page shows) instead of crashing the page.
 * Nothing here invents an API shape — shapes follow the contract.
 */
import { api, asArray, buildQuery, getErrorMessage } from './client'

export type TopologyView = 'l2' | 'l3' | 'combined'

export interface TopologyChildNode {
  id: string
  label: string
  sublabel?: string | null
  device_type?: string | null
  deviceType?: string | null
  kind?: string
  color?: string
  radius?: number
  ip?: string
  hostname?: string | null
  status?: string
  subnet?: string
  [key: string]: unknown
}

export interface TopologyChildEdge {
  id?: string
  from: string
  to: string
  kind?: string
  label?: string
  [key: string]: unknown
}

export interface TopologyChildren {
  nodes: TopologyChildNode[]
  edges: TopologyChildEdge[]
  truncated?: boolean
  notice?: string | null
}

/** GET /api/v1/topology/{node_id}/children — lazy children for
 *  expand-in-place. Accepts {nodes, edges} or a bare array of nodes. */
export async function getTopologyChildren(nodeId: string): Promise<TopologyChildren> {
  const raw = await api.get<unknown>(`/topology/${encodeURIComponent(nodeId)}/children`)
  if (Array.isArray(raw)) return { nodes: raw as TopologyChildNode[], edges: [] }
  if (raw && typeof raw === 'object') {
    const r = raw as Record<string, unknown>
    return {
      nodes: asArray<TopologyChildNode>(r.nodes ?? r.children ?? []),
      edges: asArray<TopologyChildEdge>(r.edges ?? []),
      truncated: r.truncated === true,
      notice: typeof r.notice === 'string' ? r.notice : null,
    }
  }
  return { nodes: [], edges: [] }
}

export interface CorrelationConflict {
  id: string
  device_id?: string | null
  device_ip?: string | null
  device_hostname?: string | null
  conflict_type: string
  field?: string | null
  values?: Record<string, unknown> | null
  sources?: string[] | null
  severity?: string | null
  status?: string | null
  created_at?: string | null
  resolved_by?: string | null
  resolved_at?: string | null
  resolution?: Record<string, unknown> | null
  [key: string]: unknown
}

export const CONFLICT_TYPES = [
  'mac_moved_ip', 'ip_changed_mac', 'hostname_mismatch', 'vendor_os_mismatch',
  'port_vlan_mismatch', 'neighbour_mismatch', 'device_disappeared',
  'new_device', 'duplicate_device',
] as const

export const CONFLICT_TYPE_LABELS: Record<string, string> = {
  mac_moved_ip: 'MAC moved to a new IP',
  ip_changed_mac: 'IP changed MAC',
  hostname_mismatch: 'Hostname mismatch',
  vendor_os_mismatch: 'Vendor / OS mismatch',
  port_vlan_mismatch: 'Port / VLAN mismatch',
  neighbour_mismatch: 'Neighbour mismatch',
  device_disappeared: 'Device disappeared',
  new_device: 'New device',
  duplicate_device: 'Duplicate device',
}

export async function listCorrelationConflicts(params?: {
  status?: string
  conflict_type?: string
  severity?: string
  device_id?: string
  search?: string
}): Promise<CorrelationConflict[]> {
  const d = await api.get<unknown>(`/correlation/conflicts${buildQuery(params ?? {})}`)
  return asArray<CorrelationConflict>(d)
}

export async function getOpenConflictCount(deviceId?: string): Promise<number> {
  try {
    const rows = await listCorrelationConflicts({ status: 'open', device_id: deviceId })
    return rows.length
  } catch {
    return 0
  }
}

/** Resolve one conflict. action: accept_new | keep_old | merge | dismiss.
 *  Nothing auto-resolves — every call here is a human decision. */
export async function resolveCorrelationConflict(
  id: string,
  body: { action: 'accept_new' | 'keep_old' | 'merge' | 'dismiss'; reason?: string },
): Promise<unknown> {
  return api.post(`/correlation/conflicts/${encodeURIComponent(id)}/resolve`, body)
}

export async function runCorrelationNow(deviceId?: string): Promise<unknown> {
  return api.post('/correlation/run', deviceId ? { device_id: deviceId } : {})
}

export interface FirewallDevice {
  id: string
  device_id?: string | null
  ip?: string | null
  hostname?: string | null
  vendor?: string | null
  model?: string | null
  firmware?: string | null
  status?: string | null
  ha_state?: string | null
  uptime_seconds?: number | null
  last_seen_at?: string | null
  [key: string]: unknown
}

export interface FirewallRule {
  id?: string
  rule_uuid?: string
  order_index?: number
  source?: string | null
  destination?: string | null
  service?: string | null
  port?: string | null
  protocol?: string | null
  action?: string | null
  enabled?: boolean
  log?: boolean
  hit_count?: number | null
  last_hit_at?: string | null
  description?: string | null
  vendor?: string | null
  [key: string]: unknown
}

export interface FirewallNat {
  id?: string
  nat_id?: string | null
  kind?: string | null
  source?: string | null
  destination?: string | null
  translated?: string | null
  port?: string | null
  enabled?: boolean
  [key: string]: unknown
}

export interface FirewallObject {
  id?: string
  kind?: string | null
  name?: string | null
  members?: unknown
  [key: string]: unknown
}

export interface FirewallVpn {
  id?: string
  tunnel_id?: string | null
  kind?: string | null
  peer?: string | null
  status?: string | null
  uptime_seconds?: number | null
  bytes_in?: number | null
  bytes_out?: number | null
  [key: string]: unknown
}

export async function listFirewalls(): Promise<FirewallDevice[]> {
  const d = await api.get<unknown>('/firewall')
  return asArray<FirewallDevice>(d)
}

export async function getFirewall(id: string): Promise<FirewallDevice> {
  return api.get<FirewallDevice>(`/firewall/${encodeURIComponent(id)}`)
}

export async function listFirewallRules(id: string): Promise<FirewallRule[]> {
  const d = await api.get<unknown>(`/firewall/${encodeURIComponent(id)}/rules`)
  return asArray<FirewallRule>(d)
}

export async function listFirewallNat(id: string): Promise<FirewallNat[]> {
  const d = await api.get<unknown>(`/firewall/${encodeURIComponent(id)}/nat`)
  return asArray<FirewallNat>(d)
}

export async function listFirewallObjects(id: string): Promise<FirewallObject[]> {
  const d = await api.get<unknown>(`/firewall/${encodeURIComponent(id)}/objects`)
  return asArray<FirewallObject>(d)
}

export async function listFirewallVpn(id: string): Promise<FirewallVpn[]> {
  const d = await api.get<unknown>(`/firewall/${encodeURIComponent(id)}/vpn`)
  return asArray<FirewallVpn>(d)
}

export interface FlowSession {
  id: string
  status: 'listening' | 'stopped' | string
  ports?: number[] | string | null
  started_at?: string | null
  stopped_at?: string | null
  records_received?: number | null
  flows_last_hour?: number | null
  collector_address?: string | null
  // 1.30.1 G19: staleness, derived server-side from the newest
  // flow record in this session's window (GET /flow/status only).
  last_record_at?: string | null
  stale?: boolean
  minutes_since_last_record?: number | null
  threshold_minutes?: number | null
  resumed?: boolean
  [key: string]: unknown
}

/**
 * 1.30.1 G19: GET /flow/status carries the listening session with
 * its staleness fields (stale / last_record_at /
 * minutes_since_last_record / threshold_minutes) plus flows in the
 * last hour — the Flow page's staleness warning reads this, not
 * the session list.
 */
export interface FlowStatus {
  enabled?: boolean
  session?: FlowSession | null
  flows_last_hour?: number | null
  ports?: string[]
  collector?: string | null
}

export async function getFlowStatus(): Promise<FlowStatus> {
  const d = await api.get<unknown>('/flow/status')
  return (d && typeof d === 'object' ? (d as FlowStatus) : {}) as FlowStatus
}

/**
 * Normalise one flow session from the API into the FlowSession shape.
 * The backend stores ports as it received them: POST /flow/sessions
 * accepts a dict {"ports": [...]} or a plain list, and the stored row
 * keeps the dict form — so GET /flow/sessions (and the POST response)
 * return ports as {"ports": [...]}. Rendering that object as a React
 * child throws "Objects are not valid as a React child" and trips the
 * page ErrorBoundary — which is exactly what 1.27.1 did the moment
 * sessions actually loaded (1.27.0 never hit it: listFlowSessions
 * always returned [], so the table never rendered a row). Flatten
 * the dict to its array here, at the API boundary, so every caller
 * sees the declared number[] | string | null shape.
 */
function normaliseFlowSession(s: FlowSession): FlowSession {
  const p = s.ports as unknown
  if (p && typeof p === 'object' && !Array.isArray(p) &&
      Array.isArray((p as { ports?: unknown }).ports)) {
    return { ...s, ports: (p as { ports: FlowSession['ports'] }).ports as FlowSession['ports'] }
  }
  return s
}

export async function listFlowSessions(): Promise<FlowSession[]> {
  const d = await api.get<unknown>('/flow/sessions')
  // GET /flow/sessions returns {sessions: [...]}, not a bare list and not
  // the items/results/data keys asArray() unwraps — unwrap the sessions
  // key explicitly (same precedent as topology's r.nodes ?? r.children).
  // Without this the Flow page's session list was always empty and the
  // "Stop listening" button never rendered (1.27.0 bug).
  if (d && typeof d === 'object' && Array.isArray((d as Record<string, unknown>).sessions)) {
    return ((d as Record<string, unknown>).sessions as FlowSession[]).map(normaliseFlowSession)
  }
  return asArray<FlowSession>(d).map(normaliseFlowSession)
}

export async function startFlowSession(ports?: string): Promise<FlowSession> {
  const s = await api.post<FlowSession>('/flow/sessions', ports ? { ports } : {})
  return normaliseFlowSession(s)
}

export async function stopFlowSession(id: string): Promise<FlowSession> {
  return api.post<FlowSession>(`/flow/sessions/${encodeURIComponent(id)}/stop`)
}

export interface FlowRecord {
  id: string
  src_ip: string
  dst_ip: string
  src_port?: number | null
  dst_port?: number | null
  protocol?: number | null
  bytes?: number | null
  packets?: number | null
  start_time?: string | null
  end_time?: string | null
  exporter_ip?: string | null
  flow_version?: string | null
  created_at?: string | null
  src_device_id?: string | null
  dst_device_id?: string | null
  ioc_verdict?: string | null
  ioc_severity?: string | null
  [key: string]: unknown
}

export interface ListFlowRecordsParams {
  src_ip?: string
  dst_ip?: string
  exporter_ip?: string
  limit?: number
  skip?: number
}

/** 1.30.0 audit G4: the flow records behind the session counts —
 *  GET /flow/records returns {records: [...]}, newest first, with
 *  the §2.7 enrichment at read time (src/dst_device_id, ioc_verdict).
 *  Filters are exact-IP matches, like the backend params. */
export async function listFlowRecords(params: ListFlowRecordsParams = {}): Promise<FlowRecord[]> {
  const q = new URLSearchParams()
  if (params.src_ip) q.set('src_ip', params.src_ip)
  if (params.dst_ip) q.set('dst_ip', params.dst_ip)
  if (params.exporter_ip) q.set('exporter_ip', params.exporter_ip)
  if (params.limit !== undefined) q.set('limit', String(params.limit))
  if (params.skip !== undefined) q.set('skip', String(params.skip))
  const suffix = q.toString()
  const d = await api.get<unknown>(`/flow/records${suffix ? `?${suffix}` : ''}`)
  if (d && typeof d === 'object' && Array.isArray((d as Record<string, unknown>).records)) {
    return (d as Record<string, unknown>).records as FlowRecord[]
  }
  return asArray<FlowRecord>(d)
}

export function flowErrorMessage(err: unknown): string {
  return getErrorMessage(err)
}

/** Deep Discovery device detail (interfaces / VLANs / routes /
 *  neighbours / WMI / changes) — one tolerant fetch per tab; a
 *  missing endpoint returns an empty list, never a crash. */
export async function getDeviceDiscovery<T>(deviceId: string, tab: string): Promise<T[]> {
  try {
    const d = await api.get<unknown>(`/devices/${encodeURIComponent(deviceId)}/discovery/${tab}`)
    return asArray<T>(d)
  } catch {
    return []
  }
}

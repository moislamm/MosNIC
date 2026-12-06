/**
 * Traffic (NetFlow / sFlow / IPFIX) API helpers (1.30.5,
 * netflow-brief.md).
 *
 * The backend keeps 5-minute + hourly rollups (traffic_rollups_5m /
 * traffic_rollups_hourly) aggregated from the flow_records raw ring;
 * no raw flow record is ever returned by these endpoints. Every view
 * call is gated on traffic.view, every manage call on traffic.manage
 * (backend api/v1/traffic.py) — the page also hides the manage
 * controls when the caller lacks the key.
 */
import { api, asArray, buildQuery, getErrorMessage } from './client'

export interface TrafficStatus {
  enabled?: boolean
  listener_on?: boolean
  flows_last_hour?: number | null
  rollups_5m?: number | null
  last_aggregation?: string | null
  disk_guard?: { level: number; free_gb?: number | null; note?: string | null } | null
  ioc_enabled?: boolean
  ioc_matching?: boolean
  ioc_matching_note?: string | null
  ports?: string[]
  collector?: string | null
}

export interface TrafficTalker {
  src_ip: string
  device_id?: string | null
  device_name?: string | null
  bytes: number
  flow_count: number
}

export interface TrafficApp {
  app_label: string
  app_source?: string | null
  bytes: number
  // 1.30.8: optional — the backend omitted these before 1.30.8 and
  // a missing field must never crash the render (see fmtCount in
  // pages/Traffic.tsx). A genuinely unknown value shows '—'.
  flow_count?: number | null
  share?: number | null
}

export interface TrafficDomain {
  domain: string
  domain_source?: string | null
  bytes: number
  // 1.30.8: optional, same reason as TrafficApp.flow_count/share.
  flow_count?: number | null
  share?: number | null
}

export interface TrafficSeriesPoint {
  bucket: string
  bytes: number
}

export interface TrafficOverview {
  date_from?: string | null
  date_to?: string | null
  total_bytes: number
  total_packets: number
  total_flows: number
  rollup_rows: number
  top_talkers: TrafficTalker[]
  top_apps: TrafficApp[]
  top_domains: TrafficDomain[]
  series: TrafficSeriesPoint[]
  unknown_app_bytes: number
}

export interface TrafficRollup {
  id: string
  bucket_5m: string
  src_ip: string
  dst_ip?: string | null
  dst_port?: number | null
  protocol?: number | null
  bytes: number
  packets: number
  flow_count: number
  first_seen?: string | null
  last_seen?: string | null
  src_device_id?: string | null
  src_device_name?: string | null
  ownership?: string | null
  app_label?: string | null
  app_source?: string | null
  domain?: string | null
  domain_source?: string | null
}

export interface ListTrafficRollupsParams {
  hours?: number
  src_ip?: string
  dst_ip?: string
  domain?: string
  app?: string
  dst_port?: number
  protocol?: number
  ownership?: string
  collector_id?: string
  q?: string
  skip?: number
  limit?: number
}

export interface TrafficUnidentified {
  ip: string
  bytes: number
  flow_count: number
  first_seen?: string | null
  last_seen?: string | null
  top_ports: number[]
}

export interface TrafficCollector {
  id: string
  name: string
  kind: string
  has_token?: boolean
  status?: string | null
  last_seen_at?: string | null
  flows_received: number
  created_at?: string | null
}

export interface TrafficDevice {
  device_id: string
  device_name?: string | null
  ip?: string | null
  date_from?: string | null
  date_to?: string | null
  total_bytes: number
  bytes_in: number
  bytes_out: number
  total_flows: number
  top_apps: TrafficApp[]
  top_destinations: { dst_ip: string; domain?: string | null; bytes: number; flow_count: number }[]
  series: TrafficSeriesPoint[]
}

export async function getTrafficStatus(): Promise<TrafficStatus> {
  const d = await api.get<unknown>('/traffic/status')
  return (d && typeof d === 'object' ? (d as TrafficStatus) : {}) as TrafficStatus
}

export async function getTrafficOverview(hours = 24): Promise<TrafficOverview> {
  const d = await api.get<unknown>(`/traffic/overview${buildQuery({ hours })}`)
  const o = (d && typeof d === 'object' ? (d as TrafficOverview) : {}) as TrafficOverview
  o.top_talkers = asArray<TrafficTalker>(o.top_talkers)
  o.top_apps = asArray<TrafficApp>(o.top_apps)
  o.top_domains = asArray<TrafficDomain>(o.top_domains)
  o.series = asArray<TrafficSeriesPoint>(o.series)
  return o
}

export async function listTrafficRollups(
  params: ListTrafficRollupsParams = {},
): Promise<{ items: TrafficRollup[]; total: number | null }> {
  return api.getPage<TrafficRollup>(`/traffic/explorer${buildQuery(params as Record<string, string | number | boolean | undefined | null>)}`)
}

/** Export exactly the filtered rows (1.10.6 rule — same filters as the
 *  list, no extra rows), as a downloaded file. */
export async function exportTrafficRollups(
  params: ListTrafficRollupsParams = {},
  format: 'csv' | 'json' = 'csv',
): Promise<{ blob: Blob; filename: string }> {
  const q = { ...params, format }
  return api.download(`/traffic/explorer/export${buildQuery(q as Record<string, string | number | boolean | undefined | null>)}`)
}

export async function bulkDeleteTrafficRollups(
  body: { ids?: string[]; filter?: Record<string, unknown>; confirmation?: string },
): Promise<{ deleted: number; ids: string[]; skipped: { id: string; reason: string }[] }> {
  return api.post<{ deleted: number; ids: string[]; skipped: { id: string; reason: string }[] }>(
    '/traffic/explorer/bulk-delete', body)
}

export async function getTrafficApplications(hours = 24): Promise<{ applications: TrafficApp[]; unknown_app_share: number; total_bytes: number }> {
  const d = await api.get<unknown>(`/traffic/applications${buildQuery({ hours })}`)
  const o = (d && typeof d === 'object' ? (d as Record<string, unknown>) : {}) as Record<string, unknown>
  return {
    applications: asArray<TrafficApp>(o.applications),
    unknown_app_share: typeof o.unknown_app_share === 'number' ? o.unknown_app_share : 0,
    total_bytes: typeof o.total_bytes === 'number' ? o.total_bytes : 0,
  }
}

export async function getTrafficDomains(hours = 24): Promise<{ domains: TrafficDomain[]; matched_only_note?: string | null; url_limit_note?: string | null; total_bytes: number }> {
  const d = await api.get<unknown>(`/traffic/domains${buildQuery({ hours })}`)
  const o = (d && typeof d === 'object' ? (d as Record<string, unknown>) : {}) as Record<string, unknown>
  return {
    domains: asArray<TrafficDomain>(o.domains),
    matched_only_note: typeof o.matched_only_note === 'string' ? o.matched_only_note : null,
    url_limit_note: typeof o.url_limit_note === 'string' ? o.url_limit_note : null,
    total_bytes: typeof o.total_bytes === 'number' ? o.total_bytes : 0,
  }
}

export async function listUnidentifiedDevices(
  hours = 24, limit = 100,
): Promise<TrafficUnidentified[]> {
  const d = await api.get<unknown>(`/traffic/unidentified${buildQuery({ hours, limit })}`)
  // GET /traffic/unidentified returns {devices: [...]}, not a bare
  // list — unwrap the devices key explicitly (asArray only unwraps
  // items/results/data).
  if (d && typeof d === 'object' && Array.isArray((d as Record<string, unknown>).devices)) {
    return (d as Record<string, unknown>).devices as TrafficUnidentified[]
  }
  return asArray<TrafficUnidentified>(d)
}

export async function ignoreUnidentifiedDevice(ip: string): Promise<{ status: string; ip: string }> {
  return api.post<{ status: string; ip: string }>(`/traffic/unidentified/${encodeURIComponent(ip)}/ignore`)
}

export async function unignoreUnidentifiedDevice(ip: string): Promise<{ status: string; ip: string }> {
  return api.post<{ status: string; ip: string }>(`/traffic/unidentified/${encodeURIComponent(ip)}/unignore`)
}

export async function getDeviceTraffic(deviceId: string, hours = 24): Promise<TrafficDevice> {
  const d = await api.get<unknown>(`/traffic/device/${encodeURIComponent(deviceId)}${buildQuery({ hours })}`)
  const o = (d && typeof d === 'object' ? (d as TrafficDevice) : {}) as TrafficDevice
  o.top_apps = asArray<TrafficApp>(o.top_apps)
  o.top_destinations = asArray<TrafficDevice['top_destinations'][number]>(o.top_destinations)
  o.series = asArray<TrafficSeriesPoint>(o.series)
  return o
}

export async function listTrafficCollectors(): Promise<TrafficCollector[]> {
  const d = await api.get<unknown>('/traffic/collectors')
  // GET /traffic/collectors returns {collectors: [...]}, not a bare
  // list — unwrap the collectors key explicitly.
  if (d && typeof d === 'object' && Array.isArray((d as Record<string, unknown>).collectors)) {
    return (d as Record<string, unknown>).collectors as TrafficCollector[]
  }
  return asArray<TrafficCollector>(d)
}

export async function createTrafficCollector(
  body: { name: string; kind?: string },
): Promise<TrafficCollector & { token?: string | null }> {
  return api.post<TrafficCollector & { token?: string | null }>('/traffic/collectors', body)
}

export async function rotateTrafficCollectorToken(
  id: string,
): Promise<TrafficCollector & { token?: string | null }> {
  return api.post<TrafficCollector & { token?: string | null }>(`/traffic/collectors/${encodeURIComponent(id)}/rotate`)
}

export async function deleteTrafficCollector(id: string): Promise<{ status: string; id: string }> {
  return api.del<{ status: string; id: string }>(`/traffic/collectors/${encodeURIComponent(id)}`)
}

export async function runTrafficAggregate(): Promise<{ status: string; task_id?: string | null; note?: string | null; rows_aggregated?: number | null }> {
  return api.post<{ status: string; task_id?: string | null; note?: string | null; rows_aggregated?: number | null }>('/traffic/aggregate', {})
}

export async function purgeTrafficRaw(): Promise<{ status: string; raw_deleted?: number | null }> {
  return api.post<{ status: string; raw_deleted?: number | null }>('/traffic/purge-raw', {})
}

export function trafficErrorMessage(err: unknown): string {
  return getErrorMessage(err)
}

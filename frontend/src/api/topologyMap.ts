/**
 * Topology world-map API (MosNIC 1.30.14, topology-map brief Rev. 2).
 *
 *   GET  /topology/map?from=&to=&src=&dst=&min_bytes=&verdict=
 *        -> markers (public IPs only), aggregated traffic lines from
 *           the NetFlow rollups, source/destination picker options,
 *           geo-database status and the caller's saved defaults.
 *           With no from/to/min_bytes the backend applies the saved
 *           defaults; the response echoes them in `defaults`.
 *   POST /topology/map/defaults {range_preset, min_bytes}
 *        -> the saved defaults (per user; filter picks themselves
 *           stay session-only and are never stored).
 *   GET  /vuln-updates/geo         -> geo_status object.
 *   POST /vuln-updates/geo/refresh -> {status, detail} (409 when a
 *           download is already running).
 *
 * Geo data is DB-IP Lite: free, no account, no licence key, updated
 * monthly by the server. Attribution ("IP Geolocation by DB-IP") is
 * shown wherever the data is displayed.
 */
import { api, buildQuery } from './client'

export type GeoState = 'ready' | 'missing' | 'downloading' | 'failed'

export interface GeoStatus {
  state: GeoState | string
  edition: string | null
  edition_label: string | null
  downloaded_at: string | null
  last_attempt_at: string | null
  last_error: string | null
  files: {
    city: boolean | string | null
    country: boolean | string | null
    asn: boolean | string | null
  }
  attribution: string | null
}

export type GeoPlacement = 'city' | 'country' | 'unknown'

export interface MapGeo {
  country: string | null
  country_name: string | null
  city: string | null
  region: string | null
  latitude: number | null
  longitude: number | null
  asn: number | string | null
  asn_org: string | null
  placement: GeoPlacement | string
  fetched_at: string | null
  cached: boolean
}

export type MapMarkerKind = 'home' | 'device' | 'finding'

export interface TopologyMapMarker {
  ip: string
  label: string
  kind: MapMarkerKind | string
  device_id: string | number | null
  finding_id: string | number | null
  hostname: string | null
  band: string | null
  score: number | null
  open_ports: number | null
  geo: MapGeo | null
}

export type LineVerdict = 'malicious' | 'clean' | 'not_checked'

export interface TopologyMapLine {
  src_ip: string
  dst_ip: string
  src_label: string
  dst_label: string
  src_is_home: boolean
  dst_is_home: boolean
  src_geo: MapGeo | null
  dst_geo: MapGeo | null
  bytes: number
  packets: number
  flow_count: number
  verdict: LineVerdict | string
  width_px: number
}

export interface MapEndpointOption {
  value: string
  label: string
  bytes: number
}

export type MapRangePreset = 'today' | '7d' | '30d' | 'all'

export interface TopologyMapDefaults {
  range_preset: MapRangePreset | string
  min_bytes: number
}

export interface TopologyMapResponse {
  geo_status: GeoStatus
  home: { ip: string; geo: MapGeo | null } | null
  home_known: boolean
  ioc_enabled: boolean
  markers: TopologyMapMarker[]
  markers_total: number
  markers_truncated: boolean
  lines: TopologyMapLine[]
  sources: MapEndpointOption[]
  destinations: MapEndpointOption[]
  could_not_place: { ip: string; reason: string | null }[]
  could_not_place_count: number
  totals: {
    pairs: number
    bytes: number
    lines_shown: number
    lines_below_threshold: number
    traffic_in_range: boolean
  }
  range: {
    from: string | null
    to: string | null
    clamped: boolean
    retention_days: number
  }
  defaults: TopologyMapDefaults
}

export interface TopologyMapParams {
  from?: string
  to?: string
  src?: string
  dst?: string
  min_bytes?: number
  verdict?: string
}

export function getTopologyMap(params: TopologyMapParams = {}): Promise<TopologyMapResponse> {
  return api.get<TopologyMapResponse>(`/topology/map${buildQuery({ ...params })}`)
}

export function saveTopologyMapDefaults(defaults: {
  range_preset: MapRangePreset
  min_bytes: number
}): Promise<TopologyMapDefaults> {
  return api.post<TopologyMapDefaults>('/topology/map/defaults', defaults)
}

export function getGeoStatus(): Promise<GeoStatus> {
  return api.get<GeoStatus>('/vuln-updates/geo')
}

export function refreshGeo(): Promise<{ status: string; detail: string | null }> {
  return api.post<{ status: string; detail: string | null }>('/vuln-updates/geo/refresh')
}

/** Human-readable byte count for line popups and picker labels. */
export function formatMapBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—'
  if (bytes < 1024) return `${bytes} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let value = bytes / 1024
  let unit = units[0]
  for (let i = 1; i < units.length && value >= 1024; i += 1) {
    value /= 1024
    unit = units[i]
  }
  return `${value >= 100 ? value.toFixed(0) : value.toFixed(1)} ${unit}`
}

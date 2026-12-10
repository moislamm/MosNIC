/**
 * CVE watch API (MosNIC 1.30.13, cve-watch brief §2.1/§2.3).
 *
 *   GET  /ioc/cve-watch/feed?limit=&offset=&term=&severities=&q=&exclude=
 *        &date_preset=&published_from=&published_to=&cvss_min=&cvss_max=
 *        &read=&sort=&tz_offset_minutes=&apply_defaults=  (1.35.6 filters)
 *        -> newest-first watched CVEs + unread count + last-checked
 *           state. `findings.view`.
 *   POST /ioc/cve-watch/read
 *        -> marks everything read for the caller (opening the header
 *           feed). `findings.view`.
 *
 * The severity floor (`cve_watch_min_severity`) is a global setting
 * edited in Settings → Threat intel; it filters ALERTS only — this
 * feed always returns every severity. `min_severity` is echoed here
 * so the page can state the floor honestly.
 */
import { api, buildQuery } from './client'

export type CveWatchMinSeverity = 'none' | 'low' | 'medium' | 'high' | 'critical'

export interface CveWatchItem {
  cve: string
  severity: string | null
  score: number | null
  /** Watched vendor/product terms this CVE matched. */
  terms: string[]
  published: string | null
  first_seen: string | null
  summary: string | null
  nvd_url: string
  unread: boolean
  cpes?: string[]
  /** Reference/advisory URLs if the cache carries them (sanitised
   *  client-side before rendering; see cveSources.ts). */
  references?: Array<string | { url?: string; href?: string; tags?: string[] }>
}

export interface CveWatchSelection {
  configured: boolean
  catalogue: string[]
  custom: string[]
}

export interface CveWatchCatalogueEntry {
  id: string
  label: string
  category: string
}

export interface CveWatchFilters {
  q: string
  exclude: string
  term: string
  severities: string[]
  cvss_min: number | null
  cvss_max: number | null
  date_preset: string
  published_from: string | null
  published_to: string | null
  read: string
  sort: string
}

export interface CveWatchFeed {
  items: CveWatchItem[]
  total: number
  unread_count: number
  last_read_at: string | null
  updated_at: string | null
  last_checked_at: string | null
  terms_watched: number
  terms: string[]
  last_run: Record<string, unknown> | null
  cache_available: boolean
  min_severity: CveWatchMinSeverity | string | null
  selection?: CveWatchSelection
  catalogue?: CveWatchCatalogueEntry[]
  total_all?: number
  offset?: number
  limit?: number
  filtered_unread_count?: number
  filters?: CveWatchFilters
  filter_defaults?: CveWatchFilters | null
  defaults_applied?: boolean
}

export interface CveWatchReadResult {
  last_read_at: string | null
  unread_count: number
}

export function getCveWatchFeed(params?: {
  limit?: number
  offset?: number
  term?: string
  severity?: string
  severities?: string
  q?: string
  exclude?: string
  date_preset?: string
  published_from?: string
  published_to?: string
  cvss_min?: number
  cvss_max?: number
  read?: string
  sort?: string
  tz_offset_minutes?: number
  apply_defaults?: boolean
}): Promise<CveWatchFeed> {
  return api.get<CveWatchFeed>(`/ioc/cve-watch/feed${buildQuery(params ?? {})}`)
}

export function markCveWatchRead(): Promise<CveWatchReadResult> {
  return api.post<CveWatchReadResult>('/ioc/cve-watch/read')
}

export function saveCveWatchSelection(
  selection: CveWatchSelection,
): Promise<{ selection: CveWatchSelection }> {
  return api.put<{ selection: CveWatchSelection }>(
    '/ioc/cve-watch/selection', selection)
}

export function saveCveWatchFilterDefaults(
  filters: CveWatchFilters | null,
): Promise<{ filter_defaults: CveWatchFilters | null }> {
  return api.put<{ filter_defaults: CveWatchFilters | null }>(
    '/ioc/cve-watch/filter-defaults', { filters })
}

/**
 * Bulk actions (Round 2, workstream A1) — the frontend calls for the
 * bulk archive/delete endpoints, kept in their own module so the
 * shared client.ts is not edited by every workstream.
 *
 * Backend contract (backend/app/services/bulk.py):
 * - POST /{devices|scans|reports|findings}/bulk-delete
 *   {ids, confirmation: "DELETE"} -> {deleted, ids, skipped, scope}
 *   {filter, confirmation: "DELETE"} -> {deleted, ids, skipped,
 *   scope: "filter", matched, filter}. Bulk delete is superadmin-only.
 * - POST /{...}/bulk-archive {ids} -> {archived, ids, skipped} (no
 *   token needed for the ids mode); {filter, confirmation: "ARCHIVE"}
 *   for the filter mode.
 * - Exactly one of ids / filter per call; a filter must name at least
 *   one selective list-endpoint param (or archived=true) — an
 *   unscoped call is a 400. At most BULK_MAX (1000) rows per call.
 * - `skipped` comes back as [{id, reason}] (or a count from older
 *   builds); use skippedCount() — never render the raw value.
 */
import { api, buildQuery } from './client'
import type { BulkLifecycleResult } from './types'

export const BULK_MAX = 1000
export const BULK_DELETE_CONFIRMATION = 'DELETE'
export const BULK_ARCHIVE_CONFIRMATION = 'ARCHIVE'

export type BulkFilter = Record<string, string | number | boolean | undefined | null>

export interface BulkActionResult extends BulkLifecycleResult {
  scope?: 'ids' | 'filter'
  matched?: number
  filter?: BulkFilter
}

/** How many rows the server refused (running scans, missing ids). */
export function skippedCount(res: BulkLifecycleResult): number {
  return Array.isArray(res.skipped) ? res.skipped.length : (res.skipped ?? 0)
}

/** Bulk delete by explicit ids. The typed DELETE confirmation is sent
 *  with every call — the server rejects the call without it. */
export function bulkDeleteByIds(base: string, ids: (string | number)[]): Promise<BulkActionResult> {
  return api.post<BulkActionResult>(`/${base}/bulk-delete`, {
    ids,
    confirmation: BULK_DELETE_CONFIRMATION,
  })
}

/** Bulk delete every row matching the list endpoint's filter params. */
export function bulkDeleteByFilter(base: string, filter: BulkFilter): Promise<BulkActionResult> {
  return api.post<BulkActionResult>(`/${base}/bulk-delete`, {
    filter,
    confirmation: BULK_DELETE_CONFIRMATION,
  })
}

/** Bulk archive by explicit ids (no token needed in this mode). */
export function bulkArchiveByIds(base: string, ids: (string | number)[]): Promise<BulkActionResult> {
  return api.post<BulkActionResult>(`/${base}/bulk-archive`, { ids })
}

/** Bulk archive every row matching the list endpoint's filter params. */
export function bulkArchiveByFilter(base: string, filter: BulkFilter): Promise<BulkActionResult> {
  return api.post<BulkActionResult>(`/${base}/bulk-archive`, {
    filter,
    confirmation: BULK_ARCHIVE_CONFIRMATION,
  })
}

/**
 * Fetch every row matching a list endpoint's filters (500 per page),
 * for "select all N matching" across pages. Returns the rows plus the
 * server total and whether the BULK_MAX cap cut the fetch short — the
 * caller must refuse a truncated selection and ask the user to refine
 * the filters instead of acting on a partial set.
 */
export async function fetchAllMatching<T extends { id: string | number }>(
  basePath: string,
  query: BulkFilter,
): Promise<{ items: T[]; total: number; truncated: boolean }> {
  const items: T[] = []
  let skip = 0
  let total: number | null = null
  for (;;) {
    const { items: page, total: t } = await api.getPage<T>(
      `${basePath}${buildQuery({ ...query, skip, limit: 500 })}`,
    )
    if (t !== null) total = t
    items.push(...page)
    skip += page.length
    if (items.length > BULK_MAX) {
      return { items: items.slice(0, BULK_MAX), total: total ?? items.length, truncated: true }
    }
    if (page.length === 0) break
    if (total !== null && skip >= total) break
    if (page.length < 500) break
  }
  return { items, total: total ?? items.length, truncated: false }
}

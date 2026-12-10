/**
 * Master Scan API (MosNIC 1.30.11, master-scan brief §11).
 *
 * The backend contract the parallel backend worker is building:
 *   POST /master-scans            -> create a master run
 *   GET  /master-scans            -> list master runs
 *   GET  /master-scans/{id}       -> one run + its stages + rule-firing record
 *   POST /master-scans/{id}/cancel
 *   POST /master-scans/{id}/restart   (new run from the same frozen plan)
 *   DELETE /master-scans/{id}
 *   POST /master-scans/bulk-delete    {ids} (superadmin only, on top of masterscan.delete)
 *   GET  /master-scans/{id}/graph     (merged stage graphs)
 *   GET  /master-scans/{id}/report    (combined report — redirects to the reports flow)
 *
 * Shapes follow brief §1.1 and the reconciled backend contract:
 * per-engine settings travel as `engine_options`, handoff toggles as
 * `handoffs` keyed by rule id (R1…R16), and the rule-firing record
 * arrives as `rule_firings` (each {rule, name, fired, reason, detail}).
 */
import { api, asArray, saveBlob } from './client'
import type { EngineGraph } from './types'

export type MasterMode = 'sequential' | 'parallel' | 'smart'
export type MasterStatus = 'pending' | 'running' | 'completed' | 'failed' | 'cancelled'
export type MasterStageStatus = 'pending' | 'running' | 'completed' | 'failed' | 'cancelled' | 'skipped'

export interface MasterStage {
  id: string | number
  seq: number
  engine: string
  /** "table" (own run table) or "scan" (scans table). */
  kind?: string | null
  run_id?: string | number | null
  scan_id?: string | number | null
  status: MasterStageStatus
  stage?: string | null
  /** Which handoff rule created this stage, or "plan". */
  trigger?: string | null
  /** The exact data the rule passed (hosts, ports, URLs). */
  trigger_detail?: Record<string, unknown> | null
  /** Live note from the underlying stage run row. */
  progress_note?: string | null
  error?: string | null
  /** Counts copied from the stage run at completion. */
  result_counts?: Record<string, number> | null
  elapsed_seconds?: number | null
  started_at?: string | null
  ended_at?: string | null
  created_at?: string | null
}

/** One row of the rule-firing record (brief §4.3): which rule fired
 *  with what data, and which did not fire and why. */
export interface MasterRuleFiring {
  rule: string
  /** Plain-language name of the rule, when the backend sends it. */
  name?: string | null
  fired: boolean
  /** Why it did not fire (e.g. "no web ports found"). */
  reason?: string | null
  /** The data the rule passed, when it fired. */
  detail?: Record<string, unknown> | null
  data?: unknown
}

export interface MasterRun {
  id: string | number
  name?: string | null
  targets: string[] | string
  expanded_targets?: string[] | null
  mode: MasterMode
  status: MasterStatus
  stage?: string | null
  progress_note?: string | null
  plan?: Record<string, unknown> | null
  has_failures?: boolean
  warnings?: string[]
  error?: string | null
  elapsed_seconds?: number | null
  stages?: MasterStage[]
  rule_firings?: MasterRuleFiring[]
  created_at?: string | null
  started_at?: string | null
  ended_at?: string | null
}

export interface MasterScanCreate {
  name?: string
  targets: string[]
  mode: MasterMode
  /** Engine slugs, in plan order. */
  engines: string[]
  /** Per-engine options, keyed by engine slug; keys are the backend
   *  option keys (the engineConfigs.ts field keys). Secrets are never
   *  sent here — the backend re-reads them from Settings at stage
   *  creation (brief §1.3). */
  engine_options?: Record<string, Record<string, unknown>>
  /** Fast-scanner choice for the port sweep (smart mode). */
  fast_scanner?: 'masscan' | 'zmap'
  /** Handoff toggles (smart mode only), keyed by rule id (R1…R16). */
  handoffs?: Record<string, boolean>
}

export interface MasterBulkResult {
  deleted: number
  ids: (string | number)[]
  skipped?: { id: string | number; reason: string }[]
}

export async function listMasterScans(params?: { limit?: number; skip?: number }): Promise<MasterRun[]> {
  const q = new URLSearchParams()
  if (params?.limit !== undefined) q.set('limit', String(params.limit))
  if (params?.skip !== undefined) q.set('skip', String(params.skip))
  const s = q.toString()
  const data = await api.get<MasterRun[] | { items: MasterRun[] }>(`/master-scans${s ? `?${s}` : ''}`)
  return asArray<MasterRun>(data)
}

export function getMasterScan(id: string | number): Promise<MasterRun> {
  return api.get<MasterRun>(`/master-scans/${id}`)
}

export function createMasterScan(payload: MasterScanCreate): Promise<MasterRun> {
  return api.post<MasterRun>('/master-scans', payload)
}

export function cancelMasterScan(id: string | number): Promise<MasterRun> {
  return api.post<MasterRun>(`/master-scans/${id}/cancel`)
}

export function restartMasterScan(id: string | number): Promise<MasterRun> {
  return api.post<MasterRun>(`/master-scans/${id}/restart`)
}

export function deleteMasterScan(id: string | number): Promise<{ status: string }> {
  return api.del<{ status: string }>(`/master-scans/${id}`)
}

export function bulkDeleteMasterScans(ids: (string | number)[]): Promise<MasterBulkResult> {
  return api.post<MasterBulkResult>('/master-scans/bulk-delete', { ids })
}

export function getMasterScanGraph(id: string | number): Promise<EngineGraph> {
  return api.get<EngineGraph>(`/master-scans/${id}/graph`)
}

/**
 * Combined master report (brief §7.1, §11: GET /{id}/report redirects
 * to the reports flow). The endpoint answers with the finished report
 * file (PDF/CSV) or, when the report is still a reports-flow object,
 * with JSON carrying its report id — handle both, never save JSON as a
 * file. Returns the report id when one came back, so the caller can
 * navigate to the Reports page.
 */
export async function openMasterScanReport(id: string | number): Promise<{ report_id?: string | number }> {
  const { blob, filename } = await api.download(`/master-scans/${id}/report`)
  if (blob.type.includes('json') || /\.json$/i.test(filename)) {
    try {
      const parsed = JSON.parse(await blob.text()) as { report_id?: string | number; id?: string | number }
      if (parsed.report_id !== undefined || parsed.id !== undefined) {
        return { report_id: parsed.report_id ?? parsed.id }
      }
    } catch {
      // Not JSON after all — fall through and save the file.
    }
  }
  saveBlob(blob, filename || `master-scan-${id}-report`)
  return {}
}

/** A master run is live while it can still change. */
export function masterRunIsActive(run: MasterRun | null | undefined): boolean {
  if (!run) return false
  return ['pending', 'running'].includes((run.status || '').toLowerCase())
}

/** Stage rows in plan order. */
export function masterStages(run: MasterRun | null | undefined): MasterStage[] {
  const rows = Array.isArray(run?.stages) ? [...run.stages] : []
  rows.sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
  return rows
}

/** The backend's canonical rule-firing record. */
export function masterRuleFirings(run: MasterRun | null | undefined): MasterRuleFiring[] {
  return Array.isArray(run?.rule_firings) ? run.rule_firings : []
}

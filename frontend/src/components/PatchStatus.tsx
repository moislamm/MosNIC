/**
 * Shared patch-status rendering (1.28.0) — one source of truth for
 * the five patch states, so the Patch tracking page, HostDetail card,
 * Inventory chip and dashboard widget can never disagree on wording
 * or colour. "ok" means "no known vulnerabilities for this version"
 * — never "up to date", never "fully patched".
 */
import { Link } from 'react-router-dom'
import { Badge } from './ui'
import { PATCH_SOURCE_LABELS, PATCH_STATE_LABELS, type PatchCve, type PatchSignal, type PatchState } from '../api/types'

export function patchStateColor(state: string): 'red' | 'amber' | 'green' | 'slate' | 'blue' {
  switch (state) {
    case 'vulnerable-kev':
      return 'red'
    case 'vulnerable':
      return 'amber'
    case 'ok':
      return 'green'
    case 'unknown':
      return 'slate'
    case 'not-covered':
      return 'slate'
    default:
      return 'blue'
  }
}

export function PatchStateBadge({ state }: { state: string }) {
  const label = (PATCH_STATE_LABELS as Record<string, string>)[state] ?? state
  return <Badge color={patchStateColor(state)}>{label}</Badge>
}

export function patchSourceLabel(source?: string | null): string {
  if (!source) return '—'
  return PATCH_SOURCE_LABELS[source] ?? source
}

/** One CVE line: id (NVD link) + CVSS band + KEV flag + fixed-in.
 *  "no fixed version published" is stated, never invented. */
export function PatchCveLine({ cve }: { cve: PatchCve }) {
  const nvd = cve.nvd || `https://nvd.nist.gov/vuln/detail/${cve.id}`
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <a href={nvd} target="_blank" rel="noreferrer" className="font-mono text-xs font-medium text-teal-600 hover:underline dark:text-teal-400">
        {cve.id}
      </a>
      {cve.band ? <Badge color={cve.band === 'Critical' ? 'red' : cve.band === 'High' ? 'amber' : 'slate'}>{cve.band}</Badge> : null}
      {typeof cve.cvss === 'number' ? <span className="text-xs tabular-nums text-slate-500">{cve.cvss.toFixed(1)}</span> : null}
      {cve.kev ? <Badge color="red">Known exploited</Badge> : null}
      <span className="text-xs text-slate-500 dark:text-slate-400">
        {cve.fixed_in ? `Fixed in ${cve.fixed_in}` : 'No fixed version published'}
      </span>
      {cve.also_found_by ? (
        <Link to="/vulnerabilities" className="text-xs text-teal-600 hover:underline dark:text-teal-400">
          Also found by {cve.also_found_by}
        </Link>
      ) : null}
    </span>
  )
}

/** The worst signal of a device (worst state first, then the one
 *  with the highest CVSS). Null when the device has no signals. */
export function worstSignal(signals: PatchSignal[] | null | undefined): PatchSignal | null {
  if (!signals || signals.length === 0) return null
  const rank: Record<string, number> = { 'vulnerable-kev': 0, vulnerable: 1, ok: 2, unknown: 3, 'not-covered': 4 }
  const sorted = [...signals].sort((a, b) => {
    const r = (rank[a.state] ?? 5) - (rank[b.state] ?? 5)
    if (r !== 0) return r
    const aCvss = Math.max(0, ...(a.cves ?? []).map((c) => c.cvss ?? 0))
    const bCvss = Math.max(0, ...(b.cves ?? []).map((c) => c.cvss ?? 0))
    return bCvss - aCvss
  })
  return sorted[0]
}

/** The top CVE of a signal (highest CVSS, KEV first). */
export function topCve(signal: PatchSignal | null | undefined): PatchCve | null {
  const cves = signal?.cves ?? []
  if (cves.length === 0) return null
  return [...cves].sort((a, b) => {
    if (Boolean(b.kev) !== Boolean(a.kev)) return b.kev ? 1 : -1
    return (b.cvss ?? 0) - (a.cvss ?? 0)
  })[0]
}

export type { PatchState }

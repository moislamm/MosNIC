import { Link } from 'react-router-dom'
import type { Finding, FindingSeverity, FindingSource, FindingsSummary } from '../api/types'
import { FINDING_SOURCES, SEVERITY_ORDER } from '../api/types'
import { Badge, EmptyState, formatDateTime } from './ui'
import { IntelButton, type IntelKind } from './IntelLookup'

/** WHOIS / DNS hook (1.17.9): a finding host is an IP or a hostname —
 *  the button kind follows its shape (the button itself hides for
 *  private IPs and the panel enforces the rest after resolution). */
function intelKindForHost(host: string): IntelKind {
  return /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':') ? 'ip' : 'domain'
}

/** The source of a finding, normalised. Rows without a source are
 *  Nuclei findings — that is the only source the backend produces
 *  today, and pre-contract rows carry no source field. */
export function findingSource(f: Finding): FindingSource {
  const s = (f.source || '').toLowerCase()
  if (s === 'zap' || s === 'metasploit' || s === 'nuclei') return s
  if (s === 'default-creds') return 'default-creds'
  if (s === 'misp-ioc') return 'misp-ioc'
  return 'nuclei'
}

export function sourceLabel(source: FindingSource | string): string {
  const s = (source || '').toLowerCase()
  if (s === 'zap') return 'ZAP'
  if (s === 'metasploit') return 'Metasploit'
  if (s === 'default-creds') return 'Default credentials'
  if (s === 'misp-ioc') return 'Known bad addresses'
  return 'Nuclei'
}

/** Badge colour per source: nuclei blue, ZAP purple, Metasploit orange,
 *  default credentials red (a working login is the most urgent kind),
 *  known-bad addresses red (a listed address is equally urgent). */
export function sourceColor(source: FindingSource | string): 'blue' | 'purple' | 'orange' | 'red' {
  switch ((source || '').toLowerCase()) {
    case 'zap':
      return 'purple'
    case 'metasploit':
      return 'orange'
    case 'default-creds':
      return 'red'
    case 'misp-ioc':
      return 'red'
    default:
      return 'blue'
  }
}

export function SourceBadge({ source }: { source: FindingSource | string }) {
  return <Badge color={sourceColor(source)}>{sourceLabel(source)}</Badge>
}

/** Plain-language summary of what a finding means, if the backend
 *  supplied one (FindingOut.plain_summary — required for zap /
 *  metasploit rows). Falls back to null; callers render `description`. */
export function findingPlainSummary(f: Finding): string | null {
  const v = f.plain_summary
  return v && v.trim() ? v.trim() : null
}

/** Was this weakness actually exploited during the test? Derived from
 *  the real backend signal: a non-null `session_id` means a
 *  Metasploit session opened — that session IS the proof (see
 *  scanner/metasploit_policy.py + _store_findings). True = proved;
 *  false = a Metasploit finding with no session (checked only, or the
 *  exploit did not open a session); null = not an exploitation check
 *  (Nuclei/ZAP detections). */
export function findingProven(f: Finding): boolean | null {
  if (findingSource(f) !== 'metasploit') return null
  return f.session_id !== undefined && f.session_id !== null
}

/** Plain-words "what this means" for a finding. Prefers the backend's
 *  plain-language summary; otherwise derives one honest sentence from
 *  the session proof for Metasploit findings (never invents attacker
 *  consequences for detections that were not exploited). */
export function findingWhatItMeans(f: Finding): string | null {
  const plain = findingPlainSummary(f)
  if (plain) return plain
  if (findingSource(f) === 'metasploit') {
    const proven = findingProven(f)
    if (proven === true) {
      return `Proven: this test successfully exploited “${f.name}” on ${f.host || 'this device'} (Metasploit session #${f.session_id}). An attacker on your network with the same access could do the same.`
    }
    if (proven === false) {
      return 'Checked only: the weakness was detected, but this test did not open a session on the target, so it is not proven to be exploitable.'
    }
  }
  return null
}

/** Per-source counts from a /findings/summary response (real backend
 *  field `by_source`: {"nuclei": n, "zap": n, "metasploit": n}).
 *  Also accepts `sources` or flat nuclei/zap/metasploit keys. */
export function summaryBySource(summary: FindingsSummary | null | undefined): Partial<Record<FindingSource, number>> | null {
  if (!summary) return null
  const merged: Partial<Record<FindingSource, number>> = {}
  for (const src of [summary.by_source, summary.sources]) {
    if (src) {
      for (const k of FINDING_SOURCES) {
        if (typeof src[k] === 'number') merged[k] = src[k] as number
      }
    }
  }
  for (const k of FINDING_SOURCES) {
    const v = (summary as unknown as Record<string, unknown>)[k]
    if (typeof v === 'number') merged[k] = v
  }
  return Object.keys(merged).length ? merged : null
}

/** Badge colour per severity (uses the shared Badge palette).
 *  Single severity colour system, shared with the dashboard charts:
 *  critical red, high orange, medium amber, low blue, info grey/slate. */
export function severityColor(severity: string): 'red' | 'orange' | 'amber' | 'blue' | 'slate' {
  switch ((severity || '').toLowerCase()) {
    case 'critical':
      return 'red'
    case 'high':
      return 'orange'
    case 'medium':
      return 'amber'
    case 'low':
      return 'blue'
    default:
      return 'slate'
  }
}

/** Hex colours matching severityColor, for Recharts fills. */
export const SEVERITY_HEX: Record<string, string> = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#d97706',
  low: '#0284c7',
  info: '#64748b',
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge color={severityColor(severity)}>{severity}</Badge>
}

/** Worst (highest-ranked) severity with a non-zero count, or null. */
export function worstSeverity(summary: FindingsSummary | null | undefined): FindingSeverity | null {
  if (!summary) return null
  for (const s of SEVERITY_ORDER) {
    if ((summary[s] ?? 0) > 0) return s
  }
  return null
}

export function worstSeverityOf(findings: Finding[]): FindingSeverity | null {
  for (const s of SEVERITY_ORDER) {
    if (findings.some((f) => (f.severity || '').toLowerCase() === s)) return s
  }
  return null
}

/** Severity counts as small linked cards. Each count links to the
 *  Vulnerabilities page pre-filtered to that severity. When `onSelect`
 *  is given (the Vulnerabilities page itself), the cards are toggle
 *  buttons instead: clicking filters the list in place, clicking the
 *  active one again clears it — a plain link to the same route would
 *  not re-filter, because the page stays mounted and its filter state
 *  is initialised from the URL only once. */
export function FindingsSummaryCards({
  summary,
  extraParams,
  onSelect,
  activeSeverity,
}: {
  summary: FindingsSummary
  /** Extra query params (e.g. scan_id / device_id) to carry into the links. */
  extraParams?: Record<string, string>
  /** Toggle handler: called with the severity, or '' for the Total card (clear). */
  onSelect?: (severity: string) => void
  activeSeverity?: string
}) {
  const counts: { severity: FindingSeverity | 'total'; label: string; value: number }[] = [
    { severity: 'total', label: 'Total', value: summary.total ?? 0 },
    ...SEVERITY_ORDER.map((s) => ({ severity: s as FindingSeverity | 'total', label: s[0].toUpperCase() + s.slice(1), value: summary[s] ?? 0 })),
  ]
  return (
    <div className="grid grid-cols-3 gap-3 sm:grid-cols-6">
      {counts.map((c) => {
        const active = onSelect !== undefined && c.severity !== 'total' && activeSeverity === c.severity
        const inner = (
          <>
            <p className="text-2xl font-bold tabular-nums">{c.value}</p>
            <p className="mt-1 text-xs font-medium text-slate-500 dark:text-slate-400">
              {c.severity === 'total' ? (
                c.label
              ) : (
                <SeverityBadge severity={c.severity} />
              )}
            </p>
          </>
        )
        const cls = `rounded-lg border p-3 text-center ${active ? 'border-teal-500 bg-teal-50 ring-1 ring-teal-500 dark:bg-teal-950' : 'border-slate-200 hover:border-teal-500 dark:border-slate-700'}`
        if (onSelect) {
          return (
            <button
              key={c.severity}
              type="button"
              aria-pressed={active}
              title={
                c.severity === 'total'
                  ? 'Click to clear the severity filter'
                  : active
                    ? `Click to clear the ${c.label.toLowerCase()} filter`
                    : `Click to show only ${c.label.toLowerCase()} findings`
              }
              onClick={() => onSelect(c.severity === 'total' ? '' : c.severity)}
              className={cls}
            >
              {inner}
            </button>
          )
        }
        const q = new URLSearchParams({ ...(extraParams || {}) })
        if (c.severity !== 'total') q.set('severity', c.severity)
        return (
          <Link
            key={c.severity}
            to={`/vulnerabilities?${q.toString()}`}
            className={cls}
          >
            {inner}
          </Link>
        )
      })}
    </div>
  )
}

/** Per-source counts as small linked cards, from a /findings/summary
 *  response. Renders nothing when the backend returns no per-source
 *  counts (callers fall back to the severity cards + total only).
 *  As with FindingsSummaryCards, `onSelect` turns the cards into
 *  toggle buttons for the Vulnerabilities page itself. */
export function FindingsBySourceCards({
  summary,
  extraParams,
  onSelect,
  activeSource,
}: {
  summary: FindingsSummary
  /** Extra query params (e.g. scan_id / device_id) to carry into the links. */
  extraParams?: Record<string, string>
  /** Toggle handler: called with the source. */
  onSelect?: (source: string) => void
  activeSource?: string
}) {
  const bySource = summaryBySource(summary)
  if (!bySource) return null
  return (
    <div className="grid grid-cols-3 gap-3">
      {FINDING_SOURCES.map((s) => {
        const active = onSelect !== undefined && activeSource === s
        const inner = (
          <>
            <p className="text-2xl font-bold tabular-nums">{bySource[s] ?? 0}</p>
            <p className="mt-1 text-xs font-medium text-slate-500 dark:text-slate-400">
              <SourceBadge source={s} />
            </p>
          </>
        )
        const cls = `rounded-lg border p-3 text-center ${active ? 'border-teal-500 bg-teal-50 ring-1 ring-teal-500 dark:bg-teal-950' : 'border-slate-200 hover:border-teal-500 dark:border-slate-700'}`
        if (onSelect) {
          return (
            <button
              key={s}
              type="button"
              aria-pressed={active}
              title={active ? `Click to clear the ${sourceLabel(s)} filter` : `Click to show only ${sourceLabel(s)} findings`}
              onClick={() => onSelect(s)}
              className={cls}
            >
              {inner}
            </button>
          )
        }
        const q = new URLSearchParams({ ...(extraParams || {}) })
        q.set('source', s)
        return (
          <Link
            key={s}
            to={`/vulnerabilities?${q.toString()}`}
            className={cls}
          >
            {inner}
          </Link>
        )
      })}
    </div>
  )
}

/** "Findings with a CVE" count card, from /findings/summary
 *  `with_cve`. A toggle button: clicking filters the list to findings
 *  carrying a CVE id, clicking again clears it. */
export function FindingsCveCard({
  count,
  active,
  onSelect,
}: {
  count: number
  active?: boolean
  onSelect?: () => void
}) {
  return (
    <button
      type="button"
      aria-pressed={!!active}
      title={active ? 'Click to clear the “with a CVE” filter' : 'Click to show only findings with a CVE'}
      onClick={() => onSelect?.()}
      className={`w-40 rounded-lg border p-3 text-center ${active ? 'border-teal-500 bg-teal-50 ring-1 ring-teal-500 dark:bg-teal-950' : 'border-slate-200 hover:border-teal-500 dark:border-slate-700'}`}
    >
      <p className="text-2xl font-bold tabular-nums">{count}</p>
      <p className="mt-1 text-xs font-medium text-slate-500 dark:text-slate-400">With a CVE</p>
    </button>
  )
}

/** Top hosts by finding count, from /findings/summary `by_host`.
 *  Each host is a toggle button: clicking filters the list to that
 *  host, clicking again clears it. Renders nothing when empty. */
export function FindingsByHostCards({
  hosts,
  activeHost,
  onSelect,
}: {
  hosts: { host: string; device_id: string | null; count: number }[]
  activeHost?: string
  onSelect?: (host: string) => void
}) {
  if (!hosts.length) return null
  return (
    <div>
      <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
        Findings by host — click a host to filter
      </p>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {hosts.map((h) => {
          const active = activeHost === h.host
          return (
            <div key={h.host} className="flex flex-col items-center gap-1">
              <button
                type="button"
                aria-pressed={active}
                title={active ? `Click to clear the host filter (${h.host})` : `Click to show only findings on ${h.host}`}
                onClick={() => onSelect?.(h.host)}
                className={`w-full rounded-lg border p-3 text-center ${active ? 'border-teal-500 bg-teal-50 ring-1 ring-teal-500 dark:bg-teal-950' : 'border-slate-200 hover:border-teal-500 dark:border-slate-700'}`}
              >
                <p className="text-2xl font-bold tabular-nums">{h.count}</p>
                <p className="mt-1 break-all font-mono text-xs text-slate-500 dark:text-slate-400">{h.host}</p>
              </button>
              <IntelButton target={h.host} kind={intelKindForHost(h.host)} />
            </div>
          )
        })}
      </div>
    </div>
  )
}

/** Per-source counts derived from a loaded findings list (used on Scan
 *  Detail, where the summary endpoint may not carry per-source counts
 *  yet). Renders nothing when the list is empty. */
export function FindingsBySourceCounts({
  findings,
  extraParams,
}: {
  findings: Finding[]
  extraParams?: Record<string, string>
}) {
  if (!findings.length) return null
  const counts: Record<FindingSource, number> = { nuclei: 0, zap: 0, metasploit: 0, 'default-creds': 0, 'misp-ioc': 0 }
  for (const f of findings) counts[findingSource(f)]++
  return (
    <div className="grid grid-cols-3 gap-3">
      {FINDING_SOURCES.map((s) => {
        const q = new URLSearchParams({ ...(extraParams || {}) })
        q.set('source', s)
        return (
          <Link
            key={s}
            to={`/vulnerabilities?${q.toString()}`}
            className="rounded-lg border border-slate-200 p-3 text-center hover:border-teal-500 dark:border-slate-700"
          >
            <p className="text-2xl font-bold tabular-nums">{counts[s]}</p>
            <p className="mt-1 text-xs font-medium text-slate-500 dark:text-slate-400">
              <SourceBadge source={s} />
            </p>
          </Link>
        )
      })}
    </div>
  )
}

/** Compact findings table. Each row links to the Vulnerabilities page
 *  filtered to that finding's template, where the full detail opens. */
export function FindingsTable({ findings }: { findings: Finding[] }) {
  if (!findings.length) {
    return <EmptyState title="No findings" sub="No vulnerabilities were found for this scope." />
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
            <th className="px-4 py-3">Severity</th>
            <th className="px-4 py-3">Source</th>
            <th className="px-4 py-3">Finding</th>
            <th className="px-4 py-3">Template</th>
            <th className="px-4 py-3">Host</th>
            <th className="px-4 py-3">Port</th>
            <th className="px-4 py-3">Found</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <tr key={String(f.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
              <td className="px-4 py-3">
                <SeverityBadge severity={f.severity} />
              </td>
              <td className="px-4 py-3">
                <SourceBadge source={findingSource(f)} />
              </td>
              <td className="px-4 py-3 font-medium">
                <Link to={`/vulnerabilities?search=${encodeURIComponent(f.template_id)}`} className="hover:text-teal-600">
                  {f.name}
                </Link>
              </td>
              <td className="px-4 py-3 font-mono text-xs">{f.template_id}</td>
              <td className="px-4 py-3 font-mono text-xs">
                <span className="inline-flex flex-wrap items-center gap-1">
                  {f.device_id ? (
                    <Link to={`/devices/${f.device_id}`} className="hover:text-teal-600">
                      {f.host || '—'}
                    </Link>
                  ) : (
                    f.host || '—'
                  )}
                  {f.host && <IntelButton target={f.host} kind={intelKindForHost(f.host)} />}
                </span>
              </td>
              <td className="px-4 py-3 font-mono text-xs">{f.port ? `${f.port}${f.protocol ? `/${f.protocol}` : ''}` : '—'}</td>
              <td className="px-4 py-3 text-xs text-slate-500">{formatDateTime(f.matched_at || f.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** A real CVE id (CVE-YYYY-NNNN…), the only shape ever linked to NVD.
 *  Anything else is rendered as plain text — never linked, never
 *  invented. */
export function isCveId(value: string): boolean {
  return /^CVE-\d{4}-\d{4,}$/i.test(value.trim())
}

/** NVD detail URL built from a real CVE id only. Callers must check
 *  isCveId first; this returns null for anything that is not a CVE. */
export function nvdUrl(cveId: string): string | null {
  const id = cveId.trim().toUpperCase()
  return isCveId(id) ? `https://nvd.nist.gov/vuln/detail/${id}` : null
}

/** Only http(s) URLs are ever rendered as clickable links. */
export function isHttpUrl(value: string): boolean {
  return /^https?:\/\/\S+$/i.test(value.trim())
}

/** The CVEs attached to a finding (enriched backend field `cve_ids`;
 *  empty when the backend has not enriched it or there is no CVE). */
export function findingCves(f: Finding): string[] {
  return Array.isArray(f.cve_ids) ? f.cve_ids.filter((c) => typeof c === 'string' && c.trim()) : []
}

/** True when the finding carries a CVSS score (enriched backend field
 *  `cvss_score`). A null/missing score means "no CVE, no score" — the
 *  UI must say so, never show a made-up number. */
export function findingCvssScore(f: Finding): number | null {
  return typeof f.cvss_score === 'number' && Number.isFinite(f.cvss_score) ? f.cvss_score : null
}

/** CVSS severity band (0.1–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High,
 *  9.0–10.0 Critical) derived from the score when the backend did not
 *  supply `cvss_severity`; the backend value wins when present. */
export function cvssBand(score: number | null, supplied?: string | null): string | null {
  if (supplied && supplied.trim()) return supplied.trim()
  if (score === null) return null
  if (score >= 9.0) return 'Critical'
  if (score >= 7.0) return 'High'
  if (score >= 4.0) return 'Medium'
  if (score > 0) return 'Low'
  return 'None'
}

/** Full detail for one finding (used in the Vulnerabilities drawer and
 *  in the Reports interactive vulnerability view). Shows the CVSS score
 *  prominently when the backend enriched the finding, and says plainly
 *  "No CVE — tool severity only" when it did not — a missing score is
 *  never rendered as a number. CVE ids link to NVD; remediation links
 *  open in a new tab. When `onFilterCve` is given (Vulnerabilities
 *  page), each CVE also gets a "Filter list" button that filters the
 *  findings list to that CVE id. */
export function FindingDetail({ finding, onFilterCve }: { finding: Finding; onFilterCve?: (cve: string) => void }) {
  const whatItMeans = findingWhatItMeans(finding)
  const proven = findingSource(finding) === 'metasploit' ? findingProven(finding) : null
  const cvss = findingCvssScore(finding)
  const cvssBandLabel = cvssBand(cvss, finding.cvss_severity)
  const cves = findingCves(finding)
  const remediationLinks = Array.isArray(finding.remediation_links)
    ? finding.remediation_links.filter((u) => typeof u === 'string' && u.trim())
    : []
  return (
    <div className="space-y-4 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={finding.severity} />
        <SourceBadge source={findingSource(finding)} />
        {finding.kev_exploited === true && <Badge color="red">Known exploited — CISA KEV</Badge>}
        {proven === true && <Badge color="green">Proven — Metasploit session #{finding.session_id} opened</Badge>}
        {proven === false && <Badge color="slate">Checked only — not exploited</Badge>}
        <span className="font-mono text-xs text-slate-500">{finding.template_id}</span>
      </div>
      {/* CVSS — prominent, and honest when there is no score. */}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 dark:border-slate-700 dark:bg-slate-800">
        {cvss !== null ? (
          <>
            <span className="text-2xl font-bold tabular-nums">{cvss.toFixed(1)}</span>
            <span className="flex flex-col">
              <span className="text-xs font-medium uppercase tracking-wide text-slate-500">CVSS score</span>
              <span className="text-sm font-medium">{cvssBandLabel ? `CVSS ${cvssBandLabel}` : 'CVSS'}</span>
            </span>
          </>
        ) : (
          <span className="text-sm text-slate-600 dark:text-slate-300">
            No CVE — tool severity only. This finding has no CVE id, so there is no CVSS score; the severity above is the
            scanner&apos;s own rating.
          </span>
        )}
        {finding.cvss_severity && cvss === null && (
          <span className="text-sm text-slate-600 dark:text-slate-300">CVSS severity: {finding.cvss_severity}</span>
        )}
      </div>
      {cves.length > 0 && (
        <div>
          <p className="font-medium">CVE{ cves.length === 1 ? '' : 's'}</p>
          <p className="mt-1 flex flex-wrap gap-2">
            {cves.map((cve) => {
              const url = nvdUrl(cve)
              return url ? (
                <a
                  key={cve}
                  href={url}
                  target="_blank"
                  rel="noreferrer"
                  className="rounded bg-slate-200 px-2 py-1 font-mono text-xs font-medium text-teal-700 hover:underline dark:bg-slate-700 dark:text-teal-300"
                >
                  {cve.trim().toUpperCase()}
                </a>
              ) : (
                <span key={cve} className="rounded bg-slate-200 px-2 py-1 font-mono text-xs dark:bg-slate-700">
                  {cve}
                </span>
              )
            })}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">CVE links open the NVD entry in a new tab.</p>
          {onFilterCve && (
            <p className="mt-2 flex flex-wrap gap-2">
              {cves.map((cve) => (
                <button
                  key={cve}
                  type="button"
                  onClick={() => onFilterCve(cve)}
                  className="rounded bg-teal-100 px-2 py-1 text-xs font-medium text-teal-800 hover:bg-teal-200 dark:bg-teal-900 dark:text-teal-200"
                >
                  Filter list to {cve.trim().toUpperCase()}
                </button>
              ))}
            </p>
          )}
        </div>
      )}
      {finding.affected_software && (
        <div>
          <p className="font-medium">Affected software</p>
          <p className="mt-1 text-slate-600 dark:text-slate-300">{finding.affected_software}</p>
        </div>
      )}
      {whatItMeans && (
        <div className="rounded-lg bg-teal-50 p-3 dark:bg-teal-950">
          <p className="font-medium">What this means</p>
          <p className="mt-1 whitespace-pre-wrap text-slate-700 dark:text-slate-200">{whatItMeans}</p>
        </div>
      )}
      {finding.description && (
        <div>
          <p className="font-medium">Description</p>
          <p className="mt-1 whitespace-pre-wrap text-slate-600 dark:text-slate-300">{finding.description}</p>
        </div>
      )}
      <dl className="grid gap-2 sm:grid-cols-2">
        <div>
          <dt className="text-slate-500">Host</dt>
          <dd className="font-mono">
            {finding.device_id ? (
              <Link to={`/devices/${finding.device_id}`} className="text-teal-600 hover:underline">
                {finding.host || '—'}
              </Link>
            ) : (
              finding.host || '—'
            )}
          </dd>
          {finding.host && (
            <div className="mt-1">
              <IntelButton target={finding.host} kind={intelKindForHost(finding.host)} />
            </div>
          )}
        </div>
        <div>
          <dt className="text-slate-500">Port</dt>
          <dd className="font-mono">{finding.port ? `${finding.port}${finding.protocol ? `/${finding.protocol}` : ''}` : '—'}</dd>
        </div>
        {finding.module && finding.module !== finding.template_id && (
          <div className="sm:col-span-2">
            {/* 1.23.0: a known-bad-address finding's `module` is the
                feed name in plain words ("CIRCL threat feed"), so
                the row says Listed by, not Module. */}
            <dt className="text-slate-500">{findingSource(finding) === 'metasploit' ? 'Metasploit module' : findingSource(finding) === 'zap' ? 'ZAP plugin' : findingSource(finding) === 'misp-ioc' ? 'Listed by' : 'Module'}</dt>
            <dd className="break-all font-mono text-xs">{finding.module}</dd>
          </div>
        )}
        {finding.session_id !== undefined && finding.session_id !== null && (
          <div>
            <dt className="text-slate-500">Proved by session</dt>
            <dd className="font-mono">#{finding.session_id} — opened during this test</dd>
          </div>
        )}
        <div>
          {/* 1.23.0: a known-bad-address finding's `matched_at` is
              "IOC value · first seen <date>" — a sentence, not a
              timestamp — so it is shown verbatim, never parsed as a
              date. Other sources keep the formatted date. */}
          <dt className="text-slate-500">{findingSource(finding) === 'misp-ioc' ? 'Known bad address' : 'Matched'}</dt>
          <dd>{findingSource(finding) === 'misp-ioc' ? (finding.matched_at || '—') : formatDateTime(finding.matched_at || finding.created_at)}</dd>
        </div>
      </dl>
      {finding.remediation && (
        <div>
          <p className="font-medium">What to do about it</p>
          <p className="mt-1 whitespace-pre-wrap text-slate-600 dark:text-slate-300">{finding.remediation}</p>
        </div>
      )}
      {remediationLinks.length > 0 && (
        <div>
          <p className="font-medium">Remediation links</p>
          <ul className="mt-1 space-y-1">
            {remediationLinks.map((url) =>
              isHttpUrl(url) ? (
                <li key={url}>
                  <a href={url} target="_blank" rel="noreferrer" className="break-all text-teal-600 hover:underline">
                    {url}
                  </a>
                </li>
              ) : (
                <li key={url} className="break-all text-slate-600 dark:text-slate-300">
                  {url}
                </li>
              ),
            )}
          </ul>
        </div>
      )}
      {finding.reference && (
        <div>
          {/* 1.23.0: a known-bad-address finding's `reference` is the
              feed's own page — labelled as such, not "Reference". */}
          <p className="font-medium">{findingSource(finding) === 'misp-ioc' ? 'Feed page' : 'Reference'}</p>
          {/^https?:\/\//i.test(finding.reference) ? (
            <a href={finding.reference} target="_blank" rel="noreferrer" className="mt-1 block break-all text-teal-600 hover:underline">
              {finding.reference}
            </a>
          ) : (
            <p className="mt-1 break-all text-slate-600 dark:text-slate-300">{finding.reference}</p>
          )}
        </div>
      )}
      <div className="flex flex-wrap gap-2 border-t border-slate-200 pt-4 dark:border-slate-800">
        {finding.scan_id !== undefined && finding.scan_id !== null && (
          <Link to={`/scans/${finding.scan_id}`} className="rounded-lg bg-slate-200 px-3 py-2 text-sm font-medium hover:bg-slate-300 dark:bg-slate-700 dark:hover:bg-slate-600">
            View scan
          </Link>
        )}
        {finding.device_id !== undefined && finding.device_id !== null && (
          <Link to={`/devices/${finding.device_id}`} className="rounded-lg bg-slate-200 px-3 py-2 text-sm font-medium hover:bg-slate-300 dark:bg-slate-700 dark:hover:bg-slate-600">
            View host
          </Link>
        )}
      </div>
    </div>
  )
}

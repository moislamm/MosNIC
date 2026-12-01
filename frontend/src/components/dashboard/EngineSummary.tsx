import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, getErrorMessage } from '../../api/client'
import type { EngineSummary } from '../../api/dashboard'
import { Skeleton, statusColor } from '../ui'

interface EngineSummaryProps {
  slug: string
  /** Effective [from, to] of the tab's range, as UTC ISO strings. */
  from: string
  to: string
}

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const

/**
 * One engine's summary card (1.17.7, multi-dashboard-tabs-brief.md
 * §3): the card a tab's `engine-<slug>-summary` widget renders. It
 * fetches its own data (the EngineStatusWidget pattern) for the tab's
 * range: run counts by status + the five latest runs, then the
 * sections that engine's data supports — findings by severity (the
 * five finding engines), scan totals (Nmap/Masscan/ZMap), found
 * counts (harvester/amass/subfinder), results by kind (massdns/
 * SNMP), failed checks by provider (Prowler — failed checks only,
 * no pass counts are stored anywhere queryable), latest result rows
 * (SNMP). Sections an engine has no data for are hidden, never
 * invented. A tab with no runs yet shows a plain empty state.
 */
export function EngineSummary({ slug, from, to }: EngineSummaryProps) {
  const [data, setData] = useState<EngineSummary | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    let cancelled = false
    setLoading(true)
    setError('')
    api
      .get<EngineSummary>(
        `/dashboard/engine/${slug}/summary?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`,
      )
      .then((d) => {
        if (!cancelled) setData(d)
      })
      .catch((e) => {
        if (!cancelled) setError(getErrorMessage(e))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [slug, from, to])

  if (loading) return <Skeleton className="h-40" />
  if (error) {
    return (
      <p className="text-sm text-slate-500 dark:text-slate-400">
        {error.includes('disabled') || error.includes('permission')
          ? 'This engine is off, or you do not have access to it.'
          : error}
      </p>
    )
  }
  if (!data) return null

  const worst = SEVERITIES.find((s) => (data.findings?.[s] ?? 0) > 0)
  const kindEntries = data.results_by_kind
    ? Object.entries(data.results_by_kind).sort((a, b) => b[1] - a[1]).slice(0, 5)
    : []
  const providerEntries = data.provider_checks ? Object.entries(data.provider_checks) : []

  return (
    <div className="space-y-4 text-sm">
      {/* Runs */}
      <div>
        <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">Runs</p>
        <p className="mt-1">
          <span className="font-semibold">{data.runs.total}</span> in this period —{' '}
          <span className="text-emerald-700 dark:text-emerald-400">{data.runs.completed} completed</span>
          {data.runs.running > 0 && (
            <>
              {' · '}
              <span className="font-semibold text-emerald-700 dark:text-emerald-400">
                {data.runs.running} running now
              </span>
            </>
          )}
          {data.runs.failed > 0 && (
            <>
              {' · '}
              <span className="text-red-700 dark:text-red-400">{data.runs.failed} failed</span>
            </>
          )}
        </p>
      </div>

      {/* Scan totals (Nmap / Masscan / ZMap) */}
      {data.scan_totals && (
        <div>
          <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">Found</p>
          <p className="mt-1">
            <span className="font-semibold">{data.scan_totals.hosts_discovered}</span> hosts ·{' '}
            <span className="font-semibold">{data.scan_totals.ports_found}</span> ports
          </p>
        </div>
      )}

      {/* Found counts (harvester / amass / subfinder) */}
      {data.found && (
        <div>
          <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">Found</p>
          <p className="mt-1">
            <span className="font-semibold">{data.found.hosts}</span> hosts ·{' '}
            <span className="font-semibold">{data.found.ips}</span> IPs
            {data.found.emails > 0 && (
              <>
                {' · '}
                <span className="font-semibold">{data.found.emails}</span> emails
              </>
            )}
          </p>
        </div>
      )}

      {/* Findings by severity (the five finding engines) */}
      {data.findings && (
        <div>
          <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">Findings</p>
          <p className="mt-1">
            {SEVERITIES.map((s, i) => (
              <span key={s}>
                {i > 0 && ' · '}
                <span className={data.findings![s] > 0 ? 'font-semibold' : 'text-slate-500 dark:text-slate-400'}>
                  {data.findings![s]} {s}
                </span>
              </span>
            ))}
          </p>
          {worst && (
            <p className="mt-1">
              <Link
                className="text-teal-700 hover:underline dark:text-teal-400"
                to={`/vulnerabilities?source=${slug}&severity=${worst}`}
              >
                View the {worst} findings →
              </Link>
            </p>
          )}
        </div>
      )}

      {/* Results by kind (massdns / SNMP) */}
      {kindEntries.length > 0 && (
        <div>
          <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
            Results by type
          </p>
          <ul className="mt-1 space-y-0.5">
            {kindEntries.map(([kind, count]) => (
              <li key={kind} className="flex justify-between gap-2">
                <span className="font-mono text-[13px]">{kind}</span>
                <span className="font-semibold">{count}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Failed checks by provider (Prowler) */}
      {providerEntries.length > 0 && (
        <div>
          <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
            Failed checks by provider
          </p>
          <ul className="mt-1 space-y-0.5">
            {providerEntries.map(([provider, v]) => (
              <li key={provider} className="flex justify-between gap-2">
                <span className="capitalize">{provider}</span>
                <span>
                  <span className="font-semibold text-red-700 dark:text-red-400">{v.failed} failed</span>
                  {v.accounts.length > 0 && <span className="text-slate-500 dark:text-slate-400"> · {v.accounts.join(', ')}</span>}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Latest result rows (SNMP) */}
      {data.latest_results && data.latest_results.length > 0 && (
        <div>
          <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
            Latest results
          </p>
          <ul className="mt-1 space-y-0.5">
            {data.latest_results.map((r, i) => (
              <li key={`${r.kind}-${i}`} className="flex justify-between gap-2">
                <span className="font-mono text-[13px]">{r.kind}</span>
                <span className="truncate text-slate-600 dark:text-slate-300" title={r.value}>
                  {r.value}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Latest runs */}
      {data.latest.length > 0 ? (
        <div>
          <p className="text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">
            Latest runs
          </p>
          <ul className="mt-1 space-y-1.5">
            {data.latest.map((run) => (
              <li key={run.id} className="flex flex-wrap items-center gap-2">
                <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ${statusColor(run.status)}`}>
                  {run.status}
                </span>
                <span className="min-w-0 flex-1 truncate" title={run.target ?? run.scan_type ?? ''}>
                  {run.target ?? run.scan_type ?? run.id.slice(0, 8)}
                </span>
                {run.results_count !== undefined && run.results_count !== null && (
                  <span className="text-slate-500 dark:text-slate-400">{run.results_count} results</span>
                )}
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <p className="text-slate-500 dark:text-slate-400">
          No runs yet in this period — run {data.label} to see a summary here.
        </p>
      )}

      <p>
        <Link className="text-teal-700 hover:underline dark:text-teal-400" to={`/${slug}`}>
          Open {data.label} →
        </Link>
      </p>
    </div>
  )
}

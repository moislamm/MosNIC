/** WS-B: shared posture-score UI — colour bands, badge, history chart
 *  and the "How is this scored?" explainer. The formula is documented
 *  here and in backend/app/services/posture.py; the two must stay in
 *  sync. Scores are real (computed from findings + open ports); a
 *  device with no issues scores 100 with "no issues found yet".
 */
import { useState } from 'react'
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import type { PostureBreakdownItem, PostureHistoryRow } from '../api/types'
import { Badge } from './ui'

export type ScoreBand = 'good' | 'fair' | 'poor' | 'critical'

export function scoreBand(score: number): ScoreBand {
  if (score >= 80) return 'good'
  if (score >= 60) return 'fair'
  if (score >= 40) return 'poor'
  return 'critical'
}

export const SCORE_COLORS: Record<ScoreBand, string> = {
  good: '#16a34a',
  fair: '#d97706',
  poor: '#ea580c',
  critical: '#dc2626',
}

export const SCORE_LABELS: Record<ScoreBand, string> = {
  good: 'Good',
  fair: 'Fair',
  poor: 'Poor',
  critical: 'Critical',
}

export function ScoreBadge({ score, band }: { score: number; band?: ScoreBand }) {
  const b = band ?? scoreBand(score)
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold tabular-nums"
      style={{ backgroundColor: `${SCORE_COLORS[b]}1f`, color: SCORE_COLORS[b] }}
      title={`Security posture score ${score}/100 — ${SCORE_LABELS[b]}`}
    >
      <span className="inline-block h-2 w-2 rounded-full" style={{ backgroundColor: SCORE_COLORS[b] }} aria-hidden="true" />
      {score}
    </span>
  )
}

export const SCORING_FORMULA = [
  'Start at 100.',
  'Findings: critical −20, high −10, medium −5, low −2, info 0 each (total finding deductions capped at −60).',
  'Proven exploits: −10 each (capped at −20) — a Metasploit finding with a live session, or a ZAP finding at high severity or above.',
  'Risky open ports: telnet 23 −10, FTP 21 −8, SMB 445 −8, RDP 3389 −8, VNC 5900 −8, SNMP 161 −5; every other open port −1 (capped at −10).',
  'Default-credential finding: −15 each.',
  'Not seen in over 30 days: −5 (stale — low confidence).',
  'Network score = the mean of all device scores.',
]

export function ScoreExplainer() {
  const [open, setOpen] = useState(false)
  return (
    <div>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="text-sm font-medium text-teal-600 hover:underline dark:text-teal-400"
      >
        {open ? 'Hide scoring formula' : 'How is this scored?'}
      </button>
      {open && (
        <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-slate-600 dark:text-slate-300">
          {SCORING_FORMULA.map((line) => (
            <li key={line}>{line}</li>
          ))}
          <li>A device with no findings and no risky ports scores 100 — “no issues found yet”, never a faked number.</li>
        </ul>
      )}
    </div>
  )
}

export function PostureBreakdown({ breakdown }: { breakdown: PostureBreakdownItem[] }) {
  if (!breakdown.length) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">No issues found yet — nothing is subtracting from 100.</p>
  }
  return (
    <ul className="space-y-1.5 text-sm">
      {breakdown.map((b, i) => (
        <li key={i} className="flex items-start justify-between gap-3">
          <span className="text-slate-600 dark:text-slate-300">{b.reason}</span>
          <span className="shrink-0 font-mono font-semibold text-red-600 dark:text-red-400">{b.points}</span>
        </li>
      ))}
    </ul>
  )
}

export function PostureHistoryChart({ history, fontSize = 12 }: { history: PostureHistoryRow[]; fontSize?: number }) {
  if (!history.length) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">No score history yet — history is recorded whenever a scan completes.</p>
  }
  const data = [...history]
    .reverse()
    .map((h) => ({ date: (h.computed_at || '').slice(0, 16).replace('T', ' '), score: h.score }))
  return (
    <div className="h-48 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} />
          {/* fontSize is the text-size scale's tick (1.24.0): the X
              axis was 11 and the Y axis 12, so they sit one notch
              either side of it; the tooltip one above. Medium (12)
              renders exactly today's 11/12/13. */}
          <XAxis dataKey="date" tick={{ fontSize: fontSize - 1 }} stroke="#94a3b8" />
          <YAxis domain={[0, 100]} tick={{ fontSize }} stroke="#94a3b8" />
          <Tooltip
            contentStyle={{
              backgroundColor: 'var(--mosnic-tooltip-bg)',
              borderRadius: 8,
              border: '1px solid var(--mosnic-tooltip-border)',
              color: 'var(--mosnic-tooltip-text)',
              fontSize: fontSize + 1,
            }}
          />
          <Area type="monotone" dataKey="score" name="Score" stroke="#0d9488" fill="#0d9488" fillOpacity={0.25} strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

export function ScoreSummaryBadges({ score }: { score: number }) {
  const b = scoreBand(score)
  return <Badge color={b === 'good' ? 'green' : b === 'fair' ? 'amber' : b === 'poor' ? 'orange' : 'red'}>{SCORE_LABELS[b]}</Badge>
}

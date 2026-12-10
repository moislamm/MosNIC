import type { MetasploitMode, Scan } from '../api/types'
import { Badge } from './ui'

/**
 * Scan pipeline in plain language: network discovery always runs,
 * then whichever pen-test stages the scan asked for — Nuclei weakness
 * check, ZAP website check, Metasploit exploit test.
 *
 * Stage state is derived from the scan's flags plus the backend's
 * `stage` string (the runner sets "scanning", "vulnerability",
 * "completed", "failed"; ZAP/Metasploit stages use "zap" /
 * "metasploit" per the pen-test contract). The backend reports no
 * percentage, so no progress bar is shown — only done / in progress /
 * waiting, plus the runner's own `progress_note` in plain words when
 * it has one (e.g. "Nuclei: scanning 3 target(s)"). The raw stage
 * string is shown small for transparency; the raw console output
 * stays on the scan's Live output card.
 */

export interface PipelineStage {
  key: 'nmap' | 'vulnerability' | 'zap' | 'metasploit'
  /** Plain-language name shown in the UI. */
  label: string
  /** What is happening while this stage runs, in plain words. */
  runningText: string
  applies: boolean
}

export function pipelineStages(scan: Scan): PipelineStage[] {
  const mode: MetasploitMode = scan.metasploit_mode || 'check'
  const msRunning =
    mode === 'full'
      ? 'Running full exploitation tests — this can disrupt the target…'
      : mode === 'prove'
        ? 'Trying safe exploits to prove the weaknesses are real…'
        : 'Probing whether weaknesses exist — this changes nothing on the target…'
  const stages: PipelineStage[] = [
    {
      key: 'nmap',
      label: 'Network discovery',
      runningText: 'Discovering hosts and open ports…',
      applies: true,
    },
    {
      key: 'vulnerability',
      label: scan.nuclei_full_mode ? 'Weakness check (Nuclei) — Full mode' : 'Weakness check (Nuclei)',
      runningText: scan.nuclei_full_mode
        ? 'Checking discovered services with intrusive templates included — this can disrupt services…'
        : 'Checking discovered services for known weaknesses…',
      applies: !!scan.vulnerability_scan,
    },
    {
      key: 'zap',
      label: 'Website check (ZAP)',
      runningText: 'Checking websites for common weaknesses…',
      applies: !!scan.zap_scan,
    },
    {
      key: 'metasploit',
      label: 'Exploit test (Metasploit)',
      runningText: msRunning,
      applies: !!scan.metasploit_checks,
    },
  ]
  return stages.filter((s) => s.applies)
}

type StageState = 'done' | 'current' | 'pending' | 'failed'

function currentStageKey(scan: Scan): PipelineStage['key'] | null {
  const stage = (scan.stage || '').toLowerCase()
  if (!stage || stage === 'completed') return null
  if (stage.includes('zap')) return 'zap'
  if (stage.includes('metasploit') || stage.includes('exploit') || stage.includes('msf')) return 'metasploit'
  if (stage.includes('vuln') || stage.includes('nuclei')) return 'vulnerability'
  if (stage.includes('scan') || stage.includes('nmap') || stage.includes('discover')) return 'nmap'
  return null
}

function failedStageKey(scan: Scan): PipelineStage['key'] | null {
  const hay = `${scan.stage || ''} ${scan.error || ''}`.toLowerCase()
  if (hay.includes('zap')) return 'zap'
  if (hay.includes('metasploit') || hay.includes('exploit')) return 'metasploit'
  if (hay.includes('nuclei')) return 'vulnerability'
  return 'nmap'
}

export function stageStates(scan: Scan): { stage: PipelineStage; state: StageState }[] {
  const stages = pipelineStages(scan)
  const status = (scan.status || '').toLowerCase()
  const terminal = ['completed', 'failed', 'cancelled', 'canceled', 'error'].includes(status)
  if (status === 'completed') return stages.map((stage) => ({ stage, state: 'done' as StageState }))
  const current = currentStageKey(scan)
  const currentIdx = current ? stages.findIndex((s) => s.key === current) : -1
  if (status === 'failed' || status === 'error') {
    const failed = failedStageKey(scan)
    const failedIdx = stages.findIndex((s) => s.key === failed)
    return stages.map((stage, i) => ({
      stage,
      state: (i < failedIdx ? 'done' : i === failedIdx ? 'failed' : 'pending') as StageState,
    }))
  }
  if (terminal) {
    // Cancelled: stages before the current one finished, the rest never ran.
    return stages.map((stage, i) => ({
      stage,
      state: (currentIdx === -1 || i < currentIdx ? 'done' : 'pending') as StageState,
    }))
  }
  if (currentIdx === -1) {
    // Running, but the backend's stage string does not name a known
    // stage — say so honestly instead of guessing which stage is live.
    return stages.map((stage) => ({ stage, state: 'pending' as StageState }))
  }
  return stages.map((stage, i) => ({
    stage,
    state: (i < currentIdx ? 'done' : i === currentIdx ? 'current' : 'pending') as StageState,
  }))
}

/** Plain-language line for what the scan is doing right now. Prefers
 *  the runner's own progress_note (it names the check and the target,
 *  e.g. "Trying the SMB check on 192.168.1.10…"); otherwise the
 *  current stage's plain text; finished scans get a summary line. */
export function plainProgressLine(scan: Scan): string | null {
  const status = (scan.status || '').toLowerCase()
  if (status === 'completed') return 'Finished — all stages ran.'
  if (status === 'failed' || status === 'error') return scan.error ? `Stopped: ${scan.error}` : 'Stopped — the scan failed.'
  if (status === 'cancelled' || status === 'canceled') return 'Stopped — the scan was cancelled.'
  if (scan.progress_note && scan.progress_note.trim()) return scan.progress_note.trim()
  const states = stageStates(scan)
  const current = states.find((s) => s.state === 'current')
  if (current) return current.stage.runningText
  if (status === 'pending') return 'Waiting to start…'
  return 'Running…'
}

const DOT_CLS: Record<StageState, string> = {
  done: 'bg-emerald-500',
  current: 'bg-teal-500 ring-4 ring-teal-500/20',
  pending: 'bg-slate-300 dark:bg-slate-600',
  failed: 'bg-red-500',
}

const LABEL_CLS: Record<StageState, string> = {
  done: 'text-slate-700 dark:text-slate-200',
  current: 'font-semibold text-slate-900 dark:text-white',
  pending: 'text-slate-400 dark:text-slate-500',
  failed: 'font-semibold text-red-700 dark:text-red-300',
}

const STATE_BADGE: Record<StageState, { label: string; color: 'green' | 'teal' | 'slate' | 'red' }> = {
  done: { label: 'Done', color: 'green' },
  current: { label: 'In progress', color: 'teal' },
  pending: { label: 'Waiting', color: 'slate' },
  failed: { label: 'Failed', color: 'red' },
}

/** Pipeline stepper + plain-language progress line for one scan. */
export default function ScanStages({ scan, compact = false }: { scan: Scan; compact?: boolean }) {
  const states = stageStates(scan)
  const line = plainProgressLine(scan)
  const rawStage = (scan.stage || '').trim()
  return (
    <div>
      <ol className={`flex flex-wrap items-center gap-x-4 gap-y-2 ${compact ? 'text-xs' : 'text-sm'}`} aria-label="Scan stages">
        {states.map(({ stage, state }, i) => (
          <li key={stage.key} className="flex items-center gap-2">
            {i > 0 && <span className="h-px w-4 bg-slate-300 dark:bg-slate-600" aria-hidden="true" />}
            <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${DOT_CLS[state]}`} aria-hidden="true" />
            <span className={LABEL_CLS[state]}>{stage.label}</span>
            <Badge color={STATE_BADGE[state].color}>{STATE_BADGE[state].label}</Badge>
          </li>
        ))}
      </ol>
      {line && (
        <p className={`mt-3 ${compact ? 'text-xs' : 'text-sm'} text-slate-600 dark:text-slate-300`} aria-live="polite">
          {line}
        </p>
      )}
      {rawStage && rawStage.toLowerCase() !== 'completed' && (
        <p className="mt-1 text-xs text-slate-400 dark:text-slate-500">Backend stage: {rawStage}</p>
      )}
    </div>
  )
}

/**
 * BloodHound answers (MosNIC 1.33.0, bloodhound-brief §2.5.2): the
 * answer is a list of steps in plain words, never a raw graph dump.
 * Rendered above the generic results table (which keeps search,
 * pagination and export); the Graph tab stays the secondary view.
 * Extra shapes are read defensively — a row whose extra does not
 * carry steps/summary simply renders nothing here and still lists
 * in the table below.
 */
import type { EngineResult } from '../../api/types'
import { Badge } from '../../components/ui'

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null
}

function text(v: unknown): string {
  return typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v)
}

/** One step as a plain sentence. Steps arrive either as ready-made
 *  strings or as {from, relation, to}-shaped objects (several key
 *  spellings are accepted so a backend rename cannot blank them). */
export function stepText(step: unknown): string {
  if (typeof step === 'string') return step
  const o = asRecord(step)
  if (!o) return ''
  const label = text(o.label ?? o.text ?? o.description)
  if (label) return label
  const from = text(o.from ?? o.principal ?? o.source ?? o.start)
  const relation = text(o.relation ?? o.relationship ?? o.edge ?? o.via)
  const to = text(o.to ?? o.next ?? o.target ?? o.end)
  return [from, relation, to].filter(Boolean).join(' ')
}

export function pathSteps(result: EngineResult): string[] {
  const steps = result.extra?.steps
  if (!Array.isArray(steps)) return []
  return steps.map(stepText).filter(Boolean)
}

function topItems(result: EngineResult): string[] {
  const top = result.extra?.top
  if (!Array.isArray(top)) return []
  return top
    .map((item) => {
      if (typeof item === 'string') return item
      const o = asRecord(item)
      if (!o) return ''
      return text(o.label ?? o.name ?? o.value ?? o.principal ?? o.summary)
    })
    .filter(Boolean)
}

export default function BloodHoundResults({ results }: { results: EngineResult[] }) {
  const answers = results.filter((r) => r.kind === 'answer')
  const paths = results.filter((r) => r.kind === 'path')
  if (answers.length === 0 && paths.length === 0) return null
  return (
    <div className="mb-4 space-y-3">
      {answers.map((r) => {
        const question = text(r.extra?.question) || r.value
        const summary = text(r.extra?.summary)
        const count = r.extra?.count
        const top = topItems(r)
        return (
          <div
            key={String(r.id)}
            className="rounded-lg border border-slate-200 px-4 py-3 dark:border-slate-700"
          >
            <p className="text-sm font-medium">
              {question}{' '}
              <Badge color="slate">answer</Badge>
              {typeof count === 'number' && (
                <span className="ml-2 text-xs text-slate-500 dark:text-slate-400">
                  {count.toLocaleString('en-GB')} found
                </span>
              )}
            </p>
            {summary && (
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{summary}</p>
            )}
            {top.length > 0 && (
              <ul className="mt-2 list-disc space-y-0.5 pl-5 text-sm text-slate-600 dark:text-slate-300">
                {top.map((item, i) => (
                  <li key={`${item}-${i}`}>{item}</li>
                ))}
              </ul>
            )}
          </div>
        )
      })}
      {paths.map((r) => {
        const steps = pathSteps(r)
        const length = r.extra?.length
        const target = text(r.extra?.target)
        return (
          <div
            key={String(r.id)}
            className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 dark:border-red-900 dark:bg-red-950/40"
          >
            <p className="text-sm font-medium">
              {r.value} <Badge color="red">path</Badge>
              {typeof length === 'number' && (
                <span className="ml-2 text-xs text-slate-500 dark:text-slate-400">
                  {length} step{length === 1 ? '' : 's'}
                  {target ? ` to ${target}` : ''}
                </span>
              )}
            </p>
            {steps.length > 0 ? (
              <ol className="mt-2 list-decimal space-y-1 pl-5 text-sm">
                {steps.map((step, i) => (
                  <li key={`${step}-${i}`}>{step}</li>
                ))}
              </ol>
            ) : (
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
                The steps for this path are in the table below.
              </p>
            )}
          </div>
        )
      })}
    </div>
  )
}

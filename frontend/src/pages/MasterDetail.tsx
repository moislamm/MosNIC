/**
 * Master Scan detail page (MosNIC 1.30.11, master-scan brief §5/§6).
 *
 * Stage list with ScanStages.tsx semantics (done / current / pending /
 * failed / skipped) plus per-stage counts, elapsed time and a link to
 * the stage's own run page; the rule-firing record (which rule fired
 * with what data, which did not fire and why); live progress via
 * 5-second polling of GET /master-scans/{id} — the websocket is
 * deliberately NOT extended in v1 (brief §5); the current stage's
 * progress_note verbatim; fan-out warnings live; the combined graph
 * (stage graphs merged by the backend, node ids namespaced
 * `master:<seq>:<kind>:<value>`, 200-node cap with truncation banner,
 * `stage` nodes showing the chain); one Cancel button for the whole
 * scan; Restart (a new run from the same frozen plan); Delete.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { getErrorMessage } from '../api/client'
import {
  cancelMasterScan,
  deleteMasterScan,
  getMasterScan,
  getMasterScanGraph,
  masterRuleFirings,
  masterRunIsActive,
  masterStages,
  openMasterScanReport,
  restartMasterScan,
  type MasterRun,
  type MasterStage,
} from '../api/masterScans'
import type { EngineGraph } from '../api/types'
import { Badge, Button, Card, ConfirmDialog, EmptyState, ErrorBox, formatDateTime, formatDuration, statusColor, useToast } from '../components/ui'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePoll } from '../components/usePoll'
import ForceGraph, { type ForceGraphHandle, type GraphEdge, type GraphNode } from '../components/ForceGraph'
import { ENGINE_CONFIGS } from './engines/engineConfigs'

type StageState = 'done' | 'current' | 'pending' | 'failed' | 'skipped' | 'cancelled'

const STAGE_DOT: Record<StageState, string> = {
  done: 'bg-emerald-500',
  current: 'bg-teal-500 ring-4 ring-teal-500/20',
  pending: 'bg-slate-300 dark:bg-slate-600',
  failed: 'bg-red-500',
  skipped: 'bg-slate-300 dark:bg-slate-600',
  cancelled: 'bg-slate-400 dark:bg-slate-500',
}

const STAGE_BADGE: Record<StageState, { label: string; color: 'green' | 'teal' | 'slate' | 'red' }> = {
  done: { label: 'Done', color: 'green' },
  current: { label: 'In progress', color: 'teal' },
  pending: { label: 'Waiting', color: 'slate' },
  failed: { label: 'Failed', color: 'red' },
  skipped: { label: 'Skipped', color: 'slate' },
  cancelled: { label: 'Cancelled', color: 'slate' },
}

function stageState(stage: MasterStage): StageState {
  const s = (stage.status || '').toLowerCase()
  if (s === 'completed') return 'done'
  if (s === 'running') return 'current'
  if (s === 'failed') return 'failed'
  if (s === 'skipped') return 'skipped'
  if (s === 'cancelled') return 'cancelled'
  return 'pending'
}

function engineTitle(slug: string): string {
  if (slug === 'nmap') return 'Nmap'
  return ENGINE_CONFIGS[slug]?.title ?? slug
}

/** Link to the stage's own run/detail page, or null when the stage
 *  has no run row to link to (e.g. it never started). */
function stageLink(stage: MasterStage): string | null {
  if (stage.kind === 'scan' && stage.scan_id) return `/scans/${stage.scan_id}`
  if (stage.scan_id) return `/scans/${stage.scan_id}`
  if (stage.run_id) return `/${stage.engine}?run=${stage.run_id}`
  return null
}

function triggerDetailText(detail: MasterStage['trigger_detail']): string | null {
  if (!detail || typeof detail !== 'object') return null
  const parts = Object.entries(detail)
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${Array.isArray(v) ? v.slice(0, 5).join(', ') + (v.length > 5 ? ` (+${v.length - 5} more)` : '') : typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
  return parts.length ? parts.join(' · ') : null
}

function countsText(counts: MasterStage['result_counts']): string | null {
  if (!counts || typeof counts !== 'object') return null
  const parts = Object.entries(counts).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${typeof v === 'number' ? v.toLocaleString('en-GB') : String(v)}`)
  return parts.length ? parts.join(' · ') : null
}

export default function MasterDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  const canCancel = hasPermission('masterscan.cancel')
  const canRestart = hasPermission('masterscan.restart')
  const canDelete = hasPermission('masterscan.delete')
  const canReport = hasPermission('reports.generate')

  const [run, setRun] = useState<MasterRun | null>(null)
  const [error, setError] = useState('')
  const [elapsed, setElapsed] = useState(0)
  const [tab, setTab] = useState<'stages' | 'rules' | 'graph'>('stages')
  const [graph, setGraph] = useState<EngineGraph | null>(null)
  const [graphError, setGraphError] = useState('')
  const [graphLoading, setGraphLoading] = useState(false)
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null)
  const [selectedStageSeq, setSelectedStageSeq] = useState<number | null>(null)
  const [showLabels, setShowLabels] = useState(true)
  const [actionBusy, setActionBusy] = useState('')
  const [deleteConfirm, setDeleteConfirm] = useState(false)
  const svgRef = useRef<SVGSVGElement>(null)
  const graphRef = useRef<ForceGraphHandle>(null)

  const loadRun = useCallback(
    async (quiet = false) => {
      if (!id) return
      try {
        const r = await getMasterScan(id)
        setRun(r)
        setElapsed(r.elapsed_seconds ?? 0)
        if (!quiet) setError('')
      } catch (e) {
        if (!quiet) setError(getErrorMessage(e))
      }
    },
    [id],
  )

  const loadGraph = useCallback(async () => {
    if (!id) return
    setGraphLoading(true)
    setGraphError('')
    try {
      setGraph(await getMasterScanGraph(id))
    } catch (e) {
      setGraph(null)
      setGraphError(getErrorMessage(e))
    } finally {
      setGraphLoading(false)
    }
  }, [id])

  useEffect(() => {
    void loadRun()
    void loadGraph()
  }, [loadRun, loadGraph])

  const active = masterRunIsActive(run)

  // Live progress: 5-second polling while the run is active (brief
  // §5 — same as EnginePage; the websocket is Nmap-only and is not
  // extended in v1).
  usePoll(() => loadRun(true), 5000, active && !!id)

  // Elapsed timer while running (the 5 s poll corrects it).
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => setElapsed((e) => e + 1), 1000)
    return () => clearInterval(t)
  }, [active])

  // When a running scan finishes, fetch the final graph once — the
  // merged graph only settles when the last stage lands.
  const wasActiveRef = useRef(false)
  useEffect(() => {
    if (run && !active && wasActiveRef.current) void loadGraph()
    wasActiveRef.current = active
  }, [active, run, loadGraph])

  async function act(kind: 'cancel' | 'restart' | 'delete' | 'report') {
    if (!id) return
    setActionBusy(kind)
    try {
      if (kind === 'cancel') {
        const r = await cancelMasterScan(id)
        setRun(r)
        push('success', 'Master scan cancel requested')
      } else if (kind === 'restart') {
        const r = await restartMasterScan(id)
        push('success', 'Master scan restarted')
        navigate(`/master-scans/${r.id}`)
      } else if (kind === 'delete') {
        await deleteMasterScan(id)
        push('success', 'Master scan deleted')
        navigate('/master-scans')
      } else {
        const { report_id } = await openMasterScanReport(id)
        if (report_id !== undefined) {
          push('success', 'Combined report ready — opening Reports')
          navigate('/reports')
        } else {
          push('success', 'Combined report downloaded')
        }
      }
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setActionBusy('')
    }
  }

  function onNodeClick(nodeId: string) {
    const node = graph?.nodes.find((n) => n.id === nodeId)
    if (node) {
      setSelectedNode({ id: node.id, label: node.label, sublabel: node.sublabel ?? null, deviceType: node.kind, color: node.color, radius: node.radius })
    }
    // Stage nodes carry their sequence in the id
    // (master:<seq>:<kind>:<value>) — jump to that stage in the list.
    const m = /^master:(\d+):/.exec(nodeId)
    if (m) {
      const seq = Number(m[1])
      setSelectedStageSeq(seq)
      setTab('stages')
      requestAnimationFrame(() => {
        document.getElementById(`master-stage-${seq}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' })
      })
    }
  }

  if (error) return <ErrorBox message={error} onRetry={() => navigate(0)} />
  if (!run) {
    return (
      <div>
        <PageHeader title="Master scan" sub="Loading…" actions={<HelpGuideLink guideId="master-scan-detail" />} />
        <Card className="p-6">
          <p className="text-sm text-slate-500">Loading master scan…</p>
        </Card>
      </div>
    )
  }

  const stages = masterStages(run)
  const targets = Array.isArray(run.targets) ? run.targets.join(', ') : String(run.targets ?? '')
  const firings = masterRuleFirings(run)
  const warnings = Array.isArray(run.warnings) ? run.warnings : []
  const currentStage = stages.find((s) => stageState(s) === 'current') ?? null
  const graphNodes: GraphNode[] = (graph?.nodes ?? []).map((n) => ({
    id: n.id,
    label: n.label,
    sublabel: n.sublabel ?? null,
    deviceType: n.kind,
    color: n.color,
    radius: n.radius,
  }))
  const graphEdges: GraphEdge[] = (graph?.edges ?? []).map((e) => ({ id: e.id, from: e.from, to: e.to, kind: e.kind, label: e.label }))

  return (
    <div>
      <PageHeader
        title={run.name || `Master scan ${String(run.id).slice(0, 8)}`}
        sub={`${targets} · ${run.mode} · started ${formatDateTime(run.started_at || run.created_at)}`}
        actions={
          <>
            <HelpGuideLink guideId="master-scan-detail" />
            <Button variant="secondary" onClick={() => navigate('/master-scans')}>
              All master scans
            </Button>
            {active ? (
              canCancel ? (
                <Button variant="danger" onClick={() => void act('cancel')} disabled={actionBusy !== ''}>
                  {actionBusy === 'cancel' ? 'Cancelling…' : 'Cancel master scan'}
                </Button>
              ) : (
                <PermissionNote permission="masterscan.cancel" action="cancelling master scans" />
              )
            ) : (
              <>
                {canRestart ? (
                  <Button onClick={() => void act('restart')} disabled={actionBusy !== ''}>
                    {actionBusy === 'restart' ? 'Restarting…' : 'Restart scan'}
                  </Button>
                ) : (
                  <PermissionNote permission="masterscan.restart" action="restarting master scans" />
                )}
                {canDelete && (
                  <Button variant="danger" onClick={() => setDeleteConfirm(true)} disabled={actionBusy !== ''}>
                    Delete
                  </Button>
                )}
              </>
            )}
            {canReport && (
              <Button variant="secondary" onClick={() => void act('report')} disabled={actionBusy !== ''}>
                {actionBusy === 'report' ? 'Preparing…' : 'Combined report'}
              </Button>
            )}
          </>
        }
      />

      <div className="grid gap-4 md:grid-cols-4">
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Status</p>
          <p className="mt-1"><Badge color={statusColor(run.status)}>{run.status}</Badge></p>
          <p className="mt-2 text-xs text-slate-500">{active ? 'Refreshing every 5 seconds' : 'Run finished'}</p>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Current stage</p>
          <p className="mt-1 font-medium">{currentStage ? engineTitle(currentStage.engine) : run.stage || '—'}</p>
          <p className="mt-2 text-xs text-slate-500">Elapsed {formatDuration(elapsed)}</p>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Stages</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">
            {stages.filter((s) => stageState(s) === 'done').length}/{stages.length} done
          </p>
          <p className="mt-2 text-xs text-slate-500">
            {stages.filter((s) => stageState(s) === 'failed').length} failed · {stages.filter((s) => stageState(s) === 'skipped').length} skipped
          </p>
        </Card>
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Targets found</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">{Array.isArray(run.expanded_targets) ? run.expanded_targets.length : '—'}</p>
          <p className="mt-2 text-xs text-slate-500">{run.has_failures ? 'Some stages failed — results from the rest are kept.' : 'No stage failures.'}</p>
        </Card>
      </div>

      {run.progress_note && (
        <p className="mt-4 text-sm text-slate-600 dark:text-slate-300" aria-live="polite">
          {run.progress_note}
        </p>
      )}
      {warnings.length > 0 && (
        <div className="mt-4 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="alert">
          <p className="font-medium">Warnings</p>
          <ul className="mt-1 list-disc pl-5">
            {warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}
      {run.error && (
        <Card className="mt-4 border-red-300 p-5 dark:border-red-800">
          <p className="text-sm font-medium text-red-700 dark:text-red-300">Error</p>
          <p className="mt-1 text-sm">{run.error}</p>
        </Card>
      )}

      <Card className="mt-4">
        <div className="flex flex-wrap gap-2 border-b border-slate-200 p-4 dark:border-slate-800" role="tablist" aria-label="Master scan detail">
          {(['stages', 'rules', 'graph'] as const).map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              aria-selected={tab === t}
              onClick={() => setTab(t)}
              className={`rounded-full px-3 py-1 text-sm font-medium ${tab === t ? 'bg-teal-600 text-white' : 'bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300'}`}
            >
              {t === 'stages' ? `Stages (${stages.length})` : t === 'rules' ? 'Rules that fired' : 'Combined graph'}
            </button>
          ))}
        </div>

        {tab === 'stages' && (
          <div className="p-5">
            <h2 className="text-base font-semibold">Stages</h2>
            <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
              What ran, in order. A failed stage stops only the stages that needed its results — the rest still ran.
            </p>
            {stages.length === 0 ? (
              <EmptyState title="No stages yet" sub="Stages appear here once the run starts." />
            ) : (
              <ol className="mt-4 space-y-3">
                {stages.map((stage) => {
                  const state = stageState(stage)
                  const link = stageLink(stage)
                  const detail = triggerDetailText(stage.trigger_detail)
                  const counts = countsText(stage.result_counts)
                  return (
                    <li
                      key={String(stage.id)}
                      id={`master-stage-${stage.seq}`}
                      className={`rounded-lg border p-4 ${selectedStageSeq === stage.seq ? 'border-teal-600 bg-teal-50/50 dark:bg-teal-950/30' : 'border-slate-200 dark:border-slate-700'}`}
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className={`h-2.5 w-2.5 shrink-0 rounded-full ${STAGE_DOT[state]}`} aria-hidden="true" />
                        <span className="text-sm font-medium">
                          {stage.seq}. {engineTitle(stage.engine)}
                        </span>
                        <Badge color={STAGE_BADGE[state].color}>{STAGE_BADGE[state].label}</Badge>
                        {stage.trigger && (
                          <span className="text-xs text-slate-500 dark:text-slate-400">
                            {stage.trigger === 'plan' ? 'from the plan' : `triggered by ${stage.trigger}`}
                          </span>
                        )}
                        <span className="ml-auto text-xs text-slate-500 dark:text-slate-400">
                          {stage.elapsed_seconds !== undefined && stage.elapsed_seconds !== null ? formatDuration(stage.elapsed_seconds) : ''}
                        </span>
                      </div>
                      {stage.stage && stage.stage.toLowerCase() !== 'completed' && (
                        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Stage: {stage.stage}</p>
                      )}
                      {stage.progress_note && (
                        <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{stage.progress_note}</p>
                      )}
                      {detail && <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{detail}</p>}
                      {counts && <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{counts}</p>}
                      {stage.error && (
                        <p className="mt-1 text-sm text-red-700 dark:text-red-300" role="alert">{stage.error}</p>
                      )}
                      <p className="mt-2 text-xs">
                        {link ? (
                          <Link to={link} className="font-medium text-teal-600 hover:underline">
                            Open the {engineTitle(stage.engine)} run →
                          </Link>
                        ) : stage.status === 'completed' || stage.status === 'failed' ? (
                          <span className="text-slate-500 dark:text-slate-400">This stage’s run is no longer available.</span>
                        ) : (
                          <span className="text-slate-500 dark:text-slate-400">No run yet — this stage has not started.</span>
                        )}
                      </p>
                    </li>
                  )
                })}
              </ol>
            )}
          </div>
        )}

        {tab === 'rules' && (
          <div className="p-5">
            <h2 className="text-base font-semibold">Rules that fired</h2>
            <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
              {run.mode === 'smart'
                ? 'Every hand-off decision the chain made — which rule fired with what data, and which did not fire and why.'
                : 'Hand-off rules only apply in smart mode — this run is ' + run.mode + '.'}
            </p>
            {run.mode === 'smart' && firings.length === 0 && (
              <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
                The chain has not reported which rules fired yet. The stages above still show what ran and what each
                stage was triggered by.
              </p>
            )}
            {firings.length > 0 && (
              <div className="mt-4 space-y-3">
                {firings.map((f, i) => (
                  <div key={`${f.rule}-${i}`} className="rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium">{f.name || f.rule}</span>
                      <Badge color={f.fired ? 'green' : 'slate'}>{f.fired ? 'Fired' : 'Did not fire'}</Badge>
                      {!f.fired && f.reason && <span className="text-sm text-slate-600 dark:text-slate-300">{f.reason}</span>}
                    </div>
                    {f.fired && f.detail && (
                      <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{triggerDetailText(f.detail)}</p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {tab === 'graph' && (
          <div className="p-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold">Combined graph</h2>
                <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
                  Every stage’s graph merged into one. A host found by two tools appears once per stage, and the stage
                  nodes show the chain itself.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <label className="flex items-center gap-1 text-sm">
                  <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={showLabels} onChange={(e) => setShowLabels(e.target.checked)} />
                  Labels
                </label>
                <Button variant="secondary" onClick={() => void loadGraph()} disabled={graphLoading}>
                  {graphLoading ? 'Loading…' : 'Refresh graph'}
                </Button>
              </div>
            </div>
            {graphError ? (
              <div className="mt-4"><ErrorBox message={graphError} onRetry={() => void loadGraph()} /></div>
            ) : graphLoading && !graph ? (
              <p className="mt-4 text-sm text-slate-500">Loading graph…</p>
            ) : graph ? (
              <>
                {graph.truncated && (
                  <p className="mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="alert">
                    Showing the first 200 of {graph.total_nodes.toLocaleString('en-GB')} nodes — root, hosts and
                    resolved IPs first. Use the Stages tab for the full list.
                  </p>
                )}
                {graph.edge_meaning && <p className="mt-3 text-xs text-slate-500">{graph.edge_meaning}</p>}
                {graphNodes.length === 0 ? (
                  <EmptyState title="No graph yet" sub="The graph appears once a stage has produced results." />
                ) : (
                  <div className="mt-3">
                    <ForceGraph
                      ref={graphRef}
                      nodes={graphNodes}
                      edges={graphEdges}
                      showLabels={showLabels}
                      selectedId={selectedNode?.id ?? null}
                      onNodeClick={onNodeClick}
                      onNodeDoubleClick={onNodeClick}
                      svgRef={svgRef}
                    />
                    {selectedNode && (
                      <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">
                        Selected: <span className="font-medium">{selectedNode.label}</span>
                        {selectedNode.sublabel ? ` — ${selectedNode.sublabel}` : ''} ({selectedNode.deviceType})
                      </p>
                    )}
                  </div>
                )}
              </>
            ) : (
              <EmptyState title="No graph yet" sub="The graph appears once a stage has produced results." />
            )}
          </div>
        )}
      </Card>

      <ConfirmDialog
        open={deleteConfirm}
        onClose={() => setDeleteConfirm(false)}
        onConfirm={() => void act('delete')}
        title="Delete this master scan?"
        message="This deletes the master run and its stage runs and results. Devices, ports and reports made from it are kept."
        confirmLabel="Delete"
      />
    </div>
  )
}

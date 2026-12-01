import { useEffect, useRef, useState } from 'react'
import { getErrorMessage, getWatchlist, refreshWatchlist, uploadScanList, validateEngineTargets } from '../api/client'
import type { EngineValidateResult, ScanListUploadResult, WatchlistRefreshResult, WatchlistStatus } from '../api/types'
import { Button, ConfirmDialog, useToast } from './ui'

/**
 * Target list + shared watchlist for one engine page (1.17.4 engine
 * lists, brief §2). The same upload + watchlist blocks on every
 * target-taking page — adapted from TargetBuilder's New Scan blocks,
 * with one difference: the lines are validated with THIS engine's
 * rules (?engine= on upload, POST /{slug}-runs/validate for
 * watchlist picks), so a line accepted here is accepted by the run
 * form. The watchlist SOURCE editor is not duplicated here — it
 * lives in New Scan; this block links there.
 *
 * mode "single" (masscan/zmap/massdns): the whole list is one run.
 * mode "fanout" (the eight single-target engines): "Run list" starts
 * one run per line (capped at 50 per click), best-effort, with a
 * started/failed report. Prowler gets no instance of this component.
 */

const MAX_RUNS_PER_CLICK = 50

export interface RunListReport {
  started: string[]
  failed: { target: string; reason: string }[]
}

export interface TargetListInputProps {
  slug: string
  engineLabel: string
  mode: 'single' | 'fanout'
  /** True when the run form's target field takes many lines
   *  (masscan/zmap textarea, massdns comma list). Single-target
   *  engines keep the single-line input, so "Add" puts only the
   *  first accepted line in the field — "Run list" is the way to
   *  run many. */
  fieldAcceptsMany: boolean
  /** Append accepted lines to the run form's target field. */
  onAddToTarget: (targets: string[]) => void
  /** For fan-out engines: run one run per line. Best-effort; returns
   *  per-line outcomes to report. */
  onRunList?: (targets: string[]) => Promise<RunListReport>
  canRun: boolean
  /** The form's current options (Gobuster mode etc.) for validation. */
  options?: Record<string, unknown>
  defaultOpen?: boolean
}

export function TargetListInput({
  slug,
  engineLabel,
  mode,
  fieldAcceptsMany,
  onAddToTarget,
  onRunList,
  canRun,
  options,
  defaultOpen = false,
}: TargetListInputProps) {
  const { push } = useToast()
  const [open, setOpen] = useState(defaultOpen)

  // Upload state (adapted from TargetBuilder).
  const fileInputRef = useRef<HTMLInputElement>(null)
  const [dragOver, setDragOver] = useState(false)
  const [uploadBusy, setUploadBusy] = useState(false)
  const [uploadError, setUploadError] = useState('')
  const [uploadResult, setUploadResult] = useState<ScanListUploadResult | null>(null)

  // Watchlist state (adapted from TargetBuilder).
  const [watchlist, setWatchlist] = useState<WatchlistStatus | null>(null)
  const [watchlistError, setWatchlistError] = useState('')
  const [watchlistBusy, setWatchlistBusy] = useState(false)
  const [selectedWatchlist, setSelectedWatchlist] = useState<Set<string>>(new Set())
  const [watchlistRefresh, setWatchlistRefresh] = useState<WatchlistRefreshResult | null>(null)
  const [validateBusy, setValidateBusy] = useState(false)
  const [validateResult, setValidateResult] = useState<EngineValidateResult | null>(null)

  // Fan-out run state.
  const [confirmRunList, setConfirmRunList] = useState(false)
  const [runListBusy, setRunListBusy] = useState(false)
  const [runListReport, setRunListReport] = useState<RunListReport | null>(null)

  function loadWatchlist() {
    getWatchlist()
      .then((w) => {
        setWatchlist(w)
        setWatchlistError('')
      })
      .catch((e) => {
        setWatchlist(null)
        setWatchlistError(getErrorMessage(e))
      })
  }
  useEffect(() => {
    loadWatchlist()
    // Once on mount: the watchlist status is the cached last fetch.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function handleUploadFile(file: File) {
    setUploadBusy(true)
    setUploadError('')
    setUploadResult(null)
    try {
      const r = await uploadScanList(file, slug, typeof options?.mode === 'string' ? options.mode : undefined)
      setUploadResult(r)
      if (!r.accepted.length && r.rejected.length) {
        push('error', `No targets from “${file.name}” passed the ${engineLabel} check — see the rejected lines below.`)
      } else if (r.rejected.length) {
        push('success', `${r.accepted.length} target(s) from “${file.name}” are ready to add — ${r.rejected.length} line(s) rejected.`)
      } else {
        push('success', `${r.accepted.length} target(s) from “${file.name}” are ready to add.`)
      }
    } catch (e) {
      setUploadError(getErrorMessage(e))
    } finally {
      setUploadBusy(false)
    }
  }

  function addUploadedTargets() {
    if (!uploadResult?.accepted.length) return
    // A single-line target field takes one line; the list panel is
    // the way to hold many (brief §2.2).
    const lines = fieldAcceptsMany ? uploadResult.accepted : uploadResult.accepted.slice(0, 1)
    onAddToTarget(lines)
    push('success', fieldAcceptsMany
      ? `Added ${lines.length} target(s) from the uploaded list to the ${engineLabel} target field`
      : `Put the first line in the target field — use “Run list” to run all ${uploadResult.accepted.length} lines.`)
    setUploadResult(null)
  }

  async function refreshWatchlistNow() {
    setWatchlistBusy(true)
    setWatchlistError('')
    try {
      const r = await refreshWatchlist('auto')
      setWatchlistRefresh(r)
      setSelectedWatchlist(new Set())
      setWatchlist((prev) =>
        prev
          ? { ...prev, targets: r.accepted, last_accepted: r.accepted.length, last_rejected: r.rejected.length, last_fetched: r.fetched_at, last_source: r.source, last_error: '' }
          : prev,
      )
      loadWatchlist()
      if (r.rejected.length) push('success', `Watchlist refreshed: ${r.accepted.length} accepted, ${r.rejected.length} rejected.`)
      else push('success', `Watchlist refreshed: ${r.accepted.length} target(s).`)
    } catch (e) {
      const msg = getErrorMessage(e)
      setWatchlistError(msg)
      push('error', `Watchlist fetch failed: ${msg} — no targets were added.`)
      loadWatchlist()
    } finally {
      setWatchlistBusy(false)
    }
  }

  /** Add the selected watchlist lines — re-validated with THIS
   *  engine's rules first, so a line this engine would refuse is
   *  never added (shown under "Not accepted by this engine"). */
  async function addSelectedWatchlist() {
    const chosen = (watchlist?.targets ?? []).filter((t) => selectedWatchlist.has(t))
    if (!chosen.length) return
    setValidateBusy(true)
    setValidateResult(null)
    try {
      const r = await validateEngineTargets(slug, chosen, options)
      setValidateResult(r)
      if (r.accepted.length) {
        const lines = fieldAcceptsMany ? r.accepted : r.accepted.slice(0, 1)
        onAddToTarget(lines)
        push('success', fieldAcceptsMany
          ? `Added ${lines.length} watchlist target(s)${r.rejected.length ? ` — ${r.rejected.length} not accepted by ${engineLabel}` : ''}`
          : `Put the first accepted line in the target field${r.rejected.length ? ` — ${r.rejected.length} not accepted by ${engineLabel}` : ''}`)
      } else {
        push('error', `None of the selected watchlist targets are accepted by ${engineLabel} — see the rejected lines below.`)
      }
      setSelectedWatchlist(new Set())
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setValidateBusy(false)
    }
  }

  async function runListNow() {
    if (!uploadResult?.accepted.length || !onRunList) return
    const lines = uploadResult.accepted.slice(0, MAX_RUNS_PER_CLICK)
    setRunListBusy(true)
    setRunListReport(null)
    try {
      const report = await onRunList(lines)
      setRunListReport(report)
      if (report.failed.length) {
        push('success', `Started ${report.started.length} run(s); ${report.failed.length} line(s) could not start — see below.`)
      } else {
        push('success', `Started ${report.started.length} ${engineLabel} run(s).`)
      }
    } finally {
      setRunListBusy(false)
    }
  }

  const acceptedCount = uploadResult?.accepted.length ?? 0
  const runListCount = Math.min(acceptedCount, MAX_RUNS_PER_CLICK)

  return (
    <div className="mb-3 rounded-lg border border-slate-200 dark:border-slate-700">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="flex w-full items-center justify-between px-3 py-2 text-left text-sm font-medium text-slate-700 hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-800"
      >
        <span>Target list</span>
        <span aria-hidden="true" className="text-slate-400">{open ? '▾' : '▸'}</span>
      </button>
      {open && (
        <div className="border-t border-slate-200 px-3 py-3 dark:border-slate-700">
          <p className="mb-3 text-xs text-slate-500 dark:text-slate-400">
            {mode === 'single'
              ? `Upload a list or pick from the shared watchlist — the whole list runs as one ${engineLabel} run. Every line is checked with the ${engineLabel} rules first.`
              : `Upload a list or pick from the shared watchlist — “Run list” starts one ${engineLabel} run per line (up to ${MAX_RUNS_PER_CLICK} per click). Every line is checked with the ${engineLabel} rules first.`}
          </p>

          {/* Scan-list upload (.txt/.csv): parsed + validated
              server-side with this engine's rules; the accepted
              targets are added to the target field above, never
              run directly. */}
          <div className="mb-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <p className="mb-1 text-sm font-medium text-slate-700 dark:text-slate-300">Upload a scan list</p>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              A .txt or .csv file, one target per line (comma-separated on a line also works; blank lines and # comments are ignored). Every line is checked against the {engineLabel} rules.
            </p>
            <div
              className={`rounded-lg border-2 border-dashed p-4 text-center text-sm ${dragOver ? 'border-teal-600 bg-teal-50 dark:bg-teal-950' : 'border-slate-300 dark:border-slate-600'}`}
              onDragOver={(e) => {
                e.preventDefault()
                setDragOver(true)
              }}
              onDragLeave={() => setDragOver(false)}
              onDrop={(e) => {
                e.preventDefault()
                setDragOver(false)
                const f = e.dataTransfer.files?.[0]
                if (f) void handleUploadFile(f)
              }}
            >
              <p className="text-slate-600 dark:text-slate-300">{dragOver ? 'Drop the file to check it' : 'Drop a .txt or .csv file here, or'}</p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".txt,.csv,text/plain,text/csv"
                className="hidden"
                aria-label="Choose a scan list file"
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (f) void handleUploadFile(f)
                  e.target.value = ''
                }}
              />
              <Button type="button" variant="secondary" disabled={uploadBusy} onClick={() => fileInputRef.current?.click()}>
                {uploadBusy ? 'Checking…' : 'Choose file'}
              </Button>
            </div>
            {uploadError && (
              <p className="mt-2 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
                Upload failed: {uploadError} — no targets were added.
              </p>
            )}
            {uploadResult && (
              <div className="mt-2 text-sm" role="status">
                <p>
                  <span className="font-medium">{uploadResult.filename}</span> — {uploadResult.accepted.length} accepted, {uploadResult.rejected.length} rejected, {uploadResult.total_hosts} hosts
                  {uploadResult.over_limit ? ' — over the limit for one run' : ''}
                </p>
                {uploadResult.errors.length > 0 && (
                  <p className="mt-1 text-red-600 dark:text-red-400" role="alert">
                    {uploadResult.errors.join('; ')}
                  </p>
                )}
                {uploadResult.rejected.length > 0 && (
                  <ul className="mt-1 space-y-0.5 font-mono text-xs text-red-700 dark:text-red-300">
                    {uploadResult.rejected.slice(0, 20).map((r) => (
                      <li key={`${r.line}-${r.input}`}>
                        Line {r.line}: {r.input} — {r.reason}
                      </li>
                    ))}
                    {uploadResult.rejected.length > 20 && <li>…and {uploadResult.rejected.length - 20} more rejected lines.</li>}
                  </ul>
                )}
                {uploadResult.accepted.length > 0 && (
                  <div className="mt-2">
                    <p className="font-mono text-xs text-slate-600 dark:text-slate-300">{uploadResult.accepted.join(', ')}</p>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <Button type="button" variant="secondary" disabled={uploadResult.over_limit} onClick={addUploadedTargets}>
                        {fieldAcceptsMany
                          ? `Add ${uploadResult.accepted.length} accepted target${uploadResult.accepted.length === 1 ? '' : 's'}`
                          : 'Use first line as the target'}
                      </Button>
                      {mode === 'fanout' && onRunList && (
                        <Button
                          type="button"
                          variant="secondary"
                          disabled={!canRun || uploadResult.over_limit || runListBusy}
                          title={!canRun ? 'You do not have permission to run this engine' : undefined}
                          onClick={() => setConfirmRunList(true)}
                        >
                          {runListBusy ? 'Starting…' : `Run list — ${runListCount} run${runListCount === 1 ? '' : 's'}`}
                        </Button>
                      )}
                    </div>
                    {uploadResult.over_limit && (
                      <p className="mt-1 text-red-600 dark:text-red-400" role="alert">
                        Too many hosts for one run — narrow the list or ask an admin to raise the limit in Settings.
                      </p>
                    )}
                    {acceptedCount > MAX_RUNS_PER_CLICK && mode === 'fanout' && (
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                        Only the first {MAX_RUNS_PER_CLICK} lines run per click — run the list again for the rest.
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}
            {runListReport && (
              <div className="mt-2 text-sm" role="status">
                <p>
                  Started {runListReport.started.length} run{runListReport.started.length === 1 ? '' : 's'}
                  {runListReport.failed.length > 0 && ` — ${runListReport.failed.length} line(s) could not start:`}
                </p>
                {runListReport.failed.length > 0 && (
                  <ul className="mt-1 space-y-0.5 font-mono text-xs text-red-700 dark:text-red-300">
                    {runListReport.failed.map((f) => (
                      <li key={f.target}>
                        {f.target} — {f.reason}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
            <ConfirmDialog
              open={confirmRunList}
              onClose={() => setConfirmRunList(false)}
              onConfirm={() => void runListNow()}
              title={`Run ${runListCount} ${engineLabel} run${runListCount === 1 ? '' : 's'}?`}
              message={`This starts one ${engineLabel} run per line (${runListCount} run${runListCount === 1 ? '' : 's'}) using the form's current settings. Runs that fail to start are reported and the rest still go ahead.`}
              confirmLabel={`Run ${runListCount}`}
            />
          </div>

          {/* Shared watchlist: the configured URL and/or file the
              backend can read. Refresh re-fetches + validates
              server-side; a failed fetch fails loudly and offers no
              targets. Picks are re-validated with this engine's
              rules before they are added. The source itself is set
              up in New Scan — this block links there. */}
          <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
            <p className="mb-1 text-sm font-medium text-slate-700 dark:text-slate-300">Shared watchlist</p>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              The same watchlist on every engine page. Picks are checked against the {engineLabel} rules before they are added — a line this engine would refuse is never added. Set the watchlist source up in{' '}
              <a href="/scans/new" className="text-teal-700 underline dark:text-teal-300">New Scan</a>.
            </p>
            {watchlistError && !watchlist && (
              <p className="mb-2 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
                Watchlist could not be loaded: {watchlistError}
              </p>
            )}
            {watchlist && (
              <>
                <p className="text-sm text-slate-600 dark:text-slate-300">
                  {watchlist.url ? (
                    <>URL: <span className="font-mono text-xs break-all">{watchlist.url}</span></>
                  ) : watchlist.file_path ? (
                    <>File: <span className="font-mono text-xs break-all">{watchlist.file_path}</span></>
                  ) : (
                    'No watchlist configured yet.'
                  )}
                </p>
                <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                  Last fetched:{' '}
                  {watchlist.last_fetched ? new Date(watchlist.last_fetched).toLocaleString() : 'never'}
                  {watchlist.last_source ? ` (${watchlist.last_source})` : ''} — {watchlist.last_accepted} accepted, {watchlist.last_rejected} rejected.
                </p>
                {watchlist.last_error && (
                  <p className="mt-2 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
                    Last fetch failed: {watchlist.last_error} — no targets from that fetch were offered.
                  </p>
                )}
                {watchlistError && (
                  <p className="mt-2 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
                    Watchlist fetch failed: {watchlistError} — no targets were added.
                  </p>
                )}
                <div className="mt-2 flex flex-wrap gap-2">
                  <Button type="button" variant="secondary" disabled={watchlistBusy || (!watchlist.url && !watchlist.file_path)} onClick={() => void refreshWatchlistNow()}>
                    {watchlistBusy ? 'Fetching…' : 'Fetch / refresh watchlist'}
                  </Button>
                  {(watchlist.targets ?? []).length > 0 && (
                    <>
                      <Button
                        type="button"
                        variant="secondary"
                        onClick={() => setSelectedWatchlist(new Set(watchlist.targets))}
                      >
                        Select all
                      </Button>
                      <Button type="button" variant="secondary" disabled={selectedWatchlist.size === 0 || validateBusy} onClick={() => void addSelectedWatchlist()}>
                        {validateBusy ? 'Checking…' : fieldAcceptsMany ? `Add selected (${selectedWatchlist.size})` : `Use first selected as the target (${selectedWatchlist.size})`}
                      </Button>
                    </>
                  )}
                </div>
                {(watchlist.targets ?? []).length > 0 && (
                  <div className="mt-2 max-h-48 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-700">
                    {watchlist.targets.map((t) => (
                      <label key={t} className="flex items-center gap-2 border-b border-slate-100 px-3 py-1.5 text-sm last:border-0 dark:border-slate-800">
                        <input
                          type="checkbox"
                          className="h-4 w-4 accent-teal-600"
                          checked={selectedWatchlist.has(t)}
                          onChange={(e) => {
                            setSelectedWatchlist((prev) => {
                              const next = new Set(prev)
                              if (e.target.checked) next.add(t)
                              else next.delete(t)
                              return next
                            })
                          }}
                        />
                        <span className="font-mono text-xs">{t}</span>
                      </label>
                    ))}
                  </div>
                )}
                {validateResult && validateResult.rejected.length > 0 && (
                  <div className="mt-2">
                    <p className="text-sm font-medium text-slate-700 dark:text-slate-300">Not accepted by {engineLabel}:</p>
                    <ul className="mt-1 space-y-0.5 font-mono text-xs text-red-700 dark:text-red-300">
                      {validateResult.rejected.slice(0, 20).map((r) => (
                        <li key={`${r.line}-${r.input}`}>
                          {r.input} — {r.reason}
                        </li>
                      ))}
                      {validateResult.rejected.length > 20 && <li>…and {validateResult.rejected.length - 20} more.</li>}
                    </ul>
                  </div>
                )}
                {watchlistRefresh && watchlistRefresh.rejected.length > 0 && (
                  <ul className="mt-2 space-y-0.5 font-mono text-xs text-red-700 dark:text-red-300">
                    {watchlistRefresh.rejected.slice(0, 20).map((r) => (
                      <li key={`${r.line}-${r.input}`}>
                        Line {r.line}: {r.input} — {r.reason}
                      </li>
                    ))}
                    {watchlistRefresh.rejected.length > 20 && <li>…and {watchlistRefresh.rejected.length - 20} more rejected lines.</li>}
                  </ul>
                )}
              </>
            )}
            {watchlist && !watchlist.url && !watchlist.file_path && (
              <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">Ask a superadmin to set a watchlist URL or file path in New Scan.</p>
            )}
          </div>
        </div>
      )}
    </div>
  )
}

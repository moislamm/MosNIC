import { useEffect, useRef, useState } from 'react'
import { api, asArray, getErrorMessage, getWatchlist, refreshWatchlist, saveWatchlistConfig, uploadScanList } from '../api/client'
import type { ScanListUploadResult, TargetPreset, ValidateTargetsResponse, WatchlistRefreshResult, WatchlistStatus } from '../api/types'
import { Badge, Button, Field, inputCls, useToast } from './ui'
import { usePermissions } from '../context/AuthContext'

/**
 * Scanning-scope helpers shared by New Scan, Scheduled Scans, Scan
 * History and Scan Detail. All host counts and classifications shown
 * here come from POST /scans/validate — the client-side classifier
 * below is only a display hint for chips before the API answers;
 * it is never the source of truth for whether a scan may start.
 * Public scope checks were removed 2026-11-29 (user request): no
 * public confirmation, no public/private badge, no role gate on
 * public targets. Only blocked ranges and the host cap gate a scan.
 */

/** Split free text on commas, spaces and newlines. */
export function splitTargets(text: string): string[] {
  return text.split(/[\s,]+/).map((t) => t.trim()).filter(Boolean)
}

export type ClientClassification = 'private' | 'public' | 'cgnat' | 'blocked'

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/

function octets(ip: string): number[] | null {
  if (!IPV4.test(ip)) return null
  return ip.split('.').map(Number)
}

/** Client-side hint only: RFC1918 -> private, 100.64/10 -> cgnat,
 *  loopback / link-local / multicast / reserved -> blocked, any other
 *  IPv4 -> public. Hostnames cannot be classified without DNS, so
 *  they return null (the API resolves them). */
export function classifyTargetClientSide(input: string): ClientClassification | null {
  const v = input.trim()
  const base = v.split('/')[0]
  // IP range "a.b.c.d-e" — classify by its start address.
  const rangeStart = base.includes('-') ? base.split('-')[0] : base
  const o = octets(rangeStart)
  if (!o) return null
  const [a, b] = o
  if (a === 10) return 'private'
  if (a === 172 && b >= 16 && b <= 31) return 'private'
  if (a === 192 && b === 168) return 'private'
  if (a === 127) return 'blocked'
  if (a === 169 && b === 254) return 'blocked'
  if (a >= 224 && a <= 239) return 'blocked'
  if (a === 0 || a >= 240) return 'blocked'
  if (a === 100 && b >= 64 && b <= 127) return 'cgnat'
  if (a === 192 && b === 0 && (o[2] === 0 || o[2] === 2)) return 'blocked'
  return 'public'
}

/** Plain-language reason for a client-side "blocked" hint. */
export function blockedReason(input: string): string {
  const v = input.trim().split('/')[0]
  const o = octets(v.includes('-') ? v.split('-')[0] : v)
  if (!o) return 'Blocked range — it can never be scanned.'
  const [a, b] = o
  if (a === 127) return 'Loopback addresses can never be scanned.'
  if (a === 169 && b === 254) return 'Link-local addresses can never be scanned.'
  if (a >= 224 && a <= 239) return 'Multicast addresses can never be scanned.'
  return 'Reserved addresses can never be scanned.'
}

/** True when the value is a plain IPv4 address or an IPv4 CIDR. */
export function isCidrOrIp(value: string): boolean {
  const v = value.trim()
  if (IPV4.test(v)) return true
  const m = /^(.+)\/([0-9]|[12][0-9]|3[0-2])$/.exec(v)
  return !!m && IPV4.test(m[1])
}

/** One-line scope summary built ONLY from a /scans/validate response. */
export function scopeSummary(result: ValidateTargetsResponse): string {
  const parts = result.entries.map((e) => `${e.input} — ${e.classification}, ${e.hosts} ${e.hosts === 1 ? 'host' : 'hosts'}`)
  return `Scanning ${parts.join('; ')}`
}

/** Display label for a backend target kind (IP / CIDR / range /
 *  FQDN / PQDN / domain / wildcard — see services/scope.py). */
export const TARGET_KIND_LABELS: Record<string, string> = {
  ip: 'IP',
  cidr: 'CIDR',
  range: 'range',
  hostname: 'hostname',
  pqdn: 'PQDN',
  fqdn: 'FQDN',
  domain: 'domain',
  wildcard: 'wildcard',
  invalid: 'invalid',
}

export function targetKindLabel(kind: string | undefined): string {
  return TARGET_KIND_LABELS[kind ?? ''] ?? kind ?? ''
}

export interface ValidationState {
  validating: boolean
  /** Last successful /scans/validate response, or null. */
  result: ValidateTargetsResponse | null
  /** Transport-level failure (endpoint unreachable, 404, …). This is
   *  NOT a validation failure: the server still checks on submit. */
  error: string | null
}

/** Live validation of a target list, debounced ~500 ms. Calls
 *  POST /scans/validate {targets, exclude?} and returns the API's
 *  answer verbatim — host counts and classifications are the API's. */
export function useTargetValidation(targets: string[], exclude?: string[]): ValidationState {
  const [validating, setValidating] = useState(false)
  const [result, setResult] = useState<ValidateTargetsResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const key = JSON.stringify([...targets].sort()) + '|' + JSON.stringify([...(exclude ?? [])].sort())
  // Latest requested list, for the stale-response guard below.
  const latestRef = useRef({ key, targets, exclude: exclude ?? [] })
  latestRef.current = { key, targets, exclude: exclude ?? [] }

  useEffect(() => {
    const { key: myKey, targets: list, exclude: excl } = latestRef.current
    if (list.length === 0) {
      setResult(null)
      setError(null)
      setValidating(false)
      return
    }
    setValidating(true)
    const t = window.setTimeout(() => {
      api
        .post<ValidateTargetsResponse>('/scans/validate', { targets: list, exclude: excl.length ? excl : undefined })
        .then((r) => {
          // Ignore a stale answer if the targets changed while the
          // request was in flight; the newer request will answer.
          if (latestRef.current.key !== myKey) return
          setResult(r)
          setError(null)
        })
        .catch((e) => {
          if (latestRef.current.key !== myKey) return
          setResult(null)
          setError(getErrorMessage(e))
        })
        .finally(() => {
          if (latestRef.current.key === myKey) setValidating(false)
        })
    }, 500)
    return () => window.clearTimeout(t)
    // key is the serialised target list; re-run when it changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  return { validating, result, error }
}

export const TARGET_PRESETS: { label: string; targets: string[] }[] = [
  { label: 'My LAN', targets: ['192.168.1.0/24'] },
  {
    label: 'All RFC1918',
    targets: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
  },
]

/** Chip colour for a classification (private = neutral/green,
 *  blocked = red; public/private are neutral now (no gate). */
function chipCls(classification: ClientClassification | null, entryBlocked: boolean): string {
  if (entryBlocked || classification === 'blocked')
    return 'border-red-300 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200'
  // Public / private is informational only now (no gate) — every
  // non-blocked target gets the same neutral chip.
  return 'border-slate-300 bg-slate-50 text-slate-700 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200'
}

export interface TargetBuilderProps {
  targets: string[]
  onTargetsChange: (targets: string[]) => void
  /** Exclude list (same formats as targets); omitted when the caller
   *  has no exclude field. */
  exclude?: string[]
  onExcludeChange?: (targets: string[]) => void
  /** Host-count limit from settings (max_scan_hosts); the Start/Save
   *  button is disabled above it. */
  maxHosts: number
  /** Extra disable reason from the parent (e.g. Metasploit confirm). */
  extraDisabledReason?: string
  /** When true the builder's validation result blocks the parent
   *  action; the parent reads it via onValidation. */
  onValidation?: (v: ValidationState) => void
  /** Show the preset chips row + saved target sets (New Scan). */
  showPresets?: boolean
}

/**
 * Target builder: free-text entry (comma/space/newline separated) with
 * an Add affordance, removable chips classified by /scans/validate,
 * a scope summary + estimated host count from the API, preset chips,
 * saved target sets (GET/POST/DELETE /target-presets). It reports —
 * it does not decide: the parent
 * disables its own submit button from the validation state.
 */
export function TargetBuilder({
  targets,
  onTargetsChange,
  exclude,
  onExcludeChange,
  maxHosts,
  extraDisabledReason,
  onValidation,
  showPresets,
}: TargetBuilderProps) {
  const { push } = useToast()
  const [draft, setDraft] = useState('')
  const [excludeDraft, setExcludeDraft] = useState('')
  const [presets, setPresets] = useState<TargetPreset[]>([])
  const [presetsError, setPresetsError] = useState('')
  const [selectedPreset, setSelectedPreset] = useState('')
  const [newPresetName, setNewPresetName] = useState('')
  const [presetBusy, setPresetBusy] = useState(false)
  const validation = useTargetValidation(targets, exclude)
  const validationRef = useRef(validation)
  validationRef.current = validation
  /** Changing the watchlist URL / file path needs settings.edit
   *  (superadmin-only for those keys, enforced server-side). */
  const { hasPermission } = usePermissions()
  const canEditWatchlist = hasPermission('settings.edit')
  /** Scan-list upload (.txt/.csv): the parsed preview from
   *  POST /scans/targets/upload, or the loud failure message. */
  const [uploadResult, setUploadResult] = useState<ScanListUploadResult | null>(null)
  const [uploadError, setUploadError] = useState('')
  const [uploadBusy, setUploadBusy] = useState(false)
  const [dragOver, setDragOver] = useState(false)
  const fileInputRef = useRef<HTMLInputElement>(null)
  /** External watchlist (GET /watchlist + POST /watchlist/refresh). */
  const [watchlist, setWatchlist] = useState<WatchlistStatus | null>(null)
  const [watchlistError, setWatchlistError] = useState('')
  const [watchlistBusy, setWatchlistBusy] = useState(false)
  const [watchlistRefresh, setWatchlistRefresh] = useState<WatchlistRefreshResult | null>(null)
  const [selectedWatchlist, setSelectedWatchlist] = useState<Set<string>>(new Set())
  const [wlUrlDraft, setWlUrlDraft] = useState('')
  const [wlFileDraft, setWlFileDraft] = useState('')
  const [wlConfigBusy, setWlConfigBusy] = useState(false)
  const [wlConfigMsg, setWlConfigMsg] = useState('')

  function loadWatchlist() {
    getWatchlist()
      .then((w) => {
        setWatchlist(w)
        setWlUrlDraft(w.url || '')
        setWlFileDraft(w.file_path || '')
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
      const r = await uploadScanList(file)
      setUploadResult(r)
      if (!r.accepted.length && r.rejected.length) {
        push('error', `No targets from “${file.name}” passed the scope check — see the rejected lines below.`)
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
    const fresh = uploadResult.accepted.filter((t) => !targets.includes(t))
    onTargetsChange([...targets, ...fresh])
    push('success', `Added ${fresh.length} target(s) from the uploaded list${fresh.length < uploadResult.accepted.length ? ' (duplicates skipped)' : ''}`)
    setUploadResult(null)
  }

  async function refreshWatchlistNow() {
    setWatchlistBusy(true)
    setWatchlistError('')
    try {
      const r = await refreshWatchlist('auto')
      setWatchlistRefresh(r)
      setSelectedWatchlist(new Set())
      // The fresh result is the current list; reload metadata too so
      // last-fetched / counts agree with the server.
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

  function addSelectedWatchlist() {
    const chosen = (watchlist?.targets ?? []).filter((t) => selectedWatchlist.has(t))
    if (!chosen.length) return
    const fresh = chosen.filter((t) => !targets.includes(t))
    onTargetsChange([...targets, ...fresh])
    setSelectedWatchlist(new Set())
    push('success', `Added ${fresh.length} watchlist target(s)${fresh.length < chosen.length ? ' (duplicates skipped)' : ''}`)
  }

  async function saveWlConfig() {
    setWlConfigBusy(true)
    setWlConfigMsg('')
    try {
      await saveWatchlistConfig(wlUrlDraft.trim(), wlFileDraft.trim())
      setWlConfigMsg('Watchlist settings saved.')
      push('success', 'Watchlist settings saved')
      loadWatchlist()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setWlConfigBusy(false)
    }
  }

  useEffect(() => {
    onValidation?.(validationRef.current)
    // Only re-notify when the validation outcome changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [validation.result, validation.error, validation.validating])

  function loadPresets() {
    api
      .get('/target-presets')
      .then((d) => {
        setPresets(asArray<TargetPreset>(d))
        setPresetsError('')
      })
      .catch((e) => {
        setPresets([])
        setPresetsError(getErrorMessage(e))
      })
  }
  useEffect(() => {
    if (showPresets) loadPresets()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showPresets])

  function addDraft() {
    const parsed = splitTargets(draft)
    if (!parsed.length) return
    onTargetsChange([...targets, ...parsed.filter((t) => !targets.includes(t))])
    setDraft('')
  }

  function addExcludeDraft() {
    if (!onExcludeChange || !exclude) return
    const parsed = splitTargets(excludeDraft)
    if (!parsed.length) return
    onExcludeChange([...exclude, ...parsed.filter((t) => !exclude.includes(t))])
    setExcludeDraft('')
  }

  function applyPreset(p: { label: string; targets: string[] }) {
    onTargetsChange(p.targets)
  }

  function applySavedPreset(id: string) {
    setSelectedPreset(id)
    if (!id) return
    const p = presets.find((x) => String(x.id) === id)
    if (!p) return
    const list = Array.isArray(p.targets) ? p.targets : splitTargets(String(p.targets ?? ''))
    onTargetsChange(list)
  }

  async function savePreset() {
    const name = newPresetName.trim()
    if (!name) {
      push('error', 'Give the target set a name first')
      return
    }
    if (!targets.length) {
      push('error', 'Add at least one target before saving a target set')
      return
    }
    setPresetBusy(true)
    try {
      await api.post('/target-presets', { name, targets })
      setNewPresetName('')
      push('success', `Target set “${name}” saved`)
      loadPresets()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setPresetBusy(false)
    }
  }

  async function deletePreset(id: string | number) {
    setPresetBusy(true)
    try {
      await api.del(`/target-presets/${id}`)
      push('success', 'Target set deleted')
      setSelectedPreset('')
      loadPresets()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setPresetBusy(false)
    }
  }

  const { result, error: validationError, validating } = validation
  const entryByInput = new Map((result?.entries ?? []).map((e) => [e.input, e]))
  const overLimit = !!result && result.total_hosts > maxHosts

  return (
    <div>
      <Field
        label="Targets"
        htmlFor="target-builder-input"
        hint="CIDR (192.168.1.0/24), IP range (192.168.1.1-100), single IP, hostname (nas.corp.example), bare hostname (webserver — the DNS search domain is appended), domain (corp.example — apex plus its subdomains), or wildcard (*.corp.example). Separate entries with commas, spaces or newlines."
      >
        <div className="flex gap-2">
          <textarea
            id="target-builder-input"
            className={`${inputCls} min-h-20 flex-1 font-mono`}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.shiftKey) {
                e.preventDefault()
                addDraft()
              }
            }}
            placeholder={'192.168.1.0/24\n10.0.0.5\nserver.example.com'}
          />
          <Button type="button" variant="secondary" onClick={addDraft} disabled={!splitTargets(draft).length}>
            Add
          </Button>
        </div>
      </Field>

      {targets.length > 0 && (
        <div className="mb-3 flex flex-wrap gap-2" aria-label="Targets">
          {targets.map((t) => {
            const entry = entryByInput.get(t)
            const classification = entry?.classification ?? classifyTargetClientSide(t)
            const blocked = entry?.classification === 'blocked' || classification === 'blocked'
            return (
              <span key={t} className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 font-mono text-xs ${chipCls(classification, blocked)}`} title={blocked ? blockedReason(t) : undefined}>
                {t}
                {entry?.kind && <span className="font-sans font-semibold">{targetKindLabel(entry.kind)}</span>}
                {blocked && <span className="font-sans font-semibold">blocked</span>}
                <button
                  type="button"
                  aria-label={`Remove ${t}`}
                  className="ml-1 font-sans font-bold hover:opacity-70"
                  onClick={() => {
                    onTargetsChange(targets.filter((x) => x !== t))
                                  }}
                >
                  ×
                </button>
              </span>
            )
          })}
        </div>
      )}
      {targets.length === 0 && <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">No targets yet — type one above and press Add, or pick a preset below.</p>}

      {/* Scan-list upload (.txt/.csv): parsed + validated server-side
          with the same scope rules as typed targets; the accepted
          targets are added to the list above, never scanned directly. */}
      <div className="mb-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
        <p className="mb-1 text-sm font-medium text-slate-700 dark:text-slate-300">Upload a scan list</p>
        <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
          A .txt or .csv file, one target per line (comma-separated on a line also works; blank lines and # comments are ignored). Every line is checked against the same scope rules as typed targets.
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
              {uploadResult.over_limit ? ` — over the ${maxHosts}-host limit` : ''}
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
                <Button type="button" variant="secondary" disabled={uploadResult.over_limit} onClick={addUploadedTargets}>
                  Add {uploadResult.accepted.length} accepted target{uploadResult.accepted.length === 1 ? '' : 's'}
                </Button>
                {uploadResult.over_limit && (
                  <p className="mt-1 text-red-600 dark:text-red-400" role="alert">
                    Too many hosts for one scan — narrow the list or ask an admin to raise the limit in Settings.
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* External watchlist: an admin-configured URL and/or a file the
          backend can read. Refresh re-fetches + validates server-side;
          a failed fetch fails loudly and offers no targets. */}
      <div className="mb-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
        <p className="mb-1 text-sm font-medium text-slate-700 dark:text-slate-300">External watchlist</p>
        <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
          Targets from the watchlist are checked against the same scope rules as typed targets (blocked ranges and the host cap). A scheduled scan built from watchlist targets keeps those targets — refreshing the list later does not change existing schedules.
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
                  <Button type="button" variant="secondary" disabled={selectedWatchlist.size === 0} onClick={addSelectedWatchlist}>
                    Add selected ({selectedWatchlist.size})
                  </Button>
                </>
              )}
            </div>
            {(watchlist.targets ?? []).length > 0 && (
              <div className="mt-2 max-h-48 overflow-y-auto rounded-lg border border-slate-200 dark:border-slate-700">
                {watchlist.targets.map((t) => {
                  const classification = classifyTargetClientSide(t)
                  return (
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
                      {classification === 'blocked' && <span className="text-xs font-semibold text-red-700 dark:text-red-300">blocked</span>}
                    </label>
                  )
                })}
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
        {canEditWatchlist ? (
          <div className="mt-3 border-t border-slate-200 pt-3 dark:border-slate-700">
            <p className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Watchlist source (superadmin)</p>
            <Field label="Watchlist URL" htmlFor="watchlist-url" hint="http:// or https://, one target per line. Leave empty to use a file instead.">
              <input
                id="watchlist-url"
                className={`${inputCls} font-mono`}
                value={wlUrlDraft}
                onChange={(e) => setWlUrlDraft(e.target.value)}
                placeholder="https://example.com/watchlist.txt"
                autoComplete="off"
              />
            </Field>
            <Field label="Watchlist file path (on the MosNIC server)" htmlFor="watchlist-file" hint="Absolute path to a file the backend can read, same line format. Leave empty to use a URL instead.">
              <input
                id="watchlist-file"
                className={`${inputCls} font-mono`}
                value={wlFileDraft}
                onChange={(e) => setWlFileDraft(e.target.value)}
                placeholder="/path/to/watchlist.txt"
                autoComplete="off"
              />
            </Field>
            <div className="flex items-center gap-2">
              <Button type="button" variant="secondary" disabled={wlConfigBusy} onClick={() => void saveWlConfig()}>
                {wlConfigBusy ? 'Saving…' : 'Save watchlist source'}
              </Button>
              {wlConfigMsg && <span className="text-sm text-slate-500 dark:text-slate-400" role="status">{wlConfigMsg}</span>}
            </div>
          </div>
        ) : (
          watchlist && !watchlist.url && !watchlist.file_path && (
            <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">Ask a superadmin to set a watchlist URL or file path.</p>
          )
        )}
      </div>

      {showPresets && (
        <div className="mb-3">
          <p className="mb-1 text-sm font-medium text-slate-700 dark:text-slate-300">Presets</p>
          <div className="flex flex-wrap gap-2">
            {TARGET_PRESETS.map((p) => (
              <Button key={p.label} type="button" variant="secondary" onClick={() => applyPreset(p)}>
                {p.label}
              </Button>
            ))}
            <Button type="button" variant="secondary" onClick={() => onTargetsChange([])}>
              Custom
            </Button>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            My LAN scans 192.168.1.0/24. All RFC1918 scans 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16. Custom clears the list for manual entry.
          </p>
        </div>
      )}

      {showPresets && (
        <div className="mb-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
          <p className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Saved target sets</p>
          {presetsError ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">Saved target sets could not be loaded: {presetsError}</p>
          ) : presets.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">No saved target sets yet.</p>
          ) : (
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <select className={inputCls} value={selectedPreset} onChange={(e) => applySavedPreset(e.target.value)} aria-label="Saved target sets">
                <option value="">Choose a saved target set…</option>
                {presets.map((p) => (
                  <option key={String(p.id)} value={String(p.id)}>
                    {p.name} — {(Array.isArray(p.targets) ? p.targets : splitTargets(String(p.targets ?? ''))).join(', ')}
                  </option>
                ))}
              </select>
              {selectedPreset && (
                <Button type="button" variant="danger" disabled={presetBusy} onClick={() => deletePreset(selectedPreset)}>
                  Delete
                </Button>
              )}
            </div>
          )}
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-40 flex-1">
              <Field label="Save current targets as" htmlFor="new-preset-name">
                <input
                  id="new-preset-name"
                  className={inputCls}
                  value={newPresetName}
                  onChange={(e) => setNewPresetName(e.target.value)}
                  placeholder="e.g. Office LAN"
                />
              </Field>
            </div>
            <Button type="button" variant="secondary" disabled={presetBusy || !targets.length} onClick={savePreset}>
              {presetBusy ? 'Saving…' : 'Save target set'}
            </Button>
          </div>
        </div>
      )}

      {onExcludeChange && exclude !== undefined && (
        <Field label="Exclude (optional)" htmlFor="target-builder-exclude" hint="Targets to leave out of the scan, same formats as above. Excluded addresses are validated the same way.">
          <div className="flex gap-2">
            <input
              id="target-builder-exclude"
              className={`${inputCls} flex-1 font-mono`}
              value={excludeDraft}
              onChange={(e) => setExcludeDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault()
                  addExcludeDraft()
                }
              }}
              placeholder="e.g. 192.168.1.1"
            />
            <Button type="button" variant="secondary" onClick={addExcludeDraft} disabled={!splitTargets(excludeDraft).length}>
              Add
            </Button>
          </div>
          {exclude.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-2">
              {exclude.map((t) => (
                <span key={t} className="inline-flex items-center gap-1 rounded-full border border-slate-300 bg-slate-50 px-2.5 py-1 font-mono text-xs text-slate-700 dark:border-slate-600 dark:bg-slate-800 dark:text-slate-200">
                  {t}
                  <button type="button" aria-label={`Remove excluded ${t}`} className="ml-1 font-bold hover:opacity-70" onClick={() => onExcludeChange(exclude.filter((x) => x !== t))}>
                    ×
                  </button>
                </span>
              ))}
            </div>
          )}
        </Field>
      )}

      {/* Live validation: everything below comes from /scans/validate. */}
      {validating && targets.length > 0 && <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">Checking targets…</p>}
      {result && (
        <div className="mb-3 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-800" role="status">
          <p>{scopeSummary(result)}</p>
          <p className="mt-0.5 font-medium">
            Estimated total: {result.total_hosts} {result.total_hosts === 1 ? 'host' : 'hosts'} (limit {maxHosts})
          </p>
          {/* Name-target expansion: what each name resolved to (and
              what did not resolve), so the user sees the expansion
              before the scan runs. */}
          {result.entries.filter((e) => (e.expanded_names ?? []).length || (e.failed_names ?? []).length || (e.notes ?? []).length).map((e) => {
            const expanded = e.expanded_names ?? []
            const failed = e.failed_names ?? []
            const notes = e.notes ?? []
            return (
              <p key={`exp-${e.input}`} className="mt-1 font-mono text-xs text-slate-600 dark:text-slate-300">
                {e.input} ({targetKindLabel(e.kind)}):{' '}
                {expanded.length ? `resolves to ${expanded.join(', ')} → ${e.resolved.join(', ')}` : 'nothing resolved'}
                {failed.length ? ` — did not resolve: ${failed.join(', ')}` : ''}
                {notes.length ? ` — ${notes.join('; ')}` : ''}
              </p>
            )
          })}
          {overLimit && (
            <p className="mt-1 text-red-600 dark:text-red-400" role="alert">
              {result.total_hosts} hosts exceeds the scan limit of {maxHosts} hosts. Narrow the targets or ask an admin to raise the limit in Settings.
            </p>
          )}
          {!result.allowed && (
            <p className="mt-1 text-red-600 dark:text-red-400" role="alert">
              These targets are not allowed: {(result.errors ?? []).join('; ') || 'out of scope.'}
            </p>
          )}
          {(result.out_of_scope ?? []).length > 0 && (
            <p className="mt-1 text-red-600 dark:text-red-400" role="alert">
              Out of scope: {result.out_of_scope.join(', ')}
            </p>
          )}
        </div>
      )}
      {result?.errors?.map((err) => (
        <p key={err} className="mb-3 text-sm text-red-600 dark:text-red-400" role="alert">
          {err}
        </p>
      ))}
      {validationError && (
        <p className="mb-3 text-sm text-amber-700 dark:text-amber-300" role="status">
          Target check unavailable ({validationError}) — the server will still check the targets when the scan starts.
        </p>
      )}

      {extraDisabledReason && (
        <p className="mb-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="alert">
          {extraDisabledReason}
        </p>
      )}
    </div>
  )
}

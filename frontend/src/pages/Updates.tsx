import { useCallback, useEffect, useRef, useState } from 'react'
import { ApiError, api, asArray, getErrorMessage, getUpgraderStatus, getVulnUpdateStatus, listEngineRuns, lookupIoc, rollbackViaUpgrader, saveNvdApiKey, triggerMsfCheck, triggerVulnUpdate } from '../api/client'
import type {
  AppVersionInfo,
  DataSourceStatus,
  EngineRun,
  HealthStatus,
  IocLookupResult,
  UpdateCheckResult,
  UpgradeHistoryEntry,
  UpgradeSnapshot,
  UpgradeStatus,
  UpgraderDirectStatus,
  VulnUpdateStatus,
} from '../api/types'
import { useAuth } from '../context/AuthContext'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton, formatDateTime, formatDuration, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { SeverityBadge } from '../components/Findings'
import { PageHeader } from '../components/Layout'
import { getGeoStatus, refreshGeo, type GeoStatus } from '../api/topologyMap'
import { HelpGuideLink } from '../components/HelpGuide'

/**
 * Updates page (superadmin only) — safe upgrades.
 *
 * Backend contract (workstream 1; UPGRADER_CONTRACT.md does NOT exist
 * yet — the endpoints below follow the WS-3 brief's list, and every
 * payload field is read tolerantly, see the field() helpers):
 *   GET  /upgrades/version, POST /upgrades/check, GET /upgrades/status,
 *   POST /upgrades/upgrade, POST /upgrades/rollback,
 *   GET  /upgrades/snapshots, POST /upgrades/snapshots,
 *   GET  /upgrades/history.
 * Broken-backend fallback: when the backend API is unreachable
 * (network error or 5xx), the page switches to direct-upgrader mode
 * and talks to the upgrader straight through nginx (/upgrader/status,
 * /upgrader/rollback, workstream 2's route) with the stored JWT, so
 * rollback stays possible while the main app is down.
 * No fake data anywhere: until the backend is deployed every section
 * shows an honest loading / empty / "not available yet" state.
 */

const ONE_GB = 1024 ** 3

/** Plain-language names for upgrade steps (the backend may send keys
 *  like "snapshot" / "migrate" or already-plain names). */
function plainStep(step?: string | null): string {
  if (!step) return ''
  const s = step.toLowerCase()
  if (s.includes('snapshot')) return 'Taking a snapshot…'
  if (s.includes('stop') || s.includes('shutdown') || s.includes('down')) return 'Stopping services…'
  if (s.includes('build')) return 'Building new version…'
  if (s.includes('migrat') || s.includes('alembic') || s.includes('database') || s.includes('db')) return 'Updating the database…'
  if (s.includes('health') || s.includes('verify') || s.includes('check')) return 'Checking the new version is healthy…'
  if (s.includes('start')) return 'Starting the new version…'
  if (s.includes('rollback') || s.includes('restore')) return 'Rolling back…'
  return step
}

function statusOf(s: UpgradeStatus | null | undefined): string {
  return (s?.status ?? s?.state ?? '').toLowerCase()
}

function isRunningStatus(s: UpgradeStatus | null | undefined): boolean {
  return ['running', 'in_progress', 'in-progress', 'upgrading', 'started'].includes(statusOf(s))
}

function isTerminalStatus(s: UpgradeStatus | null | undefined): boolean {
  return ['success', 'succeeded', 'completed', 'complete', 'failed', 'error', 'cancelled', 'canceled'].includes(statusOf(s))
}

function statusSucceeded(s: UpgradeStatus | null | undefined): boolean {
  return ['success', 'succeeded', 'completed', 'complete'].includes(statusOf(s))
}

function logLines(s: UpgradeStatus | null | undefined): string[] {
  if (!s) return []
  if (Array.isArray(s.log_lines)) return s.log_lines
  if (Array.isArray(s.logs)) return s.logs
  if (typeof s.logs === 'string') return s.logs.split('\n').filter(Boolean)
  if (Array.isArray(s.output)) return s.output
  if (typeof s.output === 'string') return s.output.split('\n').filter(Boolean)
  return []
}

function formatBytes(bytes?: number | null): string {
  if (bytes === undefined || bytes === null) return '—'
  const gb = bytes / ONE_GB
  return gb >= 10 ? `${gb.toFixed(0)} GB` : `${gb.toFixed(1)} GB`
}

/** Status badge for one "Data & engine updates" row (1.8.0) — a
 *  failed step is red with its error, never silently green. */
function sourceBadgeColor(status?: string | null): 'green' | 'amber' | 'red' | 'slate' {
  if (status === 'current') return 'green'
  if (status === 'update_available' || status === 'partial' || status === 'stale') return 'amber'
  if (status === 'failed') return 'red'
  return 'slate'
}

function sourceStatusLabel(status?: string | null): string {
  if (status === 'current') return 'Current'
  if (status === 'update_available') return 'Update available'
  if (status === 'partial') return 'Partial'
  if (status === 'failed') return 'Last run failed'
  if (status === 'never_run') return 'Never run'
  if (status === 'stale') return 'Stale'
  return status ?? 'Unknown'
}

function shortDigest(d?: string | null): string {
  if (!d) return '—'
  const bare = d.replace(/^sha256:/, '')
  return bare.length > 12 ? `${bare.slice(0, 12)}…` : bare
}

/** 1.28.0: the patch-advisories row for the "Data & engine updates"
 *  table. Read from the status payload (the top-level `patch` block
 *  first, then the nightly `last_run.patch` step) — all fields
 *  optional, so a backend that has not landed the step yet yields a
 *  "never run" row, never an invented time. Returns null when the
 *  backend already reports a patch row in `sources` (no duplicates). */
function patchAdvisoryRow(vuln: VulnUpdateStatus | null): DataSourceStatus | null {
  if (!vuln) return null
  const sources = vuln.sources ?? []
  if (sources.some((s) => /patch/i.test(`${s.key ?? ''} ${s.label ?? ''}`))) return null
  const top = vuln.patch ?? {}
  const step = vuln.last_run?.patch ?? {}
  const products = (Array.isArray(top.products_covered) ? top.products_covered : null)
    ?? (Array.isArray(step.products) ? step.products : null)
  const productsCount = products?.length
    ?? (typeof step.products_covered === 'number' ? step.products_covered : null)
    ?? (typeof step.products_refreshed === 'number' ? step.products_refreshed : null)
  const cached = typeof top.advisories_cached === 'number' ? top.advisories_cached : typeof step.advisories_cached === 'number' ? step.advisories_cached : null
  const last = top.last_refresh ?? step.completed_at ?? null
  const error = top.error ?? step.error ?? null
  const spacing = vuln.nvd_api_key_configured
    ? (typeof top.nvd_spacing_with_key_seconds === 'number' ? top.nvd_spacing_with_key_seconds : 1)
    : (typeof top.nvd_spacing_seconds === 'number' ? top.nvd_spacing_seconds : 6)
  const next = top.next_refresh ?? `next ${vuln.schedule ?? '03:00'}`
  const detailParts: string[] = []
  if (productsCount !== null) detailParts.push(`${productsCount} product${productsCount === 1 ? '' : 's'} covered`)
  if (cached !== null) detailParts.push(`${cached} advisories cached`)
  if (products && products.length > 0) detailParts.push(products.join(', '))
  return {
    key: 'patch',
    label: 'Patch advisories',
    last_updated: last,
    detail: detailParts.length ? detailParts.join(' · ') : '—',
    status: error ? 'failed' : last ? 'current' : 'never_run',
    note: last
      ? `Refreshed nightly at ${vuln.schedule ?? '03:00'} (next: ${next}) · NVD spacing ${spacing} s${vuln.nvd_api_key_configured ? ' with key' : ''} · devices sharing a product share one advisory fetch.`
      : 'No advisory refresh has run yet — the first nightly run is at 03:00, or press “Update now”.',
    error: error ?? undefined,
  }
}

/** 1.28.0: the SSH collector's last-run row. First from the status
 *  payload's `last_run.ssh` step; failing that, from the latest SSH
 *  engine run (the generic factory's run list). A backend that
 *  already reports an ssh row in `sources` wins (no duplicates). */
function sshCollectorRow(vuln: VulnUpdateStatus | null, lastRun: EngineRun | null): DataSourceStatus | null {
  if (!vuln && !lastRun) return null
  const sources = vuln?.sources ?? []
  if (sources.some((s) => /(^|[^a-z])ssh([^a-z]|$)/i.test(`${s.key ?? ''} ${s.label ?? ''}`))) return null
  const step = vuln?.last_run?.ssh
  if (step) {
    const hosts = typeof step.hosts_collected === 'number' ? step.hosts_collected : null
    const failures = typeof step.failures === 'number' ? step.failures : typeof step.hosts_failed === 'number' ? step.hosts_failed : null
    const detailParts: string[] = []
    if (hosts !== null) detailParts.push(`${hosts} host${hosts === 1 ? '' : 's'} collected`)
    if (failures !== null) detailParts.push(`${failures} failure${failures === 1 ? '' : 's'}`)
    return {
      key: 'ssh',
      label: 'SSH collector',
      last_updated: step.completed_at ?? null,
      detail: detailParts.length ? detailParts.join(' · ') : '—',
      status: step.error ? 'failed' : step.status === 'failed' ? 'failed' : step.completed_at ? 'current' : 'never_run',
      note: 'Last SSH inventory run (packages, services, configs — read-only). A host that answers no SSH is recorded with the reason, never as up to date.',
      error: step.error ?? undefined,
    }
  }
  if (!lastRun) {
    return {
      key: 'ssh',
      label: 'SSH collector',
      last_updated: null,
      detail: '—',
      status: 'never_run',
      note: 'No SSH run has been recorded yet — run the SSH engine against a Linux host to collect it.',
    }
  }
  const hosts = lastRun.hosts_found ?? lastRun.results_count ?? null
  const done = lastRun.status === 'completed'
  return {
    key: 'ssh',
    label: 'SSH collector',
    last_updated: lastRun.ended_at ?? lastRun.created_at ?? null,
    detail: hosts !== null ? `${hosts} host${hosts === 1 ? '' : 's'} collected` : '—',
    status: done ? 'current' : lastRun.status === 'failed' ? 'failed' : lastRun.status === 'running' || lastRun.status === 'pending' ? 'partial' : 'never_run',
    note: `Latest SSH run (${lastRun.status}) — from the engine run list; per-host failures are on the run row.`,
    error: lastRun.error ?? undefined,
  }
}

function stepList(s: UpgradeStatus | null | undefined): { label: string; state: string }[] {
  if (!s || !Array.isArray(s.steps)) return []
  return s.steps.map((st) => {
    if (typeof st === 'string') return { label: plainStep(st), state: '' }
    const name = st.step ?? st.name ?? ''
    return { label: plainStep(name), state: (st.status ?? '').toLowerCase() }
  })
}

export default function Updates() {
  const { isAdmin, meLoaded } = useAuth()
  const toast = useToast()
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  /** True once a backend call has failed with a network error or 5xx:
   *  the page then talks to the upgrader directly (see below). */
  const [directMode, setDirectMode] = useState(false)
  const [directStatus, setDirectStatus] = useState<UpgraderDirectStatus | null>(null)
  const [directError, setDirectError] = useState('')
  const [version, setVersion] = useState<AppVersionInfo | null>(null)
  const [health, setHealth] = useState<HealthStatus | null>(null)
  const [check, setCheck] = useState<UpdateCheckResult | null>(null)
  const [checking, setChecking] = useState(false)
  const [status, setStatus] = useState<UpgradeStatus | null>(null)
  const [snapshots, setSnapshots] = useState<UpgradeSnapshot[]>([])
  const [history, setHistory] = useState<UpgradeHistoryEntry[]>([])
  const [upgrading, setUpgrading] = useState(false)
  const [takingSnapshot, setTakingSnapshot] = useState(false)
  /** Vulnerability-data updater (1.7.0): nightly Nuclei / Metasploit /
   *  CVE-cache / CISA KEV refresh + manual trigger (superadmin-only).
   *  The "Data & engine updates" table (1.8.0) renders
   *  vuln.sources — one recorded row per source. */
  const [vuln, setVuln] = useState<VulnUpdateStatus | null>(null)
  const [vulnUpdating, setVulnUpdating] = useState(false)
  /** 1.28.0: latest SSH engine run, for the SSH collector row
   *  (the status payload's last_run.ssh step is preferred when the
   *  backend exposes it — see sshCollectorRow). */
  const [sshLastRun, setSshLastRun] = useState<EngineRun | null>(null)
  const [msfChecking, setMsfChecking] = useState(false)
  const [nvdKey, setNvdKey] = useState('')
  const [nvdSaving, setNvdSaving] = useState(false)
  /** Threat-intelligence lookup (1.23.0): one IP or domain checked
   *  against the local feed cache. A private address answers
   *  found:false with a note — that is a result, never an error, so
   *  it renders as plain text, not an error box. */
  const [lookupValue, setLookupValue] = useState('')
  const [lookupResult, setLookupResult] = useState<IocLookupResult | null>(null)
  const [lookupBusy, setLookupBusy] = useState(false)
  const [lookupError, setLookupError] = useState('')
  /** Location data (DB-IP Lite) for the Topology world map: status
   *  read from GET /vuln-updates/geo, manual download/update via
   *  POST /vuln-updates/geo/refresh (superadmin-only; a 409 means a
   *  download is already running). Free, no account, no key. */
  const [geo, setGeo] = useState<GeoStatus | null>(null)
  const [geoError, setGeoError] = useState('')
  const [geoBusy, setGeoBusy] = useState(false)
  const [geoActionError, setGeoActionError] = useState('')
  const [rollingBackId, setRollingBackId] = useState<string | number | null>(null)
  const [confirmUpgrade, setConfirmUpgrade] = useState(false)
  const [rollbackTarget, setRollbackTarget] = useState<UpgradeSnapshot | null>(null)
  const [confirmDirectRollback, setConfirmDirectRollback] = useState(false)
  const logRef = useRef<HTMLDivElement>(null)
  const pollRef = useRef<number | null>(null)

  const backendDown = useCallback((e: unknown): boolean => {
    // A fetch that never reached the server throws TypeError; a 5xx
    // from the backend is an ApiError with status >= 500. 4xx (auth,
    // validation, "no update") is NOT the backend being down.
    if (e instanceof TypeError) return true
    if (e instanceof ApiError) return e.status >= 500
    return false
  }, [])

  const loadDirect = useCallback(async () => {
    setDirectError('')
    try {
      const s = await getUpgraderStatus()
      setDirectStatus(s)
      setDirectMode(true)
    } catch (e) {
      setDirectError(getErrorMessage(e))
      setDirectMode(true)
    }
  }, [])

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [v, snaps, hist, st, vu, geoStatus] = await Promise.all([
        api.getVersion().catch(() => null),
        api.listSnapshots().catch(() => [] as UpgradeSnapshot[]),
        api.listUpgradeHistory().catch(() => [] as UpgradeHistoryEntry[]),
        api.getUpgradeStatus().catch(() => null),
        getVulnUpdateStatus().catch(() => null),
        getGeoStatus().catch((e: unknown) => {
          setGeoError(getErrorMessage(e))
          return null
        }),
      ])
      setVersion(v)
      setSnapshots(asArray<UpgradeSnapshot>(snaps))
      setHistory(asArray<UpgradeHistoryEntry>(hist))
      setStatus(st)
      setVuln(vu)
      if (geoStatus) {
        setGeo(geoStatus)
        setGeoError('')
      }
      // 1.28.0: latest SSH run for the collector row — best effort,
      // never blocks the page (the engine may be off or not landed).
      listEngineRuns('ssh', { limit: 1 })
        .then((runs) => setSshLastRun(runs[0] ?? null))
        .catch(() => setSshLastRun(null))
      setDirectMode(false)
      // Disk space: prefer the version payload, fall back to /system/health.
      if (v?.disk_free_bytes === undefined && v?.disk?.free_bytes === undefined) {
        api
          .get<HealthStatus>('/system/health')
          .then(setHealth)
          .catch(() => setHealth(null))
      }
      if (st && isRunningStatus(st)) setUpgrading(true)
    } catch (e) {
      if (backendDown(e)) {
        // Backend unreachable — switch to direct-upgrader mode instead
        // of showing a dead page.
        await loadDirect()
      } else {
        setError(getErrorMessage(e))
      }
    } finally {
      setLoading(false)
    }
  }, [backendDown, loadDirect])

  useEffect(() => {
    if (!isAdmin) return
    load()
    return () => {
      if (pollRef.current !== null) window.clearInterval(pollRef.current)
    }
  }, [isAdmin, load])

  // Poll /upgrades/status every 2s while an upgrade is running.
  // 1.35.3: hidden-tab + in-flight guards (a slow status call
  // must not stack; the next tick after returning catches up).
  useEffect(() => {
    if (!upgrading || directMode) return
    let inFlight = false
    pollRef.current = window.setInterval(async () => {
      if (document.hidden || inFlight) return
      inFlight = true
      try {
        const s = await api.getUpgradeStatus()
        setStatus(s)
        if (isTerminalStatus(s)) {
          setUpgrading(false)
          if (pollRef.current !== null) window.clearInterval(pollRef.current)
          if (statusSucceeded(s)) {
            toast.push('success', `Upgraded to ${s.to_version ?? s.target_version ?? 'the new version'} — all health checks passed`)
          }
          void load()
        }
      } catch (e) {
        if (backendDown(e)) {
          setUpgrading(false)
          if (pollRef.current !== null) window.clearInterval(pollRef.current)
          void loadDirect()
        }
      } finally {
        inFlight = false
      }
    }, 2000)
    return () => {
      if (pollRef.current !== null) window.clearInterval(pollRef.current)
    }
  }, [upgrading, directMode, backendDown, load, loadDirect, toast])

  // Keep the progress log scrolled to the latest line.
  useEffect(() => {
    const el = logRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [status])

  /** Vulnerability-data updater: manual run + NVD key save. The job
   *  runs on the server (Celery) and takes a few minutes (NVD is
   *  rate-limited); the status is re-read after it is queued and on
   *  every Refresh. A 409 means a run is already in flight. */
  const handleVulnUpdate = useCallback(async () => {
    setVulnUpdating(true)
    try {
      const res = await triggerVulnUpdate()
      toast.push('success', res.detail ?? 'Vulnerability-data update queued.')
      const s = await getVulnUpdateStatus().catch(() => null)
      if (s) setVuln(s)
    } catch (e) {
      toast.push('error', getErrorMessage(e))
    } finally {
      setVulnUpdating(false)
    }
  }, [toast])

  /** Location data download/update (DB-IP Lite). The server fetches
   *  the free monthly databases itself — no account, no key. A 409
   *  means a download is already running; a 403 (not superadmin) is
   *  shown plainly, never swallowed. */
  const handleGeoRefresh = useCallback(async () => {
    setGeoBusy(true)
    setGeoActionError('')
    try {
      const res = await refreshGeo()
      toast.push('success', res.detail ?? 'Location data download started.')
      const g = await getGeoStatus().catch(() => null)
      if (g) setGeo(g)
    } catch (e) {
      const message =
        e instanceof ApiError && e.status === 409
          ? 'A location data download is already running — wait for it to finish, then refresh this page.'
          : getErrorMessage(e)
      setGeoActionError(message)
      toast.push('error', message)
    } finally {
      setGeoBusy(false)
    }
  }, [toast])

  /** Metasploit image check (superadmin-only): queue the Hub check
   *  + automatic update via the upgrader (contract §12). The check
   *  runs on the worker and takes a few minutes when it updates
   *  (image pull + msfrpcd start); the outcome lands in
   *  msf_last_check on the status payload, re-read here after
   *  queueing and on every Refresh. A 409 means a run is already
   *  in flight; a deferred outcome means a scan was RUNNING. */
  const handleMsfCheck = useCallback(async () => {
    setMsfChecking(true)
    try {
      const res = await triggerMsfCheck()
      toast.push('success', res.detail ?? 'Metasploit image check queued.')
      const s = await getVulnUpdateStatus().catch(() => null)
      if (s) setVuln(s)
    } catch (e) {
      toast.push('error', getErrorMessage(e))
    } finally {
      setMsfChecking(false)
    }
  }, [toast])

  const handleSaveNvdKey = useCallback(async () => {
    if (!nvdKey.trim()) return
    setNvdSaving(true)
    try {
      await saveNvdApiKey(nvdKey.trim())
      toast.push('success', 'NVD API key saved. It will be used by the next update run and by report-time CVSS lookups.')
      setNvdKey('')
      const s = await getVulnUpdateStatus().catch(() => null)
      if (s) setVuln(s)
    } catch (e) {
      toast.push('error', getErrorMessage(e))
    } finally {
      setNvdSaving(false)
    }
  }, [nvdKey, toast])

  /** 1.23.0: check one address against the local threat-feed cache.
   *  An IPv4/IPv6-shaped value goes as `ip`, anything else as
   *  `domain`. The lookup never calls a feed provider — the cache is
   *  the only source. */
  const handleLookup = useCallback(async () => {
    const value = lookupValue.trim()
    if (!value) return
    setLookupBusy(true)
    setLookupError('')
    setLookupResult(null)
    try {
      const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(value) || value.includes(':')
      const res = await lookupIoc(isIp ? { ip: value } : { domain: value })
      setLookupResult(res)
    } catch (e) {
      setLookupError(getErrorMessage(e))
    } finally {
      setLookupBusy(false)
    }
  }, [lookupValue])

  const diskFreeBytes =
    version?.disk_free_bytes ??
    version?.disk?.free_bytes ??
    health?.disk?.free_bytes ??
    (health?.disk?.free_gb !== undefined ? health.disk.free_gb * ONE_GB : undefined)
  const diskLow = diskFreeBytes !== undefined && diskFreeBytes !== null && diskFreeBytes < ONE_GB
  const diskKnown = diskFreeBytes !== undefined && diskFreeBytes !== null
  // Pass 2 (2026-11-28): the backend's check returns
  // available_version/bundle_path — latest_version/version were the
  // only fields read before, so the page never showed an update.
  const latestVersion = check?.available_version ?? check?.latest_version ?? check?.version ?? null
  const updateAvailable = check?.update_available ?? check?.available ?? (latestVersion !== null && latestVersion !== (version?.version ?? null))
  const currentVersion = version?.version ?? 'dev'
  const alembic = version?.alembic_revision ?? version?.alembic_head ?? null
  const running = upgrading || isRunningStatus(status)
  const upgradeBlockedReason = diskLow
    ? 'Not enough free disk space — free at least 1 GB before upgrading.'
    : running
      ? 'An upgrade is already running.'
      : !updateAvailable
        ? 'No update is available.'
        : ''

  async function handleCheck() {
    setChecking(true)
    try {
      const r = await api.checkForUpdates()
      setCheck(r)
      const avail = r.update_available ?? r.available ?? false
      if (!avail) toast.push('info', "You're up to date")
    } catch (e) {
      if (backendDown(e)) {
        await loadDirect()
      } else {
        toast.push('error', getErrorMessage(e))
      }
    } finally {
      setChecking(false)
    }
  }

  async function handleUpgrade() {
    setConfirmUpgrade(false)
    setUpgrading(true)
    setStatus(null)
    try {
      // Bundle id is the version (bundles are mosnic-<version>.tar.gz).
      const s = await api.startUpgrade(latestVersion ?? undefined, latestVersion ?? undefined)
      setStatus(s)
      if (isTerminalStatus(s)) setUpgrading(false)
    } catch (e) {
      setUpgrading(false)
      if (backendDown(e)) {
        await loadDirect()
      } else {
        toast.push('error', getErrorMessage(e))
      }
    }
  }

  async function handleTakeSnapshot() {
    setTakingSnapshot(true)
    try {
      const snap = await api.takeSnapshot()
      toast.push('success', `Snapshot taken (${snap.version ?? currentVersion})`)
      const snaps = await api.listSnapshots()
      setSnapshots(asArray<UpgradeSnapshot>(snaps))
    } catch (e) {
      if (backendDown(e)) {
        await loadDirect()
      } else {
        toast.push('error', getErrorMessage(e))
      }
    } finally {
      setTakingSnapshot(false)
    }
  }

  async function handleRollback(snap: UpgradeSnapshot) {
    setRollbackTarget(null)
    setRollingBackId(snap.id)
    try {
      const s = await api.rollbackToSnapshot(snap.id)
      setStatus(s)
      toast.push('success', `Rolled back to ${snap.version ?? 'the snapshot'}`)
      void load()
    } catch (e) {
      if (backendDown(e)) {
        await loadDirect()
      } else {
        toast.push('error', getErrorMessage(e))
      }
    } finally {
      setRollingBackId(null)
    }
  }

  async function handleDirectRollback() {
    setConfirmDirectRollback(false)
    setRollingBackId('direct')
    try {
      const s = await rollbackViaUpgrader()
      setDirectStatus(s)
      toast.push('success', 'Rollback requested from the upgrader')
      const fresh = await getUpgraderStatus()
      setDirectStatus(fresh)
    } catch (e) {
      toast.push('error', getErrorMessage(e))
    } finally {
      setRollingBackId(null)
    }
  }

  if (!meLoaded) {
    return (
      <div>
        <Skeleton className="h-8 w-64" />
        <Skeleton className="mt-4 h-64" />
      </div>
    )
  }

  if (!isAdmin) {
    return (
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Updates</h1>
        <Card className="mt-6 max-w-xl p-6">
          <p className="text-sm">Your role doesn&apos;t include managing updates — ask a superadmin.</p>
          <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
            Checking for updates, upgrading and rolling back are superadmin-only. A superadmin can do this for you.
          </p>
        </Card>
      </div>
    )
  }

  const failed = status && !statusSucceeded(status) && isTerminalStatus(status)
  const succeeded = status && statusSucceeded(status) && isTerminalStatus(status)
  const rollbackResult = status?.rollback_status ?? status?.rolled_back_to ?? null
  // 1.28.0: the two dedicated rows for the "Data & engine updates"
  // table (patch advisories + SSH collector). Each helper returns
  // null when the backend already reports the same row in `sources`.
  const patchRow = patchAdvisoryRow(vuln)
  const sshRow = sshCollectorRow(vuln, sshLastRun)
  const extraRows = [patchRow, sshRow].filter((r): r is DataSourceStatus => r !== null)

  return (
    <div>
      <PageHeader
        title="Updates"
        sub="Check for new versions, upgrade safely, and roll back from a snapshot."
        actions={<><HelpGuideLink guideId="updates" />{
          <Button variant="secondary" onClick={() => void load()} disabled={loading || running}>
            Refresh
          </Button>
        }</>}
      />

      {directMode && (
        <div className="mb-6 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100" role="alert">
          <p className="font-medium">The main app is not responding — you can still roll back from here.</p>
          <p className="mt-1">
            The backend API is unreachable, so this page is talking to the upgrader directly. Upgrades and snapshots are unavailable until the
            app is back; rollback below still works.
          </p>
          {directError && <p className="mt-1">Upgrader status could not be read either: {directError}</p>}
        </div>
      )}

      {loading ? (
        <div>
          <Skeleton className="h-40" />
          <Skeleton className="mt-4 h-64" />
        </div>
      ) : error && !directMode ? (
        <ErrorBox message={error} onRetry={() => void load()} />
      ) : (
        <>
          {/* Current version */}
          <Card className="mb-6">
            <CardHeader
              title="Current version"
              sub={version ? 'What is running on this server right now.' : 'The backend has not reported a version yet — the upgrades API may not be deployed.'}
              actions={
                !directMode && (
                  <>
                    <Button variant="secondary" onClick={() => void handleCheck()} disabled={checking || running}>
                      {checking ? 'Checking…' : 'Check for updates'}
                    </Button>
                    <Button
                      onClick={() => setConfirmUpgrade(true)}
                      disabled={!!upgradeBlockedReason}
                      title={upgradeBlockedReason || undefined}
                    >
                      Upgrade
                    </Button>
                  </>
                )
              }
            />
            <div className="grid gap-4 px-5 py-4 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Version</p>
                <p className="mt-1 text-lg font-semibold" title={alembic ? `Alembic revision ${alembic}` : 'Alembic revision unknown'}>
                  {currentVersion}
                  {alembic && <span className="ml-2 text-xs font-normal text-slate-500">Alembic {alembic}</span>}
                </p>
                <p className="text-xs text-slate-500 dark:text-slate-400">Hover the version to see the database revision.</p>
              </div>
              <div>
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Deployed</p>
                <p className="mt-1 text-sm">{version?.deployed_at ?? version?.deployed_date ? formatDateTime(version.deployed_at ?? version.deployed_date) : '—'}</p>
              </div>
              <div>
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Image digest</p>
                <p className="mt-1 font-mono text-sm" title={version?.image_digest ?? version?.digest ?? undefined}>
                  {shortDigest(version?.image_digest ?? version?.digest)}
                </p>
              </div>
              <div>
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Free disk</p>
                <p className="mt-1 text-sm">
                  {diskKnown ? `${formatBytes(diskFreeBytes)} free` : 'Unknown — the backend did not report disk space.'}
                </p>
                {diskLow && (
                  <p className="mt-1 text-xs font-medium text-red-600 dark:text-red-400">
                    Less than 1 GB free — upgrading is disabled until disk space is freed.
                  </p>
                )}
              </div>
            </div>
            {check && (
              <div className="border-t border-slate-200 px-5 py-4 dark:border-slate-800">
                {updateAvailable && latestVersion ? (
                  <div>
                    <p className="text-sm">
                      <span className="font-medium">Update available: {latestVersion}</span>
                      <span className="text-slate-500 dark:text-slate-400"> (currently {currentVersion})</span>
                    </p>
                    {check.release_notes ?? check.notes ? (
                      <div className="mt-2 whitespace-pre-wrap text-sm text-slate-600 dark:text-slate-300">{check.release_notes ?? check.notes}</div>
                    ) : (
                      <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">No release notes were provided for this update.</p>
                    )}
                  </div>
                ) : (
                  <p className="text-sm">
                    <span className="font-medium">You&apos;re up to date</span>
                    <span className="text-slate-500 dark:text-slate-400"> — {currentVersion} is the latest version.</span>
                  </p>
                )}
              </div>
            )}
            {!directMode && upgradeBlockedReason && updateAvailable && (
              <p className="border-t border-slate-200 px-5 py-3 text-sm text-slate-500 dark:border-slate-800 dark:text-slate-400">{upgradeBlockedReason}</p>
            )}
          </Card>

          {/* Data & engine updates — nightly updater (reworked 1.8.0) */}
          <Card className="mb-6">
            <CardHeader
              title="Data & engine updates"
              sub={
                vuln?.schedule
                  ? `Nightly refresh at ${vuln.schedule} — every source below shows when it was last updated, what version or count it holds, and whether it is current. “Update now” runs the same nightly refresh (Nuclei, Metasploit, CVE cache, CISA KEV, patch advisories) and never interrupts a running scan. Service scripts, ZAP and the OUI list change only with an image rebuild or redeploy.`
                  : 'Every data source and engine, with when it was last updated and whether it is current. The backend has not reported updater status yet.'
              }
              actions={
                !directMode && (
                  <>
                    <Button onClick={() => void handleVulnUpdate()} disabled={vulnUpdating || running}>
                      {vulnUpdating ? 'Starting…' : vuln?.running ? 'Update running…' : 'Update now'}
                    </Button>
                    {isAdmin && (
                      <Button variant="secondary" onClick={() => void handleMsfCheck()} disabled={msfChecking || vulnUpdating || running}>
                        {msfChecking ? 'Checking…' : 'Check for Metasploit update'}
                      </Button>
                    )}
                  </>
                )
              }
            />
            {((vuln?.sources && vuln.sources.length > 0) || extraRows.length > 0) ? (
              <div className="overflow-x-auto px-5 py-4">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs uppercase tracking-wide text-slate-500 dark:text-slate-400">
                      <th className="py-2 pr-4 font-medium">Source</th>
                      <th className="py-2 pr-4 font-medium">Last updated</th>
                      <th className="py-2 pr-4 font-medium">Version / count</th>
                      <th className="py-2 pr-4 font-medium">Status</th>
                      <th className="py-2 font-medium">What this means</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(vuln?.sources ?? []).map((s) => (
                      <tr key={s.key ?? s.label ?? 'source'} className="border-t border-slate-200 align-top dark:border-slate-800">
                        <td className="py-3 pr-4 font-medium">{s.label ?? s.key ?? '—'}</td>
                        <td className="whitespace-nowrap py-3 pr-4">{s.last_updated ? formatDateTime(s.last_updated) : '—'}</td>
                        <td className="py-3 pr-4">{s.detail ?? '—'}</td>
                        <td className="whitespace-nowrap py-3 pr-4">
                          <Badge color={sourceBadgeColor(s.status)}>{sourceStatusLabel(s.status)}</Badge>
                        </td>
                        <td className="py-3 text-slate-500 dark:text-slate-400">
                          {s.note ?? ''}
                          {s.error ? <span className="block text-red-700 dark:text-red-300">{s.error}</span> : null}
                        </td>
                      </tr>
                    ))}
                    {/* 1.28.0: patch advisories + SSH collector rows
                        (from the status payload / latest SSH run —
                        see patchAdvisoryRow / sshCollectorRow). */}
                    {extraRows.map((s) => (
                      <tr key={s.key ?? s.label ?? 'extra'} className="border-t border-slate-200 align-top dark:border-slate-800">
                        <td className="py-3 pr-4 font-medium">{s.label ?? s.key ?? '—'}</td>
                        <td className="whitespace-nowrap py-3 pr-4">{s.last_updated ? formatDateTime(s.last_updated) : '—'}</td>
                        <td className="py-3 pr-4">{s.detail ?? '—'}</td>
                        <td className="whitespace-nowrap py-3 pr-4">
                          <Badge color={sourceBadgeColor(s.status)}>{sourceStatusLabel(s.status)}</Badge>
                        </td>
                        <td className="py-3 text-slate-500 dark:text-slate-400">
                          {s.note ?? ''}
                          {s.error ? <span className="block text-red-700 dark:text-red-300">{s.error}</span> : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="px-5 py-4 text-sm text-slate-500 dark:text-slate-400">
                No source data yet — the backend has not reported updater status.
              </p>
            )}
            <div className="border-t border-slate-200 px-5 py-4 dark:border-slate-800">
              <p className="text-sm">
                {vuln?.last_run ? (
                  <>
                    <span className="font-medium">Last run: {vuln.last_run.status ?? 'unknown'}</span>
                    {vuln.last_run.finished_at && <span className="text-slate-500 dark:text-slate-400"> — {formatDateTime(vuln.last_run.finished_at)}</span>}
                    {vuln.last_run.trigger && <span className="text-slate-500 dark:text-slate-400"> ({vuln.last_run.trigger}{vuln.last_run.triggered_by ? ` by ${vuln.last_run.triggered_by}` : ''})</span>}
                    {vuln.last_run.error && <span className="text-slate-500 dark:text-slate-400"> — {vuln.last_run.error}</span>}
                  </>
                ) : (
                  <span className="text-slate-500 dark:text-slate-400">No update run has been recorded yet — the first nightly run is at {vuln?.schedule ?? '03:00'}, or press “Update now”.</span>
                )}
              </p>
              {vuln?.notes && vuln.notes.length > 0 && (
                <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-500 dark:text-slate-400">
                  {vuln.notes.map((n) => (
                    <li key={n}>{n}</li>
                  ))}
                </ul>
              )}
              <div className="mt-4 flex flex-wrap items-end gap-2">
                <label className="text-sm">
                  <span className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
                    NVD API key {vuln?.nvd_api_key_configured ? '(one is saved)' : '(optional — higher NVD rate limit)'}
                  </span>
                  <input
                    type="password"
                    className="w-72 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
                    placeholder="Paste an NVD API key to save it"
                    value={nvdKey}
                    onChange={(e) => setNvdKey(e.target.value)}
                    autoComplete="off"
                  />
                </label>
                <Button variant="secondary" onClick={() => void handleSaveNvdKey()} disabled={!nvdKey.trim() || nvdSaving}>
                  {nvdSaving ? 'Saving…' : 'Save NVD key'}
                </Button>
              </div>
              {/* 1.23.0: check one address against the local
                  threat-feed cache — no call to any feed provider,
                  the cache is the only source. */}
              <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-800">
                <h3 className="text-sm font-medium">Check an address</h3>
                <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                  Is this IP address or domain already listed as known bad by the threat feeds? Checked against the
                  local feed cache only — nothing is sent to a feed provider.
                </p>
                <div className="mt-3 flex flex-wrap items-end gap-2">
                  <label className="text-sm">
                    <span className="mb-1 block text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
                      IP address or domain
                    </span>
                    <input
                      type="text"
                      className="w-72 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
                      placeholder="e.g. 203.0.113.45 or evil.example.com"
                      value={lookupValue}
                      onChange={(e) => setLookupValue(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault()
                          void handleLookup()
                        }
                      }}
                      autoComplete="off"
                      spellCheck={false}
                    />
                  </label>
                  <Button variant="secondary" onClick={() => void handleLookup()} disabled={!lookupValue.trim() || lookupBusy}>
                    {lookupBusy ? 'Checking…' : 'Check'}
                  </Button>
                </div>
                {lookupError && (
                  <p className="mt-3 text-sm text-red-600 dark:text-red-400" role="alert">
                    {lookupError}
                  </p>
                )}
                {lookupResult && !lookupResult.found && (
                  <p className="mt-3 text-sm" role="status">
                    {lookupResult.note ? (
                      lookupResult.note
                    ) : (
                      <>
                        <span className="font-medium">{lookupValue.trim()}</span> is not listed as known bad by any
                        enabled feed.
                      </>
                    )}
                  </p>
                )}
                {lookupResult && lookupResult.found && (lookupResult.matches?.length ?? 0) > 0 && (
                  <ul className="mt-3 space-y-3">
                    {lookupResult.matches?.map((m, i) => (
                      <li key={`${m.value ?? i}`} className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 dark:border-red-900 dark:bg-red-950/40">
                        <p className="flex flex-wrap items-center gap-2 text-sm">
                          <span className="font-mono font-medium">{m.value}</span>
                          {m.type && <Badge color="slate">{m.type}</Badge>}
                          {m.severity && <SeverityBadge severity={m.severity.toLowerCase() as 'critical' | 'high' | 'medium' | 'low' | 'info'} />}
                        </p>
                        <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
                          Listed as known bad by {(m.feeds ?? []).join(', ') || 'a threat feed'}
                          {m.first_seen ? ` — first seen ${formatDateTime(m.first_seen)}` : ''}.
                        </p>
                        {(m.context?.family || m.context?.campaign || m.context?.event_info) && (
                          <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">
                            {[
                              m.context?.family ? `Malware family: ${m.context.family}` : '',
                              m.context?.campaign ? `Campaign: ${m.context.campaign}` : '',
                              m.context?.event_info ? `Listed as: ${m.context.event_info}` : '',
                            ]
                              .filter(Boolean)
                              .join(' · ')}
                          </p>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          </Card>

          {/* Location data (DB-IP Lite) — Topology world map */}
          <Card className="mb-6">
            <CardHeader
              title="Location data (DB-IP Lite)"
              sub="The country, city and network database behind the Topology world map. It is free — no account and no licence key — and the server downloads the new edition itself each month. Download or update it here at any time."
              actions={
                !directMode && (
                  <Button
                    onClick={() => void handleGeoRefresh()}
                    disabled={geoBusy || geo?.state === 'downloading'}
                  >
                    {geoBusy
                      ? 'Starting…'
                      : geo?.state === 'downloading'
                        ? 'Downloading…'
                        : geo?.state === 'ready'
                          ? 'Update location data'
                          : 'Download location data'}
                  </Button>
                )
              }
            />
            <div className="px-5 py-4">
              {geo ? (
                <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Status</p>
                    <p className="mt-1">
                      <Badge
                        color={
                          geo.state === 'ready'
                            ? 'green'
                            : geo.state === 'failed'
                              ? 'red'
                              : geo.state === 'downloading'
                                ? 'amber'
                                : 'slate'
                        }
                      >
                        {geo.state === 'ready'
                          ? 'Ready'
                          : geo.state === 'failed'
                            ? 'Download failed'
                            : geo.state === 'downloading'
                              ? 'Downloading'
                              : 'Not downloaded yet'}
                      </Badge>
                    </p>
                  </div>
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Edition</p>
                    <p className="mt-1 text-sm">{geo.edition_label || geo.edition || '—'}</p>
                  </div>
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Downloaded</p>
                    <p className="mt-1 text-sm">{geo.downloaded_at ? formatDateTime(geo.downloaded_at) : '—'}</p>
                  </div>
                  <div>
                    <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">Databases on server</p>
                    <p className="mt-1 text-sm">
                      {(
                        [
                          ['City', geo.files?.city],
                          ['Country', geo.files?.country],
                          ['Network (ASN)', geo.files?.asn],
                        ] as [string, boolean | string | null | undefined][]
                      )
                        .map(([label, present]) =>
                          typeof present === 'string' ? `${label}: ${present}` : `${label}: ${present ? 'yes' : 'no'}`,
                        )
                        .join(' · ')}
                    </p>
                  </div>
                </div>
              ) : (
                <p className="text-sm text-slate-500 dark:text-slate-400">
                  {geoError
                    ? `Location data status could not be read: ${geoError}`
                    : 'The backend has not reported location data status yet.'}
                </p>
              )}
              {geo?.last_attempt_at && (
                <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
                  Last download attempt: {formatDateTime(geo.last_attempt_at)}
                </p>
              )}
              {geo?.last_error && (
                <p className="mt-2 text-sm text-red-700 dark:text-red-300" role="alert">
                  Last error: {geo.last_error}
                </p>
              )}
              {geoActionError && (
                <p className="mt-2 text-sm text-red-700 dark:text-red-300" role="alert">
                  {geoActionError}
                </p>
              )}
              <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                <a href="https://db-ip.com" className="font-medium text-teal-700 hover:underline dark:text-teal-300">
                  IP Geolocation by DB-IP
                </a>{' '}
                — city locations are approximate and may be off.
              </p>
            </div>
          </Card>

          {/* Upgrade progress / outcome */}
          {(running || succeeded || failed) && !directMode && (
            <Card className="mb-6">
              <CardHeader
                title={running ? 'Upgrade in progress' : succeeded ? 'Upgrade finished' : 'Upgrade failed'}
                sub={
                  succeeded
                    ? `Upgraded to ${status?.to_version ?? status?.target_version ?? 'the new version'} — all health checks passed`
                    : failed
                      ? 'The upgrade did not complete. See the error and the automatic-rollback result below.'
                      : 'Live progress — this updates every 2 seconds.'
                }
              />
              <div className="px-5 py-4">
                {status?.step ?? status?.current_step ? (
                  <p className="text-sm font-medium">{plainStep(status.step ?? status.current_step)}</p>
                ) : null}
                {stepList(status).length > 0 && (
                  <ul className="mt-3 space-y-1">
                    {stepList(status).map((st, i) => (
                      <li key={i} className="flex items-center gap-2 text-sm">
                        <Badge color={st.state === 'done' || st.state === 'success' || st.state === 'completed' ? 'green' : st.state === 'failed' || st.state === 'error' ? 'red' : st.state === 'running' ? 'amber' : 'slate'}>
                          {st.state || 'pending'}
                        </Badge>
                        {st.label}
                      </li>
                    ))}
                  </ul>
                )}
                {logLines(status).length > 0 && (
                  <div ref={logRef} className="mt-4 max-h-64 overflow-y-auto rounded-lg bg-slate-950 p-4 font-mono text-xs text-slate-200">
                    {logLines(status).map((line, i) => (
                      <p key={i} className="whitespace-pre-wrap break-words">{line}</p>
                    ))}
                  </div>
                )}
                {failed && (
                  <div className="mt-4 space-y-2 text-sm">
                    <p className="text-red-700 dark:text-red-300">
                      <span className="font-medium">Error: </span>
                      {status?.error ?? status?.message ?? 'The upgrade failed for an unknown reason.'}
                    </p>
                    <p>
                      <span className="font-medium">Automatic rollback: </span>
                      {rollbackResult
                        ? status?.rolled_back_to
                          ? `Rolled back to ${status.rolled_back_to}`
                          : rollbackResult
                        : 'No rollback result was reported — check the app is still responding, or roll back from a snapshot below.'}
                      {status?.rollback_error && <span className="text-red-700 dark:text-red-300"> ({status.rollback_error})</span>}
                    </p>
                  </div>
                )}
              </div>
            </Card>
          )}

          {/* Direct-upgrader rollback (backend down) */}
          {directMode && (
            <Card className="mb-6">
              <CardHeader title="Roll back (direct upgrader)" sub="The main app is down — this rolls back through the upgrader service itself." />
              <div className="px-5 py-4">
                {directStatus ? (
                  <div className="space-y-2 text-sm">
                    <p>
                      Upgrader status: <span className="font-medium">{directStatus.status ?? directStatus.message ?? 'unknown'}</span>
                    </p>
                    {(directStatus.version ?? directStatus.current_version) && (
                      <p>
                        Current version: <span className="font-medium">{directStatus.version ?? directStatus.current_version}</span>
                      </p>
                    )}
                    {directStatus.snapshots && directStatus.snapshots.length > 0 && (
                      <p>{directStatus.snapshots.length} snapshot(s) available on the upgrader.</p>
                    )}
                  </div>
                ) : (
                  <p className="text-sm text-slate-500 dark:text-slate-400">
                    {directError ? 'The upgrader did not answer either — see the message above.' : 'Reading the upgrader status…'}
                  </p>
                )}
                <Button
                  variant="danger"
                  className="mt-4"
                  onClick={() => setConfirmDirectRollback(true)}
                  disabled={rollingBackId !== null || !directStatus}
                  title={!directStatus ? 'The upgrader is not responding yet.' : undefined}
                >
                  {rollingBackId === 'direct' ? 'Rolling back…' : 'Roll back to the last snapshot'}
                </Button>
              </div>
            </Card>
          )}

          {!directMode && (
            <>
              {/* Snapshots */}
              <Card className="mb-6">
                <CardHeader
                  title="Snapshots"
                  sub="A snapshot is taken before every upgrade. Rolling back restores the app and data to that point."
                  actions={
                    <Button variant="secondary" onClick={() => void handleTakeSnapshot()} disabled={takingSnapshot || running}>
                      {takingSnapshot ? 'Taking snapshot…' : 'Take a snapshot now'}
                    </Button>
                  }
                />
                {snapshots.length === 0 ? (
                  <EmptyState
                    title="No snapshots yet"
                    sub="No snapshots have been taken. One is taken automatically before every upgrade, or take one now."
                  />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800 dark:text-slate-400">
                          <th className="px-5 py-3">Date</th>
                          <th className="px-5 py-3">Version</th>
                          <th className="px-5 py-3">Size</th>
                          <th className="px-5 py-3">Verified</th>
                          <th className="px-5 py-3">Created by</th>
                          <th className="px-5 py-3 text-right">Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {snapshots.map((snap) => (
                          <tr key={snap.id} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                            <td className="px-5 py-3">{snap.created_at ? formatDateTime(snap.created_at) : '—'}</td>
                            <td className="px-5 py-3 font-medium">{snap.version ?? '—'}</td>
                            <td className="px-5 py-3">{formatBytes(snap.size_bytes ?? snap.size)}</td>
                            <td className="px-5 py-3">
                              {snap.verified ? <Badge color="green">Verified</Badge> : <Badge color="amber">Unverified</Badge>}
                            </td>
                            <td className="px-5 py-3">{snap.created_by ?? snap.created_by_username ?? '—'}</td>
                            <td className="px-5 py-3 text-right">
                              <div className="flex justify-end gap-2">
                                <Button
                                  variant="secondary"
                                  disabled
                                  title="Snapshot verification needs a verify endpoint from the backend workstream — the button is disabled until then."
                                >
                                  Verify
                                </Button>
                                <Button
                                  variant="danger"
                                  onClick={() => setRollbackTarget(snap)}
                                  disabled={running || rollingBackId !== null}
                                >
                                  {rollingBackId === snap.id ? 'Rolling back…' : 'Roll back to this snapshot'}
                                </Button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                    <p className="px-5 py-3 text-xs text-slate-500 dark:text-slate-400">
                      Snapshot verification is not wired up yet — the upgrades API has no verify endpoint, so Verify is disabled rather than
                      pretending to check anything.
                    </p>
                  </div>
                )}
              </Card>

              {/* Upgrade history */}
              <Card>
                <CardHeader title="Upgrade history" sub="Past upgrades and rollbacks." />
                {history.length === 0 ? (
                  <EmptyState title="No upgrades yet" sub="No upgrades or rollbacks have been recorded." />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800 dark:text-slate-400">
                          <th className="px-5 py-3">When</th>
                          <th className="px-5 py-3">Who</th>
                          <th className="px-5 py-3">From → To</th>
                          <th className="px-5 py-3">Result</th>
                          <th className="px-5 py-3">Duration</th>
                        </tr>
                      </thead>
                      <tbody>
                        {history.map((h, i) => {
                          const result = (h.result ?? h.status ?? '').toLowerCase()
                          const color = ['success', 'succeeded', 'completed', 'ok'].includes(result)
                            ? 'green'
                            : ['failed', 'error', 'rolled back', 'rollback'].includes(result)
                              ? 'red'
                              : 'slate'
                          return (
                            <tr key={h.id ?? i} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                              <td className="px-5 py-3">{h.created_at ?? h.started_at ? formatDateTime(h.created_at ?? h.started_at) : '—'}</td>
                              <td className="px-5 py-3">{h.user ?? h.created_by ?? h.username ?? '—'}</td>
                              <td className="px-5 py-3">
                                {h.from_version ?? '—'} → {h.to_version ?? '—'}
                              </td>
                              <td className="px-5 py-3">
                                <Badge color={color}>{h.result ?? h.status ?? '—'}</Badge>
                              </td>
                              <td className="px-5 py-3">{formatDuration(h.duration_seconds ?? h.duration)}</td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
            </>
          )}
        </>
      )}

      <ConfirmDialog
        open={confirmUpgrade}
        onClose={() => setConfirmUpgrade(false)}
        onConfirm={() => void handleUpgrade()}
        title={`Upgrade from ${currentVersion} to ${latestVersion ?? 'the latest version'}?`}
        message={`A snapshot will be taken first. If the health checks fail after the upgrade, the app will roll back automatically to ${currentVersion}. The app will be briefly unavailable while services restart.`}
        confirmLabel="Upgrade"
      />
      <ConfirmDialog
        open={rollbackTarget !== null}
        onClose={() => setRollbackTarget(null)}
        onConfirm={() => rollbackTarget && void handleRollback(rollbackTarget)}
        title={`Roll back to ${rollbackTarget?.version ?? 'this snapshot'}?`}
        message={`The app and its data will go back to how they were when this snapshot was taken${rollbackTarget?.created_at ? ` (${formatDateTime(rollbackTarget.created_at)})` : ''}. Any data created after the snapshot will be lost.`}
        confirmLabel="Roll back"
      />
      <ConfirmDialog
        open={confirmDirectRollback}
        onClose={() => setConfirmDirectRollback(false)}
        onConfirm={() => void handleDirectRollback()}
        title="Roll back to the last snapshot?"
        message="The main app is not responding, so this rolls back through the upgrader directly. Any data created after the last snapshot will be lost."
        confirmLabel="Roll back"
      />
    </div>
  )
}

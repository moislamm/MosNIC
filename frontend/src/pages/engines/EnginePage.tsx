/**
 * Generic engine page (MosNIC 1.10.0): one component drives all nine
 * engine pages (theHarvester, masscan, Amass, WhatWeb, Nikto,
 * Gobuster, ffuf, SNMP, ZMap) from an EngineConfig (see
 * ./engineConfigs.ts). Thin wrappers in this folder pass their config.
 *
 * Table-engines (harvester/amass/whatweb/nikto/gobuster/ffuf/snmp)
 * run on their own run+results tables; masscan/zmap reuse the scans
 * table (rows are Scan). Both kinds get the same layout: run form,
 * live progress (5 s poll while a run is pending/running), history,
 * detail with Results + Graph tabs, CSV/JSON export, import of the
 * tool's own output file, and the handoffs (one-click Nmap scan,
 * add-to-inventory, wordlists where the engine has them).
 *
 * Graph tab reuses ForceGraph (pan/zoom/drag/click-through, honest
 * edges only, 200-node cap with a banner when truncated). Clicking a
 * graph node filters the Results table to that value (graph↔table
 * sync) — the filter is sent to the backend as the search query, so
 * it works across pages. Results are server-side paginated, 50 per
 * page, via X-Total-Count (the Inventory pattern). Masscan/ZMap show
 * a packets/time estimate on the run form and while running.
 *
 * Nothing here invents results: every row comes from the backend,
 * and a disabled engine (Settings toggle off) shows the "enable it
 * in Settings" notice instead of an empty list.
 */
import { useCallback, useEffect, useMemo, useRef, useState, type ComponentType } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import {
  api,
  asArray,
  buildQuery,
  addEngineToInventory,
  archiveEngineRun,
  archiveScanEngineRun,
  bulkDeleteEngineRuns,
  bulkDeleteScanEngineRuns,
  cancelEngineRun,
  cancelScanEngineRun,
  createEngineRun,
  createScanEngineRun,
  deleteEngineRun,
  deleteScanEngineRun,
  downloadWordlist,
  exportEngineRun,
  exportScanEngineRun,
  getEngineGraph,
  getEngineRun,
  getScanEngineRun,
  getScanEngineTopology,
  handoffScanEngine,
  importEngineFile,
  importScanEngineFile,
  listEngineCredentials,
  listEngineResults,
  listEngineRuns,
  listScanEngineRuns,
  listWordlists,
  resolveSubfinderWithMassdns,
  restartScanEngineRun,
  restoreEngineRun,
  restoreScanEngineRun,
  saveBlob,
  scanEngineHost,
  uploadWordlist,
  validateScanEngineTargets,
  getErrorMessage,
  type EngineCredential,
  type WordlistInfo,
} from '../../api/client'
import { BULK_MAX, skippedCount } from '../../api/bulk'
import { ConfirmDialog } from '../../components/ConfirmDialog'
import DateRangePicker from '../../components/DateRangePicker'
import { LifecycleBar } from '../../components/LifecycleBar'
import { TargetListInput, type RunListReport } from '../../components/TargetListInput'
import type { AppUser, Device, EngineGraph, EngineResult, EngineRun, Scan, ValidateTargetsResponse } from '../../api/types'
import { usePermissions } from '../../context/AuthContext'
import ForceGraph, { type ForceGraphHandle, type GraphEdge, type GraphNode } from '../../components/ForceGraph'
import { IntelButton, type IntelKind } from '../../components/IntelLookup'
import { PageHeader } from '../../components/Layout'
import { HelpGuideLink } from '../../components/HelpGuide'
import { usePoll } from '../../components/usePoll'
import { Badge, Button, Card, CardHeader, CollapseToggle, EmptyState, ErrorBox, Pagination, Skeleton, formatDateTime, formatDuration, statusColor, useToast } from '../../components/ui'
import { useCollapsedCards } from '../../components/collapsibleCards'
import { PermissionNote } from '../../components/Access'
import { countHosts, estimateScan, formatApproxDuration, formatScanEstimate, timeoutClause } from './scanEstimate'

/** SNMP MIB groups (Deep Discovery 1.27.0, brief §2.1). Each is a
 *  selectable group in the run form, all on by default. */
export const SNMP_MIB_GROUPS: { key: string; label: string; desc: string }[] = [
  { key: 'system_entity', label: 'System + ENTITY', desc: 'Model, vendor, serial, firmware, uptime, hardware inventory.' },
  { key: 'interfaces', label: 'Interfaces', desc: 'Name, MAC, IP, speed, duplex, MTU, status, errors, octets.' },
  { key: 'ip_tcp_udp', label: 'IP + TCP/UDP', desc: 'Addresses, routing table, listening sockets.' },
  { key: 'arp', label: 'ARP', desc: 'IP↔MAC bindings — the reliable ARP path.' },
  { key: 'bridge_fdb', label: 'Bridge / FDB', desc: 'MAC→port forwarding database (L2 topology input).' },
  { key: 'vlan_qbridge', label: 'VLAN / Q-BRIDGE', desc: 'VLAN membership per port, per-VLAN FDB.' },
  { key: 'stp', label: 'STP / RSTP', desc: 'Root bridge, root port, blocked ports, port states.' },
  { key: 'lacp', label: 'LACP', desc: 'Port-channel members and state.' },
  { key: 'poe', label: 'PoE', desc: 'Per-port PoE status and power draw.' },
  { key: 'lldp_cdp', label: 'LLDP / CDP', desc: 'Neighbours (feeds the Neighbours capability).' },
  { key: 'ospf_bgp', label: 'OSPF / BGP', desc: 'Neighbours, routes, AS state.' },
  { key: 'host_resources', label: 'HOST-RESOURCES', desc: 'CPU, memory, disks, running software.' },
  { key: 'wireless', label: 'Wireless', desc: 'APs, SSIDs, clients — best-effort, where the controller exposes them.' },
]

export interface EngineField {
  key: string
  label: string
  kind: 'text' | 'number' | 'select' | 'checkbox' | 'textarea' | 'sources' | 'credential_set'
  placeholder?: string
  help?: string
  defaultValue?: string | number | boolean | string[]
  options?: { value: string; label: string }[]
  rows?: number
  /** 1.28.1: for a credential_set field, only offer vault rows of
   *  these kinds (e.g. firewall_api for the firewall run form).
   *  Unset = every vault row, as before. */
  credentialKinds?: string[]
  /** 1.31.0: credential kinds depend on another field's value
   *  (firewall vendor picker -> that vendor's credential kind). */
  credentialKindsByField?: { field: string; map: Record<string, string[]> }
}

export interface EngineConfig {
  slug: string
  title: string
  subtitle: string
  description: string
  /** Pinned version / install note, shown under the title. */
  versionNote: string
  isScanEngine: boolean
  targetLabel: string
  targetPlaceholder: string
  targetHelp: string
  fields: EngineField[]
  /** Plain-language notes (information only — never a limit). */
  notes: string[]
  importHelp: string
  importAccept: string
  handoffs: 'osint' | 'scan' | 'none'
  wordlists: boolean
  /** Kind filter options for the results table (table engines). */
  resultKinds: string[]
  defaultPorts?: string
  defaultRate?: string
  showBanners?: boolean
  /** 1.32.0 NetExec: a dedicated plain-language run form replaces
   *  the generic field form; history / detail / graph / export /
   *  import below stay the generic EnginePage surface. */
  runFormComponent?: ComponentType<{ canRun: boolean; onCreated: (run: EngineRun) => void }>
  /** 1.33.0 BloodHound: a dedicated answers view rendered above the
   *  generic results table (path steps / question answers in plain
   *  words). Search, pagination, graph and export stay generic. */
  resultsComponent?: ComponentType<{
    results: EngineResult[]
    /** 1.34.0 Traceroute: the selected run (options carry the
     *  normalised destination/source/summary) and the history list
     *  (for its compare picker). Older results views ignore both. */
    run?: EngineRun | null
    runs?: EngineRun[]
    /** Visual traceroute: page card search + collapse/expand-all
     *  signal, so the results cards follow the page controls. */
    cardSearch?: string
    collapseSignal?: { value: boolean; n: number } | null
  }>
  /** Visual traceroute: run-history filter form rendered in its own
   *  card; values are sent to the runs list as query params. */
  runFiltersComponent?: ComponentType<{
    value: Record<string, string>
    onChange: (v: Record<string, string>) => void
  }>
  /** Visual traceroute: page cards collapse/expand (persisted),
   *  expand/collapse all, and a page search that filters/highlights
   *  cards without unmounting them (form/filter state preserved). */
  collapsibleCards?: boolean
  /** 1.34.0 Traceroute: the custom results view IS the results
   *  table (hop cards + detail table), so the generic Kind/Value
   *  table, its search/kind filter and pagination are hidden. */
  resultsReplaceGeneric?: boolean
  /** 1.34.0 Traceroute: no graph tab — hops are observed path
   *  evidence, not topology links. */
  hideGraphTab?: boolean
  /** Results page size override (Traceroute loads a whole path). */
  resultsPageSize?: number
}

type AnyRun = EngineRun | Scan

function runId(r: AnyRun): string {
  return String(r.id)
}

function runTarget(r: AnyRun): string {
  if ('target' in r) return r.target
  return Array.isArray(r.targets) ? r.targets.join(', ') : String(r.targets ?? '')
}

function runStatus(r: AnyRun): string {
  return String(r.status || '')
}

/** WHOIS / DNS hook (1.17.9): the button for a generic results row.
 *  host/ip/a/aaaa rows carry an IP or hostname; url rows carry a URL
 *  whose hostname is looked up. Any other kind gets no button. */
function intelButtonForResult(r: { kind: string; value: string }) {
  let target: string | null = null
  let kind: IntelKind = 'ip'
  if (r.kind === 'host' || r.kind === 'ip' || r.kind === 'a' || r.kind === 'aaaa') {
    target = r.value
    kind = /^\d+\.\d+\.\d+\.\d+$/.test(r.value) || r.value.includes(':') ? 'ip' : 'domain'
  } else if (r.kind === 'url') {
    try {
      target = new URL(r.value).hostname
      kind = 'domain'
    } catch {
      target = null
    }
  }
  if (!target) return null
  return <IntelButton target={target} kind={kind} />
}

function isActiveStatus(s: string): boolean {
  return s === 'pending' || s === 'running'
}

function extraText(extra: Record<string, unknown> | null | undefined): string {
  if (!extra) return ''
  return Object.entries(extra)
    .filter(([, v]) => v !== null && v !== undefined && v !== '')
    .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
    .join(' · ')
}

/** Resolved IPs for a host result (theHarvester/Amass store them in
 *  extra.ips; the handoff endpoint reads the same field). */
function resolvedIps(r: EngineResult): string[] {
  const ips = r.extra?.ips
  return Array.isArray(ips) ? ips.filter((x): x is string => typeof x === 'string' && x !== '') : []
}

/** Host a bare IP result resolves from (extra.resolves_host), if any. */
function resolvesHost(r: EngineResult): string | null {
  const h = r.extra?.resolves_host
  return typeof h === 'string' && h !== '' ? h : null
}

/** Rows whose value is a host: kind 'host' (a resolved FQDN/PQDN)
 *  or kind 'ip' (the host's address — the Inventory IP-link pattern
 *  obviously applies). Every other kind (email, url, …) is plain text. */
function isHostResult(r: EngineResult): boolean {
  return r.kind === 'host' || r.kind === 'ip'
}

/** Results page size — the backend list endpoint's default (50). */
const RESULTS_PAGE_SIZE = 50

const ENGINE_CARD_DEFAULTS = { runForm: false, filters: false, runs: false, results: false }

const ENGINE_CARD_SEARCH: Record<string, string> = {
  runForm: 'new run destination probe protocol start import form',
  filters: 'filters date time destination ip subnet protocol status reached asn isp country city keyword loss latency hop owner archived',
  runs: 'runs history owner archived delete bulk destination status started',
  results: 'results map geo path hop details table interpretation compare whois asn isp latency loss jitter destination reached',
}

export default function EnginePage({ config }: { config: EngineConfig }) {
  const { slug } = config
  const resultsPageSize = config.resultsPageSize ?? RESULTS_PAGE_SIZE
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const { hasPermission, roleName } = usePermissions()
  const { push } = useToast()
  const canRun = hasPermission(`${slug}.run`)
  const canCancel = hasPermission(`${slug}.cancel`)
  const canImport = hasPermission(`${slug}.import`)
  const canExport = hasPermission(`${slug}.export`)
  const canArchive = hasPermission(`${slug}.archive`)
  const canDelete = hasPermission(`${slug}.delete`)
  // Bulk delete is superadmin-only (Round 2, workstream A1) — a
  // senior holds {slug}.delete for per-run deletes but may not
  // bulk-delete.
  const isSuperadmin = roleName === 'superadmin'

  const [target, setTarget] = useState('')
  const [fieldValues, setFieldValues] = useState<Record<string, string | number | boolean | string[]>>(() => {
    const init: Record<string, string | number | boolean | string[]> = {}
    for (const f of config.fields) {
      if (f.defaultValue !== undefined) init[f.key] = f.defaultValue
    }
    return init
  })
  // Scan-engine form extras.
  const [ports, setPorts] = useState(config.defaultPorts ?? '')
  const [rate, setRate] = useState(config.defaultRate ?? '')
  const [banners, setBanners] = useState(false)
  const [exclude, setExclude] = useState('')
  // Effective wall-clock timeout for this scan engine, from
  // Settings (masscan_timeout_seconds / zmap_timeout_seconds):
  // null = not loaded yet (no clause shown), 0 = no time limit.
  // Loaded once per engine so the estimate can never promise a
  // duration the run cannot reach (1.10.1 item 7).
  const [engineTimeout, setEngineTimeout] = useState<number | null>(null)

  const [runs, setRuns] = useState<AnyRun[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [disabled, setDisabled] = useState(false)
  const [showArchived, setShowArchived] = useState(false)
  // 1.21.0 per-user visibility: superadmins can narrow the run list
  // to one owner ('' = all owners, 'mine' = my own runs).
  const [ownerFilter, setOwnerFilter] = useState('')
  // 1.22.0: date filter on created_at ("Runs started in this
  // range") — page state, not URL.
  const [dateFrom, setDateFrom] = useState<string | undefined>(undefined)
  const [dateTo, setDateTo] = useState<string | undefined>(undefined)
  const [ownerUsers, setOwnerUsers] = useState<AppUser[]>([])
  // Bulk delete selection (Inventory/Reports pattern): checkboxes on
  // the runs list, ids only — the list shows one page of 50, so the
  // selection can never reach the BULK_MAX (1,000) cap from here.
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [singleDeleting, setSingleDeleting] = useState(false)
  const [runFilters, setRunFilters] = useState<Record<string, string>>({})
  const [debouncedRunFilters, setDebouncedRunFilters] = useState<Record<string, string>>({})
  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedRunFilters(runFilters), 400)
    return () => window.clearTimeout(t)
  }, [runFilters])
  const [cardSearch, setCardSearch] = useState('')
  const [collapseSignal, setCollapseSignal] = useState<{ value: boolean; n: number } | null>(null)
  const { isCollapsed, setCardCollapsed, setAllCollapsed } = useCollapsedCards(
    `mosnic.${slug}Collapsed`, ENGINE_CARD_DEFAULTS)
  const [bulkBusy, setBulkBusy] = useState(false)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detail, setDetail] = useState<AnyRun | null>(null)
  const [results, setResults] = useState<EngineResult[]>([])
  // Server-side pagination (Inventory pattern): one page of 50 at a
  // time; the total comes from X-Total-Count via listEngineResults.
  const [resultsPage, setResultsPage] = useState(1)
  const [resultsTotal, setResultsTotal] = useState(0)
  const [graph, setGraph] = useState<EngineGraph | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)
  const [tab, setTab] = useState<'results' | 'graph' | 'mib'>('results')
  // 1.27.0 SNMP MIB groups (brief §2.1): each group is a selectable
  // walk in the run form — all on by default. Stored as the
  // `mib_groups` run option, so a run records exactly what it walked.
  const [mibGroups, setMibGroups] = useState<string[]>(SNMP_MIB_GROUPS.map((g) => g.key))
  const [search, setSearch] = useState('')
  // 1.35.3: the results search hits the backend per keystroke —
  // debounce the server query 300 ms (the input and the local
  // scan-port filter stay instant on `search`).
  const [debouncedSearch, setDebouncedSearch] = useState('')
  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedSearch(search), 300)
    return () => window.clearTimeout(t)
  }, [search])
  const [kindFilter, setKindFilter] = useState('')
  const [formError, setFormError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  // Resolve preview (1.10.1, scan engines only): the last
  // POST /{slug}-runs/validate answer for the CURRENT target text.
  // Cleared on every keystroke (a preview for edited text would be
  // a lie) and after a successful submit. Explicit Resolve button,
  // not live on typing — a preview is a server round-trip that can
  // hit crt.sh, so it runs only when the user asks for it.
  const [preview, setPreview] = useState<ValidateTargetsResponse | null>(null)
  const [previewBusy, setPreviewBusy] = useState(false)
  const [actionBusy, setActionBusy] = useState('')
  const [handoffMsg, setHandoffMsg] = useState('')
  const [wordlists, setWordlists] = useState<WordlistInfo[]>([])
  // Credentials (1.14.0 Prowler): the credential-set picker
  // loads the vault rows (names only — secrets are never returned).
  const [credentials, setCredentials] = useState<EngineCredential[]>([])
  const hasCredentialField = config.fields.some((f) => f.kind === 'credential_set')
  useEffect(() => {
    if (!hasCredentialField) return
    let alive = true
    listEngineCredentials()
      .then((rows) => { if (alive) setCredentials(rows) })
      .catch(() => { if (alive) setCredentials([]) })
    return () => { alive = false }
  }, [hasCredentialField])
  const [selectedNode, setSelectedNode] = useState<string | null>(null)
  const [showLabels, setShowLabels] = useState(true)
  const fileRef = useRef<HTMLInputElement>(null)
  const wordlistRef = useRef<HTMLInputElement>(null)
  const svgRef = useRef<SVGSVGElement>(null)
  const graphRef = useRef<ForceGraphHandle>(null)

  const loadRuns = useCallback(async () => {
    try {
      const list = config.isScanEngine
        ? await listScanEngineRuns(slug, { archived: showArchived, limit: 50, owner: ownerFilter || undefined, from: dateFrom, to: dateTo })
        : await listEngineRuns(slug, { archived: showArchived, limit: 50, owner: ownerFilter || undefined, from: dateFrom, to: dateTo, extra: debouncedRunFilters })
      setRuns(list as AnyRun[])
      // Prune a bulk selection to rows still present (e.g. after a
      // bulk delete, or when the archived filter flips).
      setSelectedIds((prev) => {
        const live = new Set((list as AnyRun[]).map((r) => runId(r)))
        return new Set([...prev].filter((id) => live.has(id)))
      })
      setError('')
      setDisabled(false)
    } catch (e) {
      const msg = getErrorMessage(e)
      if (msg.includes('is disabled')) {
        setDisabled(true)
        setError('')
      } else {
        setError(msg)
      }
    } finally {
      setLoading(false)
    }
  }, [config.isScanEngine, slug, showArchived, ownerFilter, dateFrom, dateTo, debouncedRunFilters])

  // 1.21.0: the owner filter's user list (superadmins only).
  useEffect(() => {
    if (!isSuperadmin) return
    api.get('/users?limit=500').then((d) => setOwnerUsers(asArray<AppUser>(d))).catch(() => undefined)
  }, [isSuperadmin])

  useEffect(() => {
    setLoading(true)
    loadRuns()
  }, [loadRuns])

  // 1.28.0: deep-link to one run (?run=<id>) — the HostDetail
  // Patch status card links back to the run that collected a
  // version. Read once on mount; selecting the run loads its
  // detail through the normal path.
  const deepLinkRun = searchParams.get('run')
  useEffect(() => {
    if (deepLinkRun) setSelectedId(deepLinkRun)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Effective timeout for this scan engine (1.10.1 item 7): the
  // Settings value, so the estimate can warn when it would exceed
  // the timeout. A failed fetch leaves it null (no clause) rather
  // than inventing a limit; 0 / blank / unparseable means no limit.
  useEffect(() => {
    if (!config.isScanEngine) return
    let cancelled = false
    api
      .get<Record<string, string>>('/settings')
      .then((s) => {
        if (cancelled) return
        const raw = s[`${slug}_timeout_seconds`]
        const n = raw === undefined || raw === '' ? 0 : Number(raw)
        setEngineTimeout(Number.isFinite(n) && n > 0 ? Math.floor(n) : 0)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [config.isScanEngine, slug])

  // Results for a table-engine run: server-side paginated (one page
  // of 50), filtered by the kind dropdown, the search box and the
  // graph-node filter — all three are sent to the backend as query
  // params, so paging never loses the filter. The count comes from
  // X-Total-Count, the Inventory pattern.
  const loadResults = useCallback(
    async (quiet = false) => {
      if (config.isScanEngine || !selectedId) return
      try {
        const { rows, total } = await listEngineResults(slug, selectedId, {
          kind: kindFilter || undefined,
          search: debouncedSearch.trim() || undefined,
          skip: (resultsPage - 1) * resultsPageSize,
          limit: resultsPageSize,
        })
        setResults(rows)
        // Fallback when the backend omits X-Total-Count (Inventory
        // pattern): the count is then exact only up to this page.
        setResultsTotal(
          total ?? (resultsPage - 1) * resultsPageSize + rows.length + (rows.length === resultsPageSize ? 1 : 0),
        )
      } catch (e) {
        if (!quiet) setError(getErrorMessage(e))
      }
    },
    [config.isScanEngine, slug, selectedId, kindFilter, debouncedSearch, resultsPage, resultsPageSize],
  )

  const loadDetail = useCallback(
    async (id: string, quiet = false) => {
      if (!quiet) setDetailLoading(true)
      try {
        // 1.35.3: detail + graph are independent — fetch in
        // parallel. allSettled keeps the old failure shape: a
        // graph failure still shows the run detail, then errors.
        if (config.isScanEngine) {
          const [scanRes, topoRes] = await Promise.allSettled([
            getScanEngineRun(slug, id),
            getScanEngineTopology(slug, id),
          ])
          if (scanRes.status === 'rejected') throw scanRes.reason
          setDetail(scanRes.value)
          setResults([])
          setResultsTotal(0)
          if (topoRes.status === 'rejected') throw topoRes.reason
          setGraph(topoRes.value)
        } else {
          const [runRes, graphRes] = await Promise.allSettled([
            getEngineRun(slug, id),
            // Engines with no graph tab (Traceroute) never fetch one.
            config.hideGraphTab ? Promise.resolve(null) : getEngineGraph(slug, id),
          ])
          if (runRes.status === 'rejected') throw runRes.reason
          setDetail(runRes.value)
          if (graphRes.status === 'rejected') throw graphRes.reason
          setGraph(graphRes.value)
        }
      } catch (e) {
        if (!quiet) setError(getErrorMessage(e))
      } finally {
        if (!quiet) setDetailLoading(false)
      }
    },
    [config.isScanEngine, config.hideGraphTab, slug],
  )

  // Live progress: poll while any visible run is pending/running.
  const anyActive = runs.some((r) => isActiveStatus(runStatus(r)))
  usePoll(
    () =>
      Promise.all([
        loadRuns(),
        ...(selectedId ? [loadDetail(selectedId, true), loadResults(true)] : []),
      ]),
    5000,
    anyActive,
  )

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId)
    else {
      setDetail(null)
      setResults([])
      setResultsTotal(0)
      setGraph(null)
    }
  }, [selectedId, loadDetail])

  // Table-engine results follow the selected run and the current
  // filters/page (loadResults is re-created when any of those change).
  useEffect(() => {
    if (!selectedId || config.isScanEngine) return
    void loadResults()
  }, [selectedId, config.isScanEngine, loadResults])

  /** Selecting a run always starts its results on page 1. */
  function selectRun(id: string | null) {
    setResultsPage(1)
    setSelectedId(id)
  }

  // Wordlists (Gobuster / ffuf).
  useEffect(() => {
    if (!config.wordlists) return
    listWordlists(slug).then(setWordlists).catch(() => setWordlists([]))
  }, [config.wordlists, slug])

  const selected = detail
  const selectedStatus = selected ? runStatus(selected) : ''

  const graphNodes: GraphNode[] = useMemo(
    () =>
      (graph?.nodes || []).map((n) => ({
        id: n.id,
        label: n.label,
        sublabel: n.sublabel,
        deviceType: n.device_type,
        color: n.color,
        radius: n.radius,
      })),
    [graph],
  )
  const graphEdges: GraphEdge[] = useMemo(
    () =>
      (graph?.edges || []).map((e) => ({
        id: e.id,
        from: e.from,
        to: e.to,
        kind: e.kind,
        label: e.label,
      })),
    [graph],
  )

  // Scan-engine results table: open ports derived from the topology
  // edges (host → port), the same honest source as the graph.
  const scanPorts = useMemo(() => {
    if (!config.isScanEngine || !graph) return []
    return graph.edges
      .filter((e) => e.kind === 'open-port')
      .map((e) => {
        const ip = e.from.replace(/^host:/, '')
        const portNode = (graph.nodes || []).find((n) => n.id === e.to)
        return {
          ip,
          port: e.to.replace(/^port:/, ''),
          service: portNode?.sublabel || '',
          label: e.label,
        }
      })
  }, [config.isScanEngine, graph])

  // Masscan/ZMap form estimate (Bug 3): packets × rate, live as the
  // user types. Same code path serves both engines (both are scan
  // engines); no cap, no default change — a blank rate falls back
  // to the engine default, exactly like the backend does.
  // 1.10.1: when a Resolve preview exists for the current text,
  // the estimate uses the preview's resolved host count (the only
  // honest count for hostnames — the raw string cannot be counted);
  // without a preview it falls back to parsing the raw string, so
  // hostnames without a preview still show "couldn't work it out",
  // never an invented number.
  const formEstimate = useMemo(
    () =>
      config.isScanEngine
        ? estimateScan(target, ports, rate, config.defaultRate,
                       preview?.allowed ? preview.total_hosts : undefined)
        : null,
    [config.isScanEngine, config.defaultRate, target, ports, rate, preview],
  )
  const formEstimateText = formEstimate
    ? formatScanEstimate(formEstimate, target.trim() !== '' || ports.trim() !== '', engineTimeout)
    : null

  // Running masscan/ZMap estimate (Bug 3): the configured rate and
  // ports/targets come from the stored run; elapsed is wall-clock
  // from started_at (the 5 s poll refreshes it). The backend exposes
  // no live packet counter, so nothing here pretends to count
  // packets sent — the line says so.
  // 1.10.1: the host count comes from the run's expanded_targets
  // (the IPs the typed targets resolved to) when stored, falling
  // back to the typed targets for legacy rows.
  const scanDetail = config.isScanEngine ? (selected as Scan | null) : null
  const runningEstimateText = useMemo(() => {
    if (!scanDetail || !isActiveStatus(runStatus(scanDetail))) return null
    const targets = Array.isArray(scanDetail.targets) ? scanDetail.targets : [scanDetail.targets]
    const expanded = scanDetail.expanded_targets?.length ? scanDetail.expanded_targets : null
    const est = estimateScan(targets, scanDetail.ports ?? '', scanDetail.masscan_rate ?? null, config.defaultRate,
                             expanded ? countHosts(expanded) : undefined)
    const started = scanDetail.started_at ? Date.parse(scanDetail.started_at) : NaN
    const elapsed = Number.isFinite(started)
      ? Math.max(0, (Date.now() - started) / 1000)
      : (scanDetail.elapsed_seconds ?? null)
    const parts: string[] = []
    if (est.rate !== null) parts.push(`sending at ${est.rate.toLocaleString('en-GB')}/sec`)
    if (est.packets !== null) parts.push(`≈${est.packets.toLocaleString('en-GB')} packets in total`)
    if (est.seconds !== null) parts.push(`${formatApproxDuration(est.seconds)} in total`)
    if (elapsed !== null) {
      parts.push(`${formatDuration(elapsed)} elapsed`)
      if (est.seconds !== null) parts.push(`${formatApproxDuration(Math.max(0, est.seconds - elapsed))} left`)
    }
    // 1.10.1 item 7: the estimate must never promise a duration
    // the run cannot reach — warn when the configured timeout
    // would stop this run first, or state there is no limit.
    const clause = timeoutClause(est.seconds, engineTimeout)
    if (clause) parts.push(clause)
    if (parts.length === 0) return null
    return `${parts.join(' · ')}. Estimate from the configured rate — the backend reports no live packet count.`
  }, [scanDetail, config.defaultRate, engineTimeout])

  // Resolved targets for the run detail (1.10.1): the IPs the typed
  // targets resolved to (expanded_targets, stored at creation).
  // Only shown when the expansion differs from what was typed — a
  // pure-IP run expands to itself, so there is nothing extra to say.
  const detailResolved = useMemo(() => {
    if (!scanDetail?.expanded_targets?.length) return null
    const typed = Array.isArray(scanDetail.targets) ? scanDetail.targets : [scanDetail.targets]
    if (scanDetail.expanded_targets.join(',') === typed.join(',')) return null
    return scanDetail.expanded_targets
  }, [scanDetail])

  const filteredScanPorts = useMemo(() => {
    const q = search.trim().toLowerCase()
    return scanPorts.filter((p) => {
      if (!q) return true
      return p.ip.toLowerCase().includes(q) || p.port.toLowerCase().includes(q) || p.service.toLowerCase().includes(q)
    })
  }, [scanPorts, search])

  function setField(key: string, value: string | number | boolean | string[]) {
    setFieldValues((prev) => ({ ...prev, [key]: value }))
  }

  /** Typing a new target invalidates the Resolve preview — a
   *  preview for edited text would be a lie (it also drives the
   *  time estimate, so a stale one would mislead twice). */
  function onTargetChange(value: string) {
    setTarget(value)
    setPreview(null)
  }

  /** Resolve preview (1.10.1, scan engines only): POST
   *  /{slug}-runs/validate for the current targets. Shows the
   *  resolved IPs + host count before anything runs; unresolvable
   *  names come back with the entry named, and the form blocks
   *  submit while the preview says the targets are not allowed
   *  (create would refuse the same way). */
  async function resolvePreview() {
    const targets = target.split(/[\n,]+/).map((t) => t.trim()).filter(Boolean)
    if (!targets.length) {
      setFormError('Enter at least one target')
      return
    }
    setFormError('')
    setPreviewBusy(true)
    try {
      const res = await validateScanEngineTargets(
        slug, targets,
        exclude.split(/[\n,]+/).map((t) => t.trim()).filter(Boolean),
      )
      setPreview(res)
    } catch (err) {
      setFormError(getErrorMessage(err))
    } finally {
      setPreviewBusy(false)
    }
  }

  /** Target list mode (1.17.4, brief §2): masscan/zmap take the whole
   *  list in one run and massdns takes the whole list of names in one
   *  run ("single"); the eight single-target engines fan out one run
   *  per line ("fanout"); Prowler takes provider:account, not a list,
   *  so it gets no list UI at all. Nmap is the 13th list page and
   *  already has TargetBuilder. */
  const listMode: 'single' | 'fanout' | null =
    slug === 'prowler' ? null : config.isScanEngine || slug === 'massdns' ? 'single' : 'fanout'

  /** The form's current options + SNMP communities, built the same
   *  way for a single run and for each fan-out line (1.17.4): one
   *  source of truth, so a list run uses exactly the settings the
   *  form shows. */
  function buildOptions(): Record<string, unknown> {
    const options: Record<string, unknown> = {}
    for (const f of config.fields) {
      if (f.key === 'communities') continue
      const v = fieldValues[f.key]
      if (v === undefined) continue
      options[f.key] = f.kind === 'number' ? Number(v) : v
    }
    // 1.27.0: the SNMP run records which MIB groups it walked.
    if (slug === 'snmp') options.mib_groups = mibGroups
    return options
  }

  function buildRunPayload(t: string): { target: string; options: Record<string, unknown>; communities?: string[] } {
    const communities =
      typeof fieldValues['communities'] === 'string'
        ? fieldValues['communities'].split(/[\n,]+/).map((c) => c.trim()).filter(Boolean)
        : undefined
    return { target: t, options: buildOptions(), communities: communities?.length ? communities : undefined }
  }

  /** Add accepted list lines to the run form's target field,
   *  deduplicated. Scan engines keep the textarea (one per line);
   *  massdns joins names with ", " (its create path splits on
   *  [\s,;]+); single-target engines keep the single-line input, so
   *  only the first line goes in — "Run list" is the way to run many. */
  function addToTarget(lines: string[]) {
    if (!lines.length) return
    if (listMode === 'single' && config.isScanEngine) {
      const existing = target.split(/[\n,]+/).map((t) => t.trim()).filter(Boolean)
      const fresh = lines.filter((t) => !existing.includes(t))
      if (fresh.length) onTargetChange([...existing, ...fresh].join('\n'))
    } else if (listMode === 'single') {
      const existing = target.split(/[\s,;]+/).map((t) => t.trim()).filter(Boolean)
      const fresh = lines.filter((t) => !existing.includes(t))
      if (fresh.length) setTarget([...existing, ...fresh].join(', '))
    } else {
      setTarget(lines[0])
      if (lines.length > 1) push('info', `Put the first line in the target field — use “Run list” to run all ${lines.length} lines.`)
    }
  }

  /** Fan-out: one run per line (1.17.4, brief §2.4), capped at 50
   *  per click by the caller. Best-effort — a line that fails to
   *  start is reported and the rest still go ahead. */
  async function runList(lines: string[]): Promise<RunListReport> {
    const started: string[] = []
    const failed: { target: string; reason: string }[] = []
    for (const line of lines) {
      try {
        const run = await createEngineRun(slug, buildRunPayload(line))
        started.push(line)
        setRuns((prev) => [run as AnyRun, ...prev])
      } catch (err) {
        failed.push({ target: line, reason: getErrorMessage(err) })
      }
    }
    await loadRuns()
    return { started, failed }
  }

  async function submitRun(e: React.FormEvent) {
    e.preventDefault()
    setFormError('')
    setSubmitting(true)
    try {
      if (config.isScanEngine) {
        const targets = target.split(/[\n,]+/).map((t) => t.trim()).filter(Boolean)
        if (!targets.length) throw new Error('Enter at least one target')
        const scan = await createScanEngineRun(slug, {
          targets,
          ports: ports.trim() || undefined,
          rate: rate.trim() === '' ? undefined : rate.trim(),
          banners: config.showBanners ? banners : undefined,
          exclude: exclude.split(/[\n,]+/).map((t) => t.trim()).filter(Boolean),
        })
        push('success', `${config.title} run started`)
        setRuns((prev) => [scan as AnyRun, ...prev])
        selectRun(String(scan.id))
        setPreview(null)
      } else {
        const t = target.trim()
        if (!t) throw new Error('Enter a target')
        const run = await createEngineRun(slug, buildRunPayload(t))
        push('success', `${config.title} run started`)
        setRuns((prev) => [run as AnyRun, ...prev])
        selectRun(run.id)
      }
      setTarget('')
    } catch (err) {
      setFormError(getErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  async function doAction(label: string, fn: () => Promise<unknown>, after?: () => void) {
    setActionBusy(label)
    setHandoffMsg('')
    try {
      await fn()
      after?.()
      await loadRuns()
      if (selectedId) void loadDetail(selectedId, true)
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setActionBusy('')
    }
  }

  /** Toggle one run in the bulk-delete selection. */
  function toggleRunSelected(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  /** Bulk delete the selected runs (1.10.1, Inventory/Reports
   *  pattern): the type-DELETE dialog already ran, so the call
   *  sends confirmation="DELETE" with it. Running/pending runs in
   *  the selection are skipped server-side and reported, never
   *  deleted mid-flight. */
  async function bulkDeleteRuns() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    if (ids.length > BULK_MAX) {
      push('error', `Bulk delete is capped at ${BULK_MAX} runs per call — select fewer runs`)
      return
    }
    setBulkBusy(true)
    try {
      const res = config.isScanEngine
        ? await bulkDeleteScanEngineRuns(slug, ids)
        : await bulkDeleteEngineRuns(slug, ids)
      const done = res.deleted ?? ids.length
      const skipped = skippedCount(res)
      push(
        'success',
        `Deleted ${done} run${done === 1 ? '' : 's'}${
          skipped ? ` (${skipped} skipped — running runs must be cancelled first)` : ''
        }`,
      )
      setSelectedIds(new Set())
      setBulkDeleting(false)
      if (selectedId && ids.includes(selectedId)) setSelectedId(null)
      await loadRuns()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBulkBusy(false)
    }
  }

  async function exportRun(format: 'csv' | 'json') {
    if (!selectedId) return
    setActionBusy(`export-${format}`)
    try {
      const { blob, filename } = config.isScanEngine
        ? await exportScanEngineRun(slug, selectedId, format)
        : await exportEngineRun(slug, selectedId, format)
      saveBlob(blob, filename)
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setActionBusy('')
    }
  }

  async function importFile(file: File) {
    setActionBusy('import')
    try {
      // Gobuster import needs the mode (dir/dns/vhost) — it comes
      // from the run form's current mode, defaulting to dir.
      const params =
        slug === 'gobuster' ? { mode: String(fieldValues['mode'] || 'dir') } : undefined
      const run = config.isScanEngine
        ? await importScanEngineFile(slug, file)
        : await importEngineFile(slug, file, params)
      push('success', `Imported — run ${String(run.id).slice(0, 8)} created`)
      await loadRuns()
      selectRun(String(run.id))
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setActionBusy('')
      if (fileRef.current) fileRef.current.value = ''
    }
  }

  function onNodeClick(id: string) {
    setSelectedNode(id)
    // Graph↔table sync: filter the Results table to the clicked node.
    // The filter is the search query, so it is sent to the backend
    // and works across pages; the page resets to 1 with it.
    const node = graph?.nodes.find((n) => n.id === id)
    if (node) {
      setSearch(node.label)
      setDebouncedSearch(node.label)
      setResultsPage(1)
      setTab('results')
    }
  }

  /**
   * Click a host/IP result value (Bug 2). 1) A device record already
   * exists for the hostname or one of its resolved IPs → host detail
   * (/devices/:id, the Inventory pattern). 2) No record, but the host
   * resolved → the existing one-click Nmap scan for its resolved IPs
   * (same action as the row's "Nmap scan" button). 3) Neither → the
   * inventory pre-filtered to the host, so the user sees any partial
   * match — never a dead link. Emails, URLs and every other kind are
   * not clickable.
   */
  async function openResultHost(r: EngineResult) {
    const ips = resolvedIps(r)
    const hostForHandoff = r.kind === 'host' ? r.value : r.kind === 'ip' ? resolvesHost(r) : null
    const queries = [r.value, ...ips].filter((q, i, a) => q !== '' && a.indexOf(q) === i).slice(0, 2)
    for (const q of queries) {
      try {
        const { items } = await api.getPage<Device>(`/devices${buildQuery({ search: q, limit: 5 })}`)
        const exact = items.find(
          (d) => d.ip.toLowerCase() === q.toLowerCase() || (d.hostname || '').toLowerCase() === q.toLowerCase(),
        )
        if (exact) {
          navigate(`/devices/${exact.id}`)
          return
        }
      } catch {
        // Lookup failure is not fatal — fall through to the handoff /
        // inventory search below instead of leaving a dead click.
      }
    }
    if (hostForHandoff && ips.length > 0 && selectedId) {
      await doAction(`scan-${r.value}`, async () => {
        const res = await scanEngineHost(slug, selectedId, hostForHandoff)
        setHandoffMsg(`Nmap scan started for ${res.targets.join(', ')}.`)
      })
      return
    }
    if (hostForHandoff && r.kind === 'ip' && selectedId) {
      // IP row whose host is known but whose resolved IPs are not on
      // this row: the handoff reads them off the host row instead.
      // A 400 here (host never resolved) surfaces as an error toast
      // via doAction — the click still did something explainable.
      await doAction(`scan-${r.value}`, async () => {
        const res = await scanEngineHost(slug, selectedId, hostForHandoff)
        setHandoffMsg(`Nmap scan started for ${res.targets.join(', ')}.`)
      })
      return
    }
    navigate(`/inventory?search=${encodeURIComponent(r.value)}`)
  }

  function exportSVG() {
    const svg = svgRef.current
    if (!svg) return
    const clone = svg.cloneNode(true) as SVGSVGElement
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
    clone.setAttribute('width', '1000')
    clone.setAttribute('height', '660')
    const blob = new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' })
    saveBlob(blob, `mosnic-${slug}-${new Date().toISOString().slice(0, 10)}.svg`)
  }

  function exportPNG() {
    const svg = svgRef.current
    if (!svg) return
    const clone = svg.cloneNode(true) as SVGSVGElement
    clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
    clone.setAttribute('width', '2000')
    clone.setAttribute('height', '1320')
    const svgBlob = new Blob([new XMLSerializer().serializeToString(clone)], { type: 'image/svg+xml' })
    const url = URL.createObjectURL(svgBlob)
    const img = new Image()
    img.onload = () => {
      const canvas = document.createElement('canvas')
      canvas.width = 2000
      canvas.height = 1320
      const ctx = canvas.getContext('2d')
      if (!ctx) return
      ctx.fillStyle = '#ffffff'
      ctx.fillRect(0, 0, canvas.width, canvas.height)
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height)
      URL.revokeObjectURL(url)
      canvas.toBlob((blob) => {
        if (blob) saveBlob(blob, `mosnic-${slug}-${new Date().toISOString().slice(0, 10)}.png`)
      }, 'image/png')
    }
    img.onerror = () => URL.revokeObjectURL(url)
    img.src = url
  }

  function exportGraphJSON() {
    const positions = graphRef.current?.getPositions() || {}
    const payload = {
      exported_at: new Date().toISOString(),
      engine: slug,
      run_id: selectedId,
      nodes: (graph?.nodes || []).map((n) => ({ ...n, x: positions[n.id]?.x ?? null, y: positions[n.id]?.y ?? null })),
      edges: graph?.edges || [],
      edge_meaning: graph?.edge_meaning,
    }
    saveBlob(
      new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' }),
      `mosnic-${slug}-${new Date().toISOString().slice(0, 10)}.json`,
    )
  }

  const cardQuery = cardSearch.trim().toLowerCase()
  const cardMatches = (id: string) => {
    if (!config.collapsibleCards || !cardQuery) return true
    return cardQuery.split(/\s+/).every((w) => ENGINE_CARD_SEARCH[id]?.includes(w))
  }
  const cardClass = (id: string, base = 'mb-6') =>
    `${base}${config.collapsibleCards && cardQuery && cardMatches(id) ? ' ring-2 ring-teal-500' : ''}${config.collapsibleCards && !cardMatches(id) ? ' hidden' : ''}`
  const cardBodyClass = (id: string) =>
    config.collapsibleCards && !cardQuery && isCollapsed(id) ? 'hidden' : undefined
  const cardToggle = (id: string, label: string) =>
    config.collapsibleCards ? (
      <CollapseToggle
        collapsed={!cardQuery && isCollapsed(id)}
        label={label}
        onToggle={() => setCardCollapsed(id, !isCollapsed(id))}
      />
    ) : undefined

  if (disabled) {
    return (
      <div>
        {/* 1.30.4: the Help guide link still shows on a disabled
            engine's page — the guide explains what the engine does
            and how to turn it on. */}
        <PageHeader
          title={config.title}
          sub={config.subtitle}
          actions={<HelpGuideLink guideId={config.slug} />}
        />
        <Card>
          <EmptyState
            title={`${config.title} is off`}
            sub={`${config.title} is disabled. Turn it on in Settings → Engines to run it. Its data stays untouched while it is off.`}
            action={
              <Link to="/settings">
                <Button variant="primary">Open Settings</Button>
              </Link>
            }
          />
        </Card>
      </div>
    )
  }

  return (
    <div>
      <PageHeader
        title={config.title}
        sub={config.subtitle}
        actions={
          <>
            <HelpGuideLink guideId={config.slug} />
            <span className="text-xs text-slate-500 dark:text-slate-400">{config.versionNote}</span>
          </>
        }
      />
      {/* 1.30.4: the description paragraph and notes Card moved into
          the Help guide (guide §1 is the config description, verbatim;
          the notes are folded into the matching guide sections). */}
      {error && <ErrorBox message={error} onRetry={() => { setLoading(true); loadRuns() }} />}

      {config.collapsibleCards && (
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <input
            value={cardSearch}
            onChange={(e) => setCardSearch(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Escape') setCardSearch('') }}
            placeholder="Search cards… (map, filters, runs, hop details)"
            aria-label="Search cards on this page"
            className="min-w-56 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
          />
          {cardSearch && (
            <Button type="button" variant="secondary" onClick={() => setCardSearch('')}>Clear search</Button>
          )}
          <Button type="button" variant="secondary" onClick={() => { setAllCollapsed(false); setCollapseSignal({ value: false, n: Date.now() }) }}>Expand all cards</Button>
          <Button type="button" variant="secondary" onClick={() => { setAllCollapsed(true); setCollapseSignal({ value: true, n: Date.now() }) }}>Collapse all cards</Button>
        </div>
      )}

      {/* Run form */}
      <Card className={cardClass('runForm')}>
        <CardHeader title="New run" sub={config.targetHelp} actions={cardToggle('runForm', 'New run')} />
        <div className={cardBodyClass('runForm')}>
        {config.runFormComponent ? (
          <>
            {(() => {
              const CustomRunForm = config.runFormComponent
              return (
                <CustomRunForm
                  canRun={canRun}
                  onCreated={(run) => {
                    setRuns((prev) => [run as AnyRun, ...prev])
                    selectRun(run.id)
                  }}
                />
              )
            })()}
            {canImport && (
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <Button type="button" variant="secondary" onClick={() => fileRef.current?.click()} disabled={actionBusy === 'import'}>
                  Import file…
                </Button>
                <input
                  ref={fileRef}
                  type="file"
                  accept={config.importAccept}
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0]
                    if (file) void importFile(file)
                  }}
                />
                <p className="text-xs text-slate-500">{config.importHelp}</p>
              </div>
            )}
          </>
        ) : (
        <form onSubmit={submitRun} className="mt-4 space-y-4">
          <div>
            <label htmlFor={`${slug}-target`} className="mb-1 block text-sm font-medium">
              {config.targetLabel}
            </label>
            {config.isScanEngine ? (
              <textarea
                id={`${slug}-target`}
                value={target}
                onChange={(e) => onTargetChange(e.target.value)}
                rows={3}
                placeholder={config.targetPlaceholder}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
              />
            ) : (
              <input
                id={`${slug}-target`}
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={config.targetPlaceholder}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
              />
            )}
          </div>
          {/* Target list + shared watchlist (1.17.4, brief §2): one
              shared list on every target-taking page. Prowler takes
              provider:account, not a list, so it gets no list UI. */}
          {listMode && (
            <TargetListInput
              slug={slug}
              engineLabel={config.title}
              mode={listMode}
              fieldAcceptsMany={listMode === 'single'}
              onAddToTarget={addToTarget}
              onRunList={listMode === 'fanout' ? runList : undefined}
              canRun={canRun}
              options={buildOptions()}
              defaultOpen={listMode === 'single'}
            />
          )}
          {config.isScanEngine && (
            <div className="grid gap-4 sm:grid-cols-3">
              <div>
                <label htmlFor={`${slug}-ports`} className="mb-1 block text-sm font-medium">Ports</label>
                <input
                  id={`${slug}-ports`}
                  value={ports}
                  onChange={(e) => setPorts(e.target.value)}
                  placeholder={config.defaultPorts}
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                />
                <p className="mt-1 text-xs text-slate-500">Port list or range, e.g. 22,80,443 or 1-1024.</p>
              </div>
              <div>
                <label htmlFor={`${slug}-rate`} className="mb-1 block text-sm font-medium">Rate (packets/sec)</label>
                <input
                  id={`${slug}-rate`}
                  value={rate}
                  onChange={(e) => setRate(e.target.value)}
                  placeholder={config.defaultRate}
                  inputMode="decimal"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                />
                <p className="mt-1 text-xs text-slate-500">Leave blank for the tool&apos;s own default. No cap is applied.</p>
              </div>
              <div>
                <label htmlFor={`${slug}-exclude`} className="mb-1 block text-sm font-medium">Exclude (optional)</label>
                <input
                  id={`${slug}-exclude`}
                  value={exclude}
                  onChange={(e) => setExclude(e.target.value)}
                  placeholder="10.0.0.5, 192.168.1.0/24"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                />
                <p className="mt-1 text-xs text-slate-500">Addresses to leave out, comma-separated.</p>
              </div>
            </div>
          )}
          {config.isScanEngine && formEstimateText && (
            <p className="text-sm text-slate-600 dark:text-slate-300">
              {formEstimateText}
              {formEstimate?.packets !== null && ' — a higher rate finishes faster; there is no cap on the rate.'}
            </p>
          )}
          {/* Resolve preview (1.10.1): what the typed targets expand
              to, before anything runs. Per-entry resolved IPs + host
              count; unresolvable names fail loudly, naming the entry
              (the same refusal create would give). */}
          {config.isScanEngine && preview && (
            <div className={`rounded-lg border px-3 py-2 text-sm ${preview.allowed ? 'border-teal-200 bg-teal-50 text-teal-800 dark:border-teal-800 dark:bg-teal-950 dark:text-teal-200' : 'border-red-200 bg-red-50 text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200'}`}>
              {preview.allowed ? (
                <p>
                  Resolves to {preview.total_hosts.toLocaleString('en-GB')} host{preview.total_hosts === 1 ? '' : 's'}:{' '}
                  {preview.entries.map((e) => `${e.input} → ${e.resolved.join(', ') || '—'}`).join(' · ')}
                </p>
              ) : (
                <ul className="list-disc space-y-1 pl-5">
                  {preview.errors.map((err, i) => (
                    <li key={i}>{err}</li>
                  ))}
                </ul>
              )}
            </div>
          )}
          {config.isScanEngine && config.showBanners && (
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={banners} onChange={(e) => setBanners(e.target.checked)} />
              Grab banners (service detection on open ports — slower)
            </label>
          )}
          {!config.isScanEngine && (
            <div className="grid gap-4 sm:grid-cols-2">
              {config.fields.map((f) => (
                <div key={f.key} className={f.kind === 'textarea' || f.kind === 'sources' ? 'sm:col-span-2' : ''}>
                  <label htmlFor={`${slug}-${f.key}`} className="mb-1 block text-sm font-medium">{f.label}</label>
                  {f.kind === 'text' && (
                    <input
                      id={`${slug}-${f.key}`}
                      value={String(fieldValues[f.key] ?? '')}
                      onChange={(e) => setField(f.key, e.target.value)}
                      placeholder={f.placeholder}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                    />
                  )}
                  {f.kind === 'number' && (
                    <input
                      id={`${slug}-${f.key}`}
                      type="number"
                      value={String(fieldValues[f.key] ?? '')}
                      onChange={(e) => setField(f.key, e.target.value)}
                      placeholder={f.placeholder}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                    />
                  )}
                  {f.kind === 'select' && (
                    <select
                      id={`${slug}-${f.key}`}
                      value={String(fieldValues[f.key] ?? '')}
                      onChange={(e) => setField(f.key, e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                    >
                      {(f.options || []).map((o) => (
                        <option key={o.value} value={o.value}>{o.label}</option>
                      ))}
                    </select>
                  )}
                  {f.kind === 'checkbox' && (
                    <label className="flex items-center gap-2 text-sm">
                      <input
                        type="checkbox"
                        checked={Boolean(fieldValues[f.key])}
                        onChange={(e) => setField(f.key, e.target.checked)}
                      />
                      {f.help || f.label}
                    </label>
                  )}
                  {f.kind === 'textarea' && (
                    <textarea
                      id={`${slug}-${f.key}`}
                      value={String(fieldValues[f.key] ?? '')}
                      onChange={(e) => setField(f.key, e.target.value)}
                      rows={f.rows ?? 3}
                      placeholder={f.placeholder}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                    />
                  )}
                  {f.kind === 'sources' && (
                    <div className="flex flex-wrap gap-2">
                      {(f.options || []).map((o) => {
                        const cur = (fieldValues[f.key] as string[] | undefined) || []
                        const on = cur.includes(o.value)
                        return (
                          <label key={o.value} className={`cursor-pointer rounded-full border px-3 py-1 text-xs ${on ? 'border-teal-600 bg-teal-600/10 text-teal-700 dark:text-teal-300' : 'border-slate-300 text-slate-600 dark:border-slate-600 dark:text-slate-300'}`}>
                            <input
                              type="checkbox"
                              className="sr-only"
                              checked={on}
                              onChange={() => setField(f.key, on ? cur.filter((c) => c !== o.value) : [...cur, o.value])}
                            />
                            {o.label}
                          </label>
                        )
                      })}
                    </div>
                  )}
                  {f.kind === 'credential_set' && (
                    <select
                      id={`${slug}-${f.key}`}
                      value={String(fieldValues[f.key] ?? '')}
                      onChange={(e) => setField(f.key, e.target.value)}
                      className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                    >
                      <option value="">— Pick a credential set —</option>
                      {credentials
                        .filter((c) => {
                          const byField = f.credentialKindsByField
                            ? f.credentialKindsByField.map[String(fieldValues[f.credentialKindsByField.field] ?? '')]
                            : undefined
                          const kinds = byField || f.credentialKinds
                          return !kinds || kinds.includes(c.kind)
                        })
                        .map((c) => (
                          <option key={c.id} value={c.id}>{c.name} ({c.provider})</option>
                        ))}
                    </select>
                  )}
                  {f.kind !== 'checkbox' && f.help && <p className="mt-1 text-xs text-slate-500">{f.help}</p>}
                </div>
              ))}
            </div>
          )}
          {formError && <ErrorBox message={formError} />}
          <div className="flex flex-wrap items-center gap-2">
            <Button type="submit" variant="primary" disabled={!canRun || submitting || (config.isScanEngine && preview !== null && !preview.allowed)}>
              {submitting ? 'Starting…' : `Run ${config.title}`}
            </Button>
            {config.isScanEngine && (
              <Button type="button" variant="secondary" onClick={() => void resolvePreview()} disabled={!canRun || previewBusy || target.trim() === ''}>
                {previewBusy ? 'Resolving…' : 'Resolve'}
              </Button>
            )}
            {!canRun && <PermissionNote permission={`${slug}.run`} action={`running ${config.title}`} />}
            {config.isScanEngine && preview !== null && !preview.allowed && (
              <span className="text-xs text-red-600 dark:text-red-400">Fix the targets above — the run would be refused as shown.</span>
            )}
            {canImport && (
              <>
                <Button type="button" variant="secondary" onClick={() => fileRef.current?.click()} disabled={actionBusy === 'import'}>
                  Import file…
                </Button>
                <input
                  ref={fileRef}
                  type="file"
                  accept={config.importAccept}
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0]
                    if (file) void importFile(file)
                  }}
                />
              </>
            )}
          </div>
          <p className="text-xs text-slate-500">{config.importHelp}</p>
        </form>
        )}
        </div>
      </Card>

      {config.runFiltersComponent && (
        <Card className={cardClass('filters')}>
          <CardHeader
            title="Run filters"
            sub="Filter the run history by destination, IP/subnet, protocol, status, provider and hop evidence. Date, owner and archived controls are in the Runs header."
            actions={cardToggle('filters', 'Run filters')}
          />
          <div className={cardBodyClass('filters')}>
            {(() => {
              const RunFilters = config.runFiltersComponent
              return <RunFilters value={runFilters} onChange={setRunFilters} />
            })()}
          </div>
        </Card>
      )}

      {/* Wordlists (Gobuster / ffuf) */}
      {config.wordlists && (
        <Card className="mb-6">
          <CardHeader
            title="Wordlists"
            sub="The built-in list ships with MosNIC; upload your own .txt lists here. No size cap is applied to uploads beyond the 50 MB request limit."
            actions={
              canRun ? (
                <>
                  <Button type="button" variant="secondary" onClick={() => wordlistRef.current?.click()}>
                    Upload wordlist…
                  </Button>
                  <input
                    ref={wordlistRef}
                    type="file"
                    accept=".txt"
                    className="hidden"
                    onChange={async (e) => {
                      const file = e.target.files?.[0]
                      if (!file) return
                      try {
                        await uploadWordlist(slug, file)
                        push('success', `Wordlist ${file.name} uploaded`)
                        listWordlists(slug).then(setWordlists).catch(() => undefined)
                      } catch (err) {
                        push('error', getErrorMessage(err))
                      } finally {
                        if (wordlistRef.current) wordlistRef.current.value = ''
                      }
                    }}
                  />
                </>
              ) : undefined
            }
          />
          <div className="mt-3 flex flex-wrap gap-2">
            {wordlists.length === 0 && <p className="text-sm text-slate-500">No wordlists found.</p>}
            {wordlists.map((w) => (
              <button
                key={w.name}
                type="button"
                className="rounded-full border border-slate-300 px-3 py-1 text-xs hover:bg-slate-100 dark:border-slate-600 dark:hover:bg-slate-800"
                title={`${w.lines} lines · ${(w.size / 1024).toFixed(0)} KB${w.builtin ? ' · built-in' : ''} — click to download`}
                onClick={async () => {
                  try {
                    const { blob, filename } = await downloadWordlist(slug, w.name)
                    saveBlob(blob, filename)
                  } catch (err) {
                    push('error', getErrorMessage(err))
                  }
                }}
              >
                {w.name} ({w.lines} lines{w.builtin ? ' · built-in' : ''})
              </button>
            ))}
          </div>
        </Card>
      )}

      {/* History */}
      <Card className={cardClass('runs')}>
        <CardHeader
          title="Runs"
          actions={
            <div className="flex flex-wrap items-center gap-2">
              {cardToggle('runs', 'Runs')}
              {/* 1.21.0: superadmins can narrow to one owner's runs. */}
              {isSuperadmin && (
                <select aria-label="Filter runs by owner" className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800" value={ownerFilter} onChange={(e) => setOwnerFilter(e.target.value)}>
                  <option value="">All owners</option>
                  <option value="mine">Mine</option>
                  {ownerUsers.map((u) => (
                    <option key={String(u.id)} value={String(u.id)}>{u.username}</option>
                  ))}
                </select>
              )}
              {/* 1.22.0: date filter — runs started in this range. */}
              <DateRangePicker
                label="Runs started in this range"
                from={dateFrom ?? null}
                to={dateTo ?? null}
                onChange={({ from: f, to: t }) => { setDateFrom(f); setDateTo(t) }}
              />
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />
                Show archived
              </label>
            </div>
          }
        />
        <div className={cardBodyClass('runs')}>
        {canDelete && (
          <LifecycleBar
            count={selectedIds.size}
            onDelete={isSuperadmin ? () => setBulkDeleting(true) : undefined}
            onClear={() => setSelectedIds(new Set())}
            busy={bulkBusy}
          />
        )}
        {canDelete && !isSuperadmin && (
          <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
            Bulk delete is superadmin-only — you can still delete runs one at a time. Ask a superadmin to delete many at
            once.
          </p>
        )}
        {loading ? (
          <Skeleton className="mt-4 h-24" />
        ) : runs.length === 0 ? (
          <EmptyState title="No runs yet" sub={`Run ${config.title} above, or import a result file.`} />
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700">
                  {canDelete && (
                    <th className="py-2 pr-2">
                      <input
                        type="checkbox"
                        aria-label="Select all runs on this page"
                        checked={runs.length > 0 && runs.every((r) => selectedIds.has(runId(r)))}
                        onChange={(e) => {
                          if (e.target.checked) setSelectedIds(new Set(runs.map((r) => runId(r))))
                          else setSelectedIds(new Set())
                        }}
                      />
                    </th>
                  )}
                  <th className="py-2 pr-2">Target</th>
                  <th className="py-2 pr-2">Status</th>
                  <th className="py-2 pr-2">Found</th>
                  <th className="py-2 pr-2">Started</th>
                  <th className="py-2 pr-2">Owner</th>
                  <th className="py-2 pr-2">Elapsed</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {runs.map((r) => {
                  const st = runStatus(r)
                  const found = 'results_count' in r
                    ? `${r.results_count ?? 0} results`
                    : `${('hosts_discovered' in r ? r.hosts_discovered : 0) ?? 0} hosts · ${('ports_found' in r ? r.ports_found : 0) ?? 0} ports`
                  return (
                    <tr
                      key={runId(r)}
                      className={`cursor-pointer border-b border-slate-100 hover:bg-slate-50 dark:border-slate-800 dark:hover:bg-slate-800/50 ${selectedId === runId(r) ? 'bg-teal-50 dark:bg-teal-900/20' : ''}`}
                      onClick={() => selectRun(runId(r))}
                    >
                      {canDelete && (
                        <td className="py-2 pr-2" onClick={(e) => e.stopPropagation()}>
                          <input
                            type="checkbox"
                            aria-label={`Select run ${runTarget(r)}`}
                            checked={selectedIds.has(runId(r))}
                            onChange={() => toggleRunSelected(runId(r))}
                          />
                        </td>
                      )}
                      <td className="max-w-xs truncate py-2 pr-2 font-medium">{runTarget(r)}</td>
                      <td className="py-2 pr-2">
                        <Badge color={statusColor(st)}>{st}</Badge>
                        {r.progress_note && <span className="ml-2 text-xs text-slate-500">{r.progress_note}</span>}
                        {r.error && <span className="ml-2 text-xs text-red-600">{r.error}</span>}
                      </td>
                      <td className="py-2 pr-2 text-slate-600 dark:text-slate-300">{found}</td>
                      <td className="py-2 pr-2 text-slate-600 dark:text-slate-300">{formatDateTime(r.created_at)}</td>
                      <td className="py-2 pr-2 text-xs text-slate-600 dark:text-slate-300">{r.owner_username ?? '—'}</td>
                      <td className="py-2 pr-2 text-slate-600 dark:text-slate-300">
                        {r.elapsed_seconds != null ? formatDuration(r.elapsed_seconds) : '—'}
                      </td>
                      <td className="py-2 text-right">
                        {isActiveStatus(st) && canCancel && (
                          <Button
                            variant="danger"
                            className="!px-2 !py-1 text-xs"
                            disabled={actionBusy === 'cancel'}
                            onClick={(e) => {
                              e.stopPropagation()
                              void doAction('cancel', () =>
                                config.isScanEngine ? cancelScanEngineRun(slug, runId(r)) : cancelEngineRun(slug, runId(r)),
                              )
                            }}
                          >
                            Cancel
                          </Button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        </div>
      </Card>

      {/* Detail */}
      {selected && (
        <Card className={cardClass('results', '')}>
          <CardHeader
            title={`Run — ${runTarget(selected)}`}
            sub={`${selectedStatus}${selected.started_at ? ` · started ${formatDateTime(selected.started_at)}` : ''}${selected.elapsed_seconds != null ? ` · ${formatDuration(selected.elapsed_seconds)}` : ''}`}
            actions={
              <div className="flex flex-wrap gap-2">
                {cardToggle('results', 'Run results')}
                {canExport && (
                  <>
                    <Button variant="secondary" disabled={actionBusy === 'export-csv'} onClick={() => void exportRun('csv')}>
                      Export CSV
                    </Button>
                    <Button variant="secondary" disabled={actionBusy === 'export-json'} onClick={() => void exportRun('json')}>
                      Export JSON
                    </Button>
                  </>
                )}
                {isActiveStatus(selectedStatus) && canCancel && (
                  <Button
                    variant="danger"
                    disabled={actionBusy === 'cancel'}
                    onClick={() =>
                      void doAction('cancel', () =>
                        config.isScanEngine ? cancelScanEngineRun(slug, selectedId!) : cancelEngineRun(slug, selectedId!),
                      )
                    }
                  >
                    Cancel
                  </Button>
                )}
                {!isActiveStatus(selectedStatus) && config.isScanEngine && canRun && (
                  <Button
                    variant="secondary"
                    disabled={actionBusy === 'restart'}
                    onClick={() => void doAction('restart', () => restartScanEngineRun(slug, selectedId!))}
                  >
                    Restart
                  </Button>
                )}
                {canArchive && !selected.archived && (
                  <Button
                    variant="secondary"
                    disabled={actionBusy === 'archive'}
                    onClick={() =>
                      void doAction('archive', () =>
                        config.isScanEngine ? archiveScanEngineRun(slug, selectedId!) : archiveEngineRun(slug, selectedId!),
                      )
                    }
                  >
                    Archive
                  </Button>
                )}
                {canArchive && selected.archived && (
                  <Button
                    variant="secondary"
                    disabled={actionBusy === 'restore'}
                    onClick={() =>
                      void doAction('restore', () =>
                        config.isScanEngine ? restoreScanEngineRun(slug, selectedId!) : restoreEngineRun(slug, selectedId!),
                      )
                    }
                  >
                    Restore
                  </Button>
                )}
                {canDelete && (
                  <Button
                    variant="danger"
                    disabled={actionBusy === 'delete'}
                    onClick={() => setSingleDeleting(true)}
                  >
                    Delete
                  </Button>
                )}
              </div>
            }
          />
          <div className={cardBodyClass('results')}>
          {detailLoading && <Skeleton className="mt-4 h-40" />}
          {runningEstimateText && (
            <p className="mt-3 rounded-lg bg-slate-50 px-3 py-2 text-sm text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              {runningEstimateText}
            </p>
          )}
          {/* Resolved targets (1.10.1): what the typed targets
              resolved to at creation — shown next to the names as
              typed in the card title. Only when the expansion
              differs (a pure-IP run expands to itself). */}
          {config.isScanEngine && detailResolved && (
            <p className="mt-3 rounded-lg bg-slate-50 px-3 py-2 text-sm text-slate-600 dark:bg-slate-800 dark:text-slate-300">
              Resolved to {detailResolved.length.toLocaleString('en-GB')} host{detailResolved.length === 1 ? '' : 's'}: {detailResolved.join(', ')}
            </p>
          )}
          {selected.error && <ErrorBox message={selected.error} />}
          {handoffMsg && <p className="mt-3 text-sm text-teal-700 dark:text-teal-300">{handoffMsg}</p>}

          {/* Handoffs */}
          {config.handoffs === 'osint' && !isActiveStatus(selectedStatus) && (
            <div className="mt-4 flex flex-wrap gap-2">
              <Button
                variant="secondary"
                disabled={!canRun || actionBusy === 'inventory'}
                onClick={() =>
                  void doAction('inventory', async () => {
                    const res = await addEngineToInventory(slug, selectedId!)
                    setHandoffMsg(res.note || `${res.added} host(s) added to the inventory.`)
                  })
                }
              >
                Add discovered hosts to inventory
              </Button>
              {slug === 'subfinder' && (
                <Button
                  variant="secondary"
                  disabled={!canRun || actionBusy === 'resolve-massdns'}
                  onClick={() =>
                    void doAction('resolve-massdns', async () => {
                      const res = await resolveSubfinderWithMassdns(selectedId!)
                      setHandoffMsg(`massdns run started for ${res.hosts} subdomain(s) — its results feed the Nmap handoff.`)
                    })
                  }
                >
                  Resolve with massdns
                </Button>
              )}
              <span className="self-center text-xs text-slate-500">
                External hosts are added as untrusted — rogue-device alerts are not raised for them.
              </span>
            </div>
          )}
          {config.handoffs === 'scan' && !isActiveStatus(selectedStatus) && (graph?.edges || []).length > 0 && (
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                disabled={!canRun || actionBusy === 'handoff'}
                onClick={() =>
                  void doAction('handoff', async () => {
                    const res = await handoffScanEngine(slug, selectedId!)
                    setHandoffMsg(`Nmap service-detection scan started (${res.targets.length} host(s), ports ${res.ports?.join(', ') || '—'}).${res.note ? ` ${res.note}` : ''}`)
                  })
                }
              >
                Nmap service-detection on found ports
              </Button>
              <span className="text-xs text-slate-500">Found hosts already appear in the inventory, like any Nmap scan.</span>
            </div>
          )}

          {/* Tabs */}
          <div className="mt-6 flex gap-1 border-b border-slate-200 dark:border-slate-700">
            <button
              type="button"
              onClick={() => setTab('results')}
              className={`px-3 py-2 text-sm font-medium ${tab === 'results' ? 'border-b-2 border-teal-600 text-teal-700 dark:text-teal-300' : 'text-slate-500'}`}
            >
              Results
            </button>
            {!config.hideGraphTab && (
            <button
              type="button"
              onClick={() => setTab('graph')}
              className={`px-3 py-2 text-sm font-medium ${tab === 'graph' ? 'border-b-2 border-teal-600 text-teal-700 dark:text-teal-300' : 'text-slate-500'}`}
            >
              Graph
            </button>
            )}
            {slug === 'snmp' && (
              <button
                type="button"
                onClick={() => setTab('mib')}
                className={`px-3 py-2 text-sm font-medium ${tab === 'mib' ? 'border-b-2 border-teal-600 text-teal-700 dark:text-teal-300' : 'text-slate-500'}`}
              >
                MIB groups
              </button>
            )}
          </div>

          {tab === 'mib' && slug === 'snmp' && (
            <div className="mt-4">
              <p className="text-sm text-slate-600 dark:text-slate-300">
                Which MIB groups the next run walks. All on by default — untick a group to skip it. The run records exactly which groups it walked.
              </p>
              <div className="mt-3 grid gap-2 sm:grid-cols-2">
                {SNMP_MIB_GROUPS.map((g) => {
                  const on = mibGroups.includes(g.key)
                  return (
                    <label key={g.key} className="flex cursor-pointer items-start gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                      <input
                        type="checkbox"
                        className="mt-0.5 h-4 w-4 accent-teal-600"
                        checked={on}
                        onChange={() => setMibGroups((prev) => (on ? prev.filter((k) => k !== g.key) : [...prev, g.key]))}
                      />
                      <span>
                        <span className="block font-medium">{g.label}</span>
                        <span className="block text-xs text-slate-500 dark:text-slate-400">{g.desc}</span>
                      </span>
                    </label>
                  )
                })}
              </div>
              <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
                SNMP v3 (USM — noAuthNoPriv, authNoPriv, authPriv; MD5/SHA auth, DES/3DES/AES priv) uses the vault credential picked in Settings → Credentials. The trap listener is a session, not a run — see Settings → SNMP deep discovery.
              </p>
            </div>
          )}

          {tab === 'results' && (
            <div className="mt-4">
              {!config.resultsReplaceGeneric && (
              <div className="mb-3 flex flex-wrap gap-2">
                <input
                  value={search}
                  onChange={(e) => { setSearch(e.target.value); setResultsPage(1) }}
                  placeholder="Search results…"
                  className="min-w-48 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                />
                {!config.isScanEngine && config.resultKinds.length > 0 && (
                  <select
                    value={kindFilter}
                    onChange={(e) => { setKindFilter(e.target.value); setResultsPage(1) }}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800"
                  >
                    <option value="">All kinds</option>
                    {config.resultKinds.map((k) => (
                      <option key={k} value={k}>{k}</option>
                    ))}
                  </select>
                )}
                <span className="self-center text-xs text-slate-500">
                  {config.isScanEngine ? `${filteredScanPorts.length} open port(s)` : `${resultsTotal} result(s)`}
                </span>
              </div>
              )}
              {config.isScanEngine ? (
                filteredScanPorts.length === 0 ? (
                  <EmptyState title="No open ports" sub={isActiveStatus(selectedStatus) ? 'The run is still going — ports appear here as they are found.' : 'This run found no open ports.'} />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700">
                          <th className="py-2 pr-2">Host</th>
                          <th className="py-2 pr-2">Port</th>
                          <th className="py-2 pr-2">Service</th>
                          <th className="py-2" />
                        </tr>
                      </thead>
                      <tbody>
                        {filteredScanPorts.map((p) => (
                          <tr key={`${p.ip}-${p.port}`} className="border-b border-slate-100 dark:border-slate-800">
                            <td className="py-2 pr-2 font-medium">{p.ip}</td>
                            <td className="py-2 pr-2">{p.port}</td>
                            <td className="py-2 pr-2 text-slate-600 dark:text-slate-300">{p.service || '—'}</td>
                            <td className="py-2 text-right">
                              <span className="inline-flex items-center gap-1">
                                <IntelButton target={p.ip} kind="ip" />
                                {canRun && (
                                  <Button
                                    variant="secondary"
                                    className="!px-2 !py-1 text-xs"
                                    disabled={actionBusy === `handoff-${p.ip}`}
                                  onClick={() =>
                                    void doAction(`handoff-${p.ip}`, async () => {
                                      const res = await handoffScanEngine(slug, selectedId!, p.ip)
                                      setHandoffMsg(`Nmap service-detection scan started for ${p.ip} (ports ${res.ports?.join(', ') || '—'}).`)
                                    })
                                  }
                                >
                                  Nmap scan
                                </Button>
                              )}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )
              ) : results.length === 0 ? (
                <EmptyState title="No results yet" sub={isActiveStatus(selectedStatus) ? 'The run is still going — results appear here as they are stored.' : 'This run found nothing, or nothing matches the filter — try clearing the filter or running the engine again.'} />
              ) : (
                <>
                  {config.resultsComponent &&
                    (() => {
                      const CustomResults = config.resultsComponent
                      return (
                        <CustomResults
                          results={results}
                          run={(selected as EngineRun | null) ?? null}
                          runs={runs as EngineRun[]}
                          cardSearch={cardSearch}
                          collapseSignal={collapseSignal}
                        />
                      )
                    })()}
                  {!config.resultsReplaceGeneric && (
                  <>
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <thead>
                        <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-700">
                          <th className="py-2 pr-2">Kind</th>
                          <th className="py-2 pr-2">Value</th>
                          <th className="py-2 pr-2">Source</th>
                          <th className="py-2 pr-2">Details</th>
                          <th className="py-2" />
                        </tr>
                      </thead>
                      <tbody>
                        {results.map((r) => (
                          <tr key={String(r.id)} className="border-b border-slate-100 align-top dark:border-slate-800">
                            <td className="py-2 pr-2"><Badge color="slate">{r.kind}</Badge></td>
                            <td className="max-w-md break-all py-2 pr-2 font-medium">
                              {isHostResult(r) ? (
                                <button
                                  type="button"
                                  className="text-left font-medium text-teal-700 hover:underline dark:text-teal-300"
                                  title="Open host detail — or start an Nmap scan if this host is not in the inventory yet"
                                  onClick={() => void openResultHost(r)}
                                >
                                  {r.value}
                                </button>
                              ) : (
                                r.value
                              )}
                            </td>
                          <td className="py-2 pr-2 text-slate-600 dark:text-slate-300">{r.source || '—'}</td>
                          <td className="max-w-md py-2 pr-2 text-xs text-slate-600 dark:text-slate-300">{extraText(r.extra) || '—'}</td>
                          <td className="py-2 text-right">
                            <span className="inline-flex items-center gap-1">
                              {intelButtonForResult(r)}
                              {config.handoffs === 'osint' && (r.kind === 'host' || (slug === 'massdns' && (r.kind === 'a' || r.kind === 'aaaa'))) && canRun && (
                              <Button
                                variant="secondary"
                                className="!px-2 !py-1 text-xs"
                                disabled={actionBusy === `scan-${r.value}`}
                                onClick={() =>
                                  void doAction(`scan-${r.value}`, async () => {
                                    const res = await scanEngineHost(slug, selectedId!, r.value)
                                    setHandoffMsg(`Nmap scan started for ${res.targets.join(', ')}.`)
                                  })
                                }
                              >
                                Nmap scan
                              </Button>
                            )}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  </div>
                  <Pagination page={resultsPage} pageSize={resultsPageSize} total={resultsTotal} onPage={setResultsPage} />
                  </>
                  )}
                </>
              )}
            </div>
          )}

          {tab === 'graph' && (
            <div className="mt-4">
              {graph?.truncated && (
                <p className="mb-3 rounded-lg bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
                  Showing the first 200 of {graph.total_nodes} nodes — root, hosts and resolved IPs first. Use the Results tab for the full list.
                </p>
              )}
              {graph?.edge_meaning && <p className="mb-3 text-xs text-slate-500">{graph.edge_meaning}</p>}
              <div className="mb-3 flex flex-wrap items-center gap-2">
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={showLabels} onChange={(e) => setShowLabels(e.target.checked)} />
                  Show labels
                </label>
                <Button variant="secondary" onClick={exportSVG}>Export SVG</Button>
                <Button variant="secondary" onClick={exportPNG}>Export PNG</Button>
                <Button variant="secondary" onClick={exportGraphJSON}>Export JSON</Button>
                <span className="text-xs text-slate-500">Click a node to filter the Results table to it. Drag nodes to rearrange; drag the background to pan; scroll to zoom.</span>
              </div>
              {graphNodes.length === 0 ? (
                <EmptyState title="No graph yet" sub={isActiveStatus(selectedStatus) ? 'The run is still going — the graph appears as results are stored.' : 'This run produced no graph nodes.'} />
              ) : (
                <ForceGraph
                  ref={graphRef}
                  nodes={graphNodes}
                  edges={graphEdges}
                  showLabels={showLabels}
                  selectedId={selectedNode}
                  onNodeClick={onNodeClick}
                  onNodeDoubleClick={() => undefined}
                  svgRef={svgRef}
                />
              )}
            </div>
          )}
          </div>
        </Card>
      )}

      <ConfirmDialog
        open={singleDeleting}
        onClose={() => setSingleDeleting(false)}
        onConfirm={() => {
          void doAction('delete', () =>
            config.isScanEngine ? deleteScanEngineRun(slug, selectedId!) : deleteEngineRun(slug, selectedId!),
          () => setSelectedId(null))
        }}
        title={`Delete this ${config.title} run?`}
        message={`Delete the selected ${config.title} run and its stored results? Running or pending runs cannot be deleted — cancel first. This is permanent.`}
      />
      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDeleteRuns}
        title={`Delete ${selectedIds.size} run${selectedIds.size === 1 ? '' : 's'}?`}
        message={`Delete ${selectedIds.size} selected ${config.title} run${selectedIds.size === 1 ? '' : 's'}? This also deletes each run's stored results. Running or pending runs in the selection are skipped — cancel them first. Bulk delete is capped at ${BULK_MAX} runs per call. This is permanent.`}
        requireType="DELETE"
        requireTypeHint={`Type DELETE to permanently delete ${selectedIds.size} run${selectedIds.size === 1 ? '' : 's'}.`}
      />
    </div>
  )
}

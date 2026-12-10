/**
 * Master Scan run form (MosNIC 1.30.11, master-scan brief §3).
 *
 * One page that runs every tool in turn: targets, mode (sequential /
 * parallel / smart chain), engine picker grouped as in the nav
 * (1.30.12: Passive Discovery / Active Discovery),
 * per-engine options inline from engineConfigs.ts, handoff toggles
 * (smart mode only), fast-scanner choice, pre-run estimate, and a
 * list of past master runs with bulk delete below the form.
 *
 * Deep Discovery engines are NOT offered as stages (brief §4.4 — they
 * are continuous collectors, not on-demand scans). Prowler is offered
 * but unavailable without a cloud credential (brief §4 R17). The
 * SNMP communities field is NOT rendered here: community strings are
 * secrets and the plan must never store them (brief §1.3) — the form
 * uses the communities saved in Settings instead.
 */
import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, asArray, getErrorMessage, listEngineCredentials, listEngines, type EngineCredential, type EngineInfo } from '../api/client'
import type { ValidateTargetsResponse } from '../api/types'
import { bulkDeleteMasterScans, createMasterScan, listMasterScans, type MasterMode, type MasterRun } from '../api/masterScans'
import { ENGINE_CONFIGS } from './engines/engineConfigs'
import type { EngineConfig, EngineField } from './engines/EnginePage'
import { countHosts, estimateScan, formatApproxDuration } from './engines/scanEstimate'
import { Badge, Button, Card, ConfirmDialog, EmptyState, ErrorBox, Field, formatDateTime, formatDuration, inputCls, statusColor, useToast } from '../components/ui'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { scopeSummary, splitTargets } from '../components/TargetScope'

/** Canonical chain order (brief §4.1), filtered to the picked engines. */
export const CANONICAL_ORDER = [
  'harvester', 'subfinder', 'amass', 'massdns', 'masscan', 'zmap', 'nmap',
  'whatweb', 'nikto', 'gobuster', 'ffuf', 'snmp', 'prowler',
]

const MODE_CARDS: { value: MasterMode; label: string; desc: string }[] = [
  {
    value: 'sequential',
    label: 'One by one',
    desc: 'Each tool runs in turn, in the order you set. A failed tool stops the tools that need its results.',
  },
  {
    value: 'parallel',
    label: 'At the same time',
    desc: 'Independent tools run together — up to 3 at once, the rest queue. Tools that would fight over one target run one after another instead.',
  },
  {
    value: 'smart',
    label: 'Smart chain',
    desc: 'Each result decides the next tool: subdomains found lead to a port sweep, open web ports lead to website checks. You choose which hand-offs are on.',
  },
]

export interface HandoffRule {
  id: string
  name: string
  note: string
  defaultOn: boolean
}

/** Brief §4 rule table, in plain words. R17–R20 have no rule in v1
 *  and are not offered as toggles: Prowler needs a cloud credential,
 *  Wifite is not built, NetExec (1.32.0) is not a master-scan stage,
 *  and BloodHound (1.33.0) rule R20 is OFF — it is not offered as a
 *  stage in this version; run it from its own page. */
export const HANDOFF_RULES: HandoffRule[] = [
  { id: 'R1', name: 'Subdomains found — try Amass as a backup', note: 'Amass only runs when theHarvester found nothing. The two tools overlap heavily, so running both doubles the time for mostly the same names.', defaultOn: true },
  { id: 'R2', name: 'Subdomains resolve to IPs', note: 'The resolved addresses become the port sweep’s targets. Needs “Resolve found names to IPs” on in theHarvester’s options.', defaultOn: true },
  { id: 'R3', name: 'Open ports found — check them with Nmap', note: 'One Nmap service scan per host, on the ports the fast scanner found.', defaultOn: true },
  { id: 'R4', name: 'Nmap finds a website — identify it', note: 'WhatWeb runs against every web port Nmap found.', defaultOn: true },
  { id: 'R5', name: 'A real website was found — check it for known problems', note: 'Nikto only runs where WhatWeb proved a real web server — never on a bare open port. Nikto sends thousands of requests per host.', defaultOn: true },
  { id: 'R6', name: 'A site exists to explore — look for hidden pages', note: 'Gobuster looks for hidden files and folders. A site that answers 200 to everything stops the run with a note instead of flooding the results.', defaultOn: true },
  { id: 'R7', name: 'Hidden pages were found — fuzz for more', note: 'The weakest rule: ffuf without a found path is mostly noise. Off by default — turn it on when you want fuzzing.', defaultOn: false },
  { id: 'R8', name: 'Port 161 is open — ask the device over SNMP', note: 'Tries the saved community strings. A device answering with a well-known default is a high-severity finding.', defaultOn: true },
  { id: 'R9', name: 'Vulnerability check asked for — run Nuclei inside Nmap', note: 'Only when “Include vulnerability scan (Nuclei)” is ticked in the Nmap row. Safe checks only.', defaultOn: true },
  { id: 'R10', name: 'A website exists and ZAP is healthy — run the website check', note: 'ZAP’s active check is intrusive and runs in its own container. If ZAP is down, that step fails loudly and the chain carries on without it.', defaultOn: true },
  { id: 'R11', name: 'A service matches a safe Metasploit probe — run it', note: 'Check mode only — it probes whether a weakness exists and changes nothing. Off by default; proving or full exploitation is never part of a master scan.', defaultOn: false },
  { id: 'R12', name: 'A service matches a default login — try it', note: 'Only when “Default credential check” is ticked in the Nmap row. At most 3 attempts per service — never a brute-force.', defaultOn: true },
  { id: 'R13', name: 'SNMP answered — learn the neighbours', note: 'Only when “Seed discovery” is ticked in the Nmap row. This is the one rule that can cause a second Nmap pass, after SNMP has proved it answers.', defaultOn: true },
  { id: 'R14', name: 'New outside hosts found — add them to the inventory', note: 'Bookkeeping, not a scan: found hostnames and IPs are added to the inventory.', defaultOn: true },
  { id: 'R15', name: 'Second subdomain source — also ask subfinder', note: 'subfinder asks public sources without sending a packet to the target. Its names join the same list theHarvester found.', defaultOn: true },
  { id: 'R16', name: 'Names still need resolving — resolve them in bulk', note: 'massdns turns the collected names into IPs at once, feeding the port sweep.', defaultOn: true },
]

/** Engine picker groups, as in the nav (1.30.12 engine
 *  re-arrangement): the offered engines under Passive Discovery /
 *  Active Discovery, in nav order. Only the grouping changed — the
 *  offered set is unchanged (the continuous Deep Discovery
 *  collectors are still not offered; SNMP, already offered, stays),
 *  and no chain rule or default changed. Nmap is not in
 *  ENGINE_CONFIGS — it is the New Scan flow — so it carries its own
 *  title and description here. */
export const ENGINE_GROUPS: { label: string; slugs: string[] }[] = [
  { label: 'Passive Discovery', slugs: ['nmap', 'nikto', 'whatweb', 'prowler', 'snmp', 'masscan', 'zmap', 'harvester', 'amass', 'subfinder', 'massdns'] },
  { label: 'Active Discovery', slugs: ['gobuster', 'ffuf'] },
]

const ENGINE_TITLES: Record<string, { title: string; desc: string }> = {
  nmap: { title: 'Nmap', desc: 'Port and service scan — the thorough one, host by host' },
}

function engineTitle(slug: string): string {
  return ENGINE_TITLES[slug]?.title ?? ENGINE_CONFIGS[slug]?.title ?? slug
}

function engineDesc(slug: string): string {
  return ENGINE_TITLES[slug]?.desc ?? ENGINE_CONFIGS[slug]?.subtitle ?? ''
}

/** Live timings from brief §0, for the pre-run estimate. Per-host
 *  figures multiply by the host count; fixed figures are per run.
 *  Masscan / ZMap come from estimateScan instead (hosts × ports ÷ rate). */
const STAGE_SECONDS: Record<string, { perHost?: number; fixed?: number }> = {
  harvester: { fixed: 50 },
  amass: { fixed: 180 },
  subfinder: { fixed: 60 },
  massdns: { fixed: 10 },
  nmap: { perHost: 2 },
  whatweb: { perHost: 4 },
  nikto: { perHost: 25 },
  gobuster: { perHost: 1 },
  ffuf: { perHost: 1 },
  snmp: { perHost: 10 },
  prowler: { fixed: 600 },
}

/**
 * Parallel auto-groups (brief §2.2). Stages in one group start
 * together; groups run in order. The user can only change the
 * grouping by switching to sequential mode — there is no manual
 * grouping editor in v1.
 */
export function parallelGroups(selected: string[]): { groups: string[][]; notes: string[] } {
  const has = (s: string) => selected.includes(s)
  const groups: string[][] = []
  const notes: string[] = []
  const osint = ['harvester', 'subfinder', 'amass'].filter(has)
  if (osint.length) groups.push(osint)
  if (has('prowler')) {
    groups.push(['prowler'])
    notes.push('Prowler runs on its own — it checks a cloud account, not these hosts.')
  }
  if (has('massdns')) {
    groups.push(['massdns'])
    if (osint.length) notes.push('massdns runs after the subdomain tools — it needs the names they found.')
  }
  const fast = ['masscan', 'zmap'].filter(has)
  if (fast.length) {
    groups.push([fast[0]])
    if (fast.length === 2) {
      groups.push([fast[1]])
      notes.push(`${engineTitle(fast[1])} runs after ${engineTitle(fast[0])} finishes — two fast scanners at once can flood the local network.`)
    }
  }
  if (has('nmap')) groups.push(['nmap'])
  const web = ['whatweb', 'nikto', 'gobuster', 'ffuf'].filter(has)
  if (web.length) {
    // Web tools against the same host run one after another even in
    // parallel mode (brief §2.2) — each gets its own group. SNMP is
    // safe alongside WhatWeb (different protocols, light traffic).
    const first = web[0]
    const firstGroup = has('snmp') && first === 'whatweb' ? ['whatweb', 'snmp'] : [first]
    groups.push(firstGroup)
    if (has('snmp') && first === 'whatweb') notes.push('SNMP runs alongside WhatWeb — different protocols, light traffic.')
    for (const w of web.slice(1)) groups.push([w])
    if (web.length > 1) notes.push('Website tools run one after another against the same host — together they would swamp it.')
    if (has('snmp') && first !== 'whatweb') groups.push(['snmp'])
  } else if (has('snmp')) {
    groups.push(['snmp'])
  }
  return { groups, notes }
}

function defaultOptionsFor(slug: string): Record<string, unknown> {
  const config: EngineConfig | undefined = ENGINE_CONFIGS[slug]
  const out: Record<string, unknown> = {}
  if (slug === 'masscan') {
    out.ports = config?.defaultPorts ?? '1-1024'
    out.rate = config?.defaultRate ?? '100'
    return out
  }
  if (slug === 'zmap') {
    out.ports = config?.defaultPorts ?? '22'
    out.rate = config?.defaultRate ?? '10000'
    return out
  }
  for (const f of config?.fields ?? []) {
    if (f.defaultValue !== undefined) out[f.key] = f.defaultValue
  }
  return out
}

const DEFAULT_SELECTED = ['harvester', 'subfinder', 'massdns', 'masscan', 'nmap', 'whatweb', 'nikto', 'gobuster', 'snmp']

export default function MasterScan() {
  const navigate = useNavigate()
  const { push } = useToast()
  const { hasPermission, roleName } = usePermissions()
  const canRun = hasPermission('masterscan.run')
  const canDelete = hasPermission('masterscan.delete')
  const isSuperadmin = roleName === 'superadmin'
  const canVuln = hasPermission('vuln.run')
  const canZap = hasPermission('pentest.zap')
  const canMsCheck = hasPermission('pentest.metasploit.check')

  const [name, setName] = useState('')
  const [targetsText, setTargetsText] = useState('')
  const [mode, setMode] = useState<MasterMode>('smart')
  const [selected, setSelected] = useState<string[]>([...DEFAULT_SELECTED])
  /** Sequential-mode order (up/down arrows). Kept in step with the
   *  selection; other modes use the canonical order. */
  const [order, setOrder] = useState<string[]>([...DEFAULT_SELECTED])
  const [options, setOptions] = useState<Record<string, Record<string, unknown>>>(() => {
    const init: Record<string, Record<string, unknown>> = {}
    for (const slug of CANONICAL_ORDER) init[slug] = defaultOptionsFor(slug)
    return init
  })
  // Nmap row: the sub-stage checkboxes, exactly as New Scan does
  // them (Nuclei, ZAP, Metasploit-check, default creds, seed
  // discovery). Metasploit prove/full are never offered here.
  const [nmapPorts, setNmapPorts] = useState('')
  const [nmapVuln, setNmapVuln] = useState(true)
  const [nmapZap, setNmapZap] = useState(true)
  const [nmapCreds, setNmapCreds] = useState(true)
  const [nmapMsCheck, setNmapMsCheck] = useState(false)
  const [nmapSeed, setNmapSeed] = useState(false)
  const [fastScanner, setFastScanner] = useState<'masscan' | 'zmap'>('masscan')
  const [handoffs, setHandoffs] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {}
    for (const r of HANDOFF_RULES) init[r.id] = r.defaultOn
    return init
  })
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [engineStates, setEngineStates] = useState<EngineInfo[] | null>(null)
  const [credentials, setCredentials] = useState<EngineCredential[] | null>(null)
  const [masterEnabled, setMasterEnabled] = useState<boolean | null>(null)
  const [validation, setValidation] = useState<ValidateTargetsResponse | null>(null)
  const [validating, setValidating] = useState(false)
  const [validateError, setValidateError] = useState('')
  const [busy, setBusy] = useState(false)
  const [createError, setCreateError] = useState('')
  const [runs, setRuns] = useState<MasterRun[]>([])
  const [runsLoading, setRunsLoading] = useState(true)
  const [runsError, setRunsError] = useState('')
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [bulkConfirm, setBulkConfirm] = useState(false)
  const [bulkBusy, setBulkBusy] = useState(false)

  const loadRuns = useCallback(async () => {
    try {
      const list = await listMasterScans({ limit: 50 })
      setRuns(list)
      setSelectedIds((prev) => {
        const live = new Set(list.map((r) => String(r.id)))
        return new Set([...prev].filter((id) => live.has(id)))
      })
      setRunsError('')
    } catch (e) {
      setRunsError(getErrorMessage(e))
    } finally {
      setRunsLoading(false)
    }
  }, [])

  useEffect(() => {
    listEngines().then(setEngineStates).catch(() => setEngineStates([]))
    listEngineCredentials().then(setCredentials).catch(() => setCredentials([]))
    api
      .get<Record<string, string>>('/settings')
      .then((s) => setMasterEnabled(String(s.masterscan_enabled) !== 'false'))
      .catch(() => setMasterEnabled(null))
    void loadRuns()
  }, [loadRuns])

  // A disabled engine is unchecked and uncheckable (brief §3): once
  // GET /engines answers, drop any picked engine it reports disabled
  // — same for Prowler once the credential list answers with no cloud
  // credential. (Before the lists answer, everything shows enabled —
  // the same no-flash principle as the nav.)
  useEffect(() => {
    if (!engineStates) return
    const disabled = new Set(engineStates.filter((e) => !e.enabled).map((e) => e.slug))
    const hasCloud = (credentials ?? []).some((c) => c.kind === 'prowler_aws' || c.kind === 'prowler_azure' || c.kind === 'prowler_gcp')
    if (credentials !== null && !hasCloud) disabled.add('prowler')
    if (disabled.size === 0) return
    setSelected((prev) => prev.filter((s) => !disabled.has(s)))
    setOrder((prev) => prev.filter((s) => !disabled.has(s)))
  }, [engineStates, credentials])

  const engineEnabled = (slug: string): boolean => {
    if (slug === 'nmap') return true
    if (!engineStates) return true
    const row = engineStates.find((e) => e.slug === slug)
    return row ? row.enabled : true
  }
  const hasCloudCredential = (credentials ?? []).some((c) => c.kind === 'prowler_aws' || c.kind === 'prowler_azure' || c.kind === 'prowler_gcp')
  /** Why an engine cannot be picked, or null when it can. */
  const unavailableReason = (slug: string): string | null => {
    if (slug === 'prowler' && credentials !== null && !hasCloudCredential) {
      return 'Needs a cloud credential — add one in Settings → Credentials first.'
    }
    if (!engineEnabled(slug)) return 'Disabled in Settings.'
    return null
  }
  const runPermFor = (slug: string): string => (slug === 'nmap' ? 'scans.create' : `${slug}.run`)
  const canRunEngine = (slug: string): boolean => hasPermission(runPermFor(slug))

  const targetList = useMemo(() => splitTargets(targetsText), [targetsText])
  const hostCount = validation?.total_hosts ?? countHosts(targetList)
  const hasDomain = validation ? validation.entries.some((e) => ['domain', 'fqdn', 'wildcard'].includes(e.kind)) : targetList.some((t) => /[a-zA-Z]/.test(t) && !/^\d+\.\d+\.\d+\.\d+/.test(t))

  function toggleEngine(slug: string) {
    if (unavailableReason(slug) || !canRunEngine(slug)) return
    const isOn = selected.includes(slug)
    let next = isOn ? selected.filter((s) => s !== slug) : [...selected, slug]
    if (!isOn && mode === 'smart' && (slug === 'masscan' || slug === 'zmap')) {
      // In smart mode the fast-scanner radio is the choice: picking
      // the other fast scanner swaps it in, so both never run at once.
      const other = slug === 'masscan' ? 'zmap' : 'masscan'
      next = next.filter((s) => s !== other)
      setFastScanner(slug)
    }
    const ordered = CANONICAL_ORDER.filter((s) => next.includes(s))
    setSelected(ordered)
    setOrder((prev) => {
      const merged = [...prev.filter((s) => ordered.includes(s)), ...ordered.filter((s) => !prev.includes(s))]
      return CANONICAL_ORDER.filter((s) => merged.includes(s))
    })
  }

  function moveEngine(slug: string, dir: -1 | 1) {
    setOrder((prev) => {
      const idx = prev.indexOf(slug)
      const to = idx + dir
      if (idx < 0 || to < 0 || to >= prev.length) return prev
      const next = [...prev]
      ;[next[idx], next[to]] = [next[to], next[idx]]
      return next
    })
  }

  function setModeAndKeepSelection(m: MasterMode) {
    setMode(m)
    if (m === 'smart' && selected.includes('masscan') && selected.includes('zmap')) {
      // Both fast scanners picked: the radio decides. Keep the radio's
      // pick, drop the other — two fast scanners at once can flood the
      // local network (brief §2.2).
      const drop = fastScanner === 'masscan' ? 'zmap' : 'masscan'
      setSelected((prev) => prev.filter((s) => s !== drop))
      setOrder((prev) => prev.filter((s) => s !== drop))
    }
  }

  function setFastScannerChoice(choice: 'masscan' | 'zmap') {
    setFastScanner(choice)
    if (mode === 'smart') {
      const other = choice === 'masscan' ? 'zmap' : 'masscan'
      setSelected((prev) => (prev.includes(choice) ? prev.filter((s) => s !== other) : prev))
      setOrder((prev) => prev.filter((s) => s !== other))
    }
  }

  function setOption(slug: string, key: string, value: string | number | boolean | string[]) {
    setOptions((prev) => ({ ...prev, [slug]: { ...prev[slug], [key]: value } }))
  }

  async function validateTargets() {
    if (targetList.length === 0) {
      setValidateError('Enter at least one target first.')
      return
    }
    setValidating(true)
    setValidateError('')
    try {
      const res = await api.post<ValidateTargetsResponse>('/scans/validate', { targets: targetList })
      setValidation(res)
    } catch (e) {
      setValidation(null)
      setValidateError(getErrorMessage(e))
    } finally {
      setValidating(false)
    }
  }

  /** Pre-run estimate (brief §3.7). Sweep maths reuses scanEstimate;
   *  other stages use the live timings in brief §0. Everything is
   *  labelled ≈ — the smart chain's fan-out is unknown until OSINT
   *  answers, so smart mode shows a range. */
  const estimate = useMemo(() => {
    if (selected.length === 0) return null
    const sweepSlug = selected.includes(fastScanner) ? fastScanner : selected.includes('masscan') ? 'masscan' : selected.includes('zmap') ? 'zmap' : null
    const sweepRate = sweepSlug ? (options[sweepSlug]?.rate as string | number | undefined) : null
    const sweep = sweepSlug
      ? estimateScan(targetList, String(options[sweepSlug]?.ports ?? ''), sweepRate, ENGINE_CONFIGS[sweepSlug]?.defaultRate ?? null, hostCount)
      : null
    const sweepSeconds = sweep?.seconds ?? null
    let fixedSum = 0
    let perHostSum = 0
    let unknown = false
    for (const slug of selected) {
      if (slug === 'masscan' || slug === 'zmap') continue
      const s = STAGE_SECONDS[slug]
      if (!s) continue
      if (s.fixed !== undefined) fixedSum += s.fixed
      if (s.perHost !== undefined) {
        if (hostCount !== null) perHostSum += s.perHost * hostCount
        else unknown = true
      }
    }
    const sweepPart = sweepSeconds ?? 0
    if (sweepSlug && sweepSeconds === null) unknown = true
    const sequentialTotal = fixedSum + perHostSum + sweepPart
    const osintSum = ['harvester', 'subfinder', 'amass', 'massdns']
      .filter((s) => selected.includes(s))
      .reduce((acc, s) => acc + (STAGE_SECONDS[s]?.fixed ?? 0), 0)
    const nmapPart = selected.includes('nmap') && hostCount !== null ? (STAGE_SECONDS.nmap.perHost ?? 0) * hostCount : 0
    const smartMin = osintSum + sweepPart + nmapPart
    const groups = parallelGroups(selected)
    const groupSums = groups.groups.map((g) => {
      let sum = 0
      for (const slug of g) {
        if (slug === 'masscan' || slug === 'zmap') sum += sweepSeconds ?? 0
        else {
          const s = STAGE_SECONDS[slug]
          if (!s) continue
          if (s.fixed !== undefined) sum += s.fixed
          if (s.perHost !== undefined && hostCount !== null) sum += s.perHost * hostCount
        }
      }
      return sum
    })
    const parallelTotal = groupSums.length ? Math.max(...groupSums) : 0
    return { sweep, sweepSlug, sequentialTotal, smartMin, smartMax: sequentialTotal, parallelTotal, unknown, groups }
  }, [selected, fastScanner, options, targetList, hostCount])

  const planOrder = mode === 'sequential' ? order.filter((s) => selected.includes(s)) : CANONICAL_ORDER.filter((s) => selected.includes(s))

  async function create() {
    if (targetList.length === 0) {
      setCreateError('Enter at least one target.')
      return
    }
    if (selected.length === 0) {
      setCreateError('Pick at least one tool to run.')
      return
    }
    if (validation && !validation.allowed) {
      setCreateError((validation.errors ?? []).join('; ') || 'These targets are not allowed.')
      return
    }
    setBusy(true)
    setCreateError('')
    try {
      const engineOptions: Record<string, Record<string, unknown>> = {}
      for (const slug of planOrder) {
        if (slug === 'nmap') {
          engineOptions.nmap = {
            scan_type: 'service',
            ...(nmapPorts.trim() ? { ports: nmapPorts.trim() } : {}),
            vulnerability_scan: nmapVuln,
            zap_scan: nmapZap,
            default_creds_check: nmapCreds,
            metasploit_checks: nmapMsCheck,
            ...(nmapMsCheck ? { metasploit_mode: 'check' } : {}),
            snmp_discovery: nmapSeed,
          }
          continue
        }
        const raw = options[slug] ?? {}
        const cleaned: Record<string, unknown> = {}
        for (const [k, v] of Object.entries(raw)) {
          if (v === '' || v === undefined) continue
          cleaned[k] = v
        }
        engineOptions[slug] = cleaned
      }
      const run = await createMasterScan({
        name: name.trim() || undefined,
        targets: targetList,
        mode,
        engines: planOrder,
        engine_options: engineOptions,
        fast_scanner: selected.includes('masscan') || selected.includes('zmap') ? fastScanner : undefined,
        ...(mode === 'smart' ? { handoffs } : {}),
      })
      push('success', 'Master scan started')
      navigate(`/master-scans/${run.id}`)
    } catch (e) {
      setCreateError(getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  async function bulkDelete() {
    if (selectedIds.size === 0) return
    setBulkBusy(true)
    try {
      const res = await bulkDeleteMasterScans([...selectedIds])
      push('success', `Deleted ${res.deleted} master scan${res.deleted === 1 ? '' : 's'}`)
      setSelectedIds(new Set())
      void loadRuns()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  function renderField(slug: string, f: EngineField) {
    const value = options[slug]?.[f.key]
    const id = `master-${slug}-${f.key}`
    if (f.kind === 'checkbox') {
      return (
        <label key={f.key} className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={Boolean(value)} onChange={(e) => setOption(slug, f.key, e.target.checked)} />
          <span>
            {f.label}
            {f.help && <span className="block text-xs text-slate-500 dark:text-slate-400">{f.help}</span>}
          </span>
        </label>
      )
    }
    if (f.kind === 'select') {
      return (
        <div key={f.key}>
          <label htmlFor={id} className="mb-1 block text-sm font-medium">{f.label}</label>
          <select id={id} className={inputCls} value={String(value ?? '')} onChange={(e) => setOption(slug, f.key, e.target.value)}>
            {(f.options || []).map((o) => (
              <option key={o.value} value={o.value}>{o.label}</option>
            ))}
          </select>
          {f.help && <p className="mt-1 text-xs text-slate-500">{f.help}</p>}
        </div>
      )
    }
    if (f.kind === 'sources') {
      const cur = (Array.isArray(value) ? value : []) as string[]
      return (
        <div key={f.key}>
          <span className="mb-1 block text-sm font-medium">{f.label}</span>
          <div className="flex flex-wrap gap-2">
            {(f.options || []).map((o) => {
              const on = cur.includes(o.value)
              return (
                <label key={o.value} className={`cursor-pointer rounded-full border px-3 py-1 text-xs ${on ? 'border-teal-600 bg-teal-600/10 text-teal-700 dark:text-teal-300' : 'border-slate-300 text-slate-600 dark:border-slate-600 dark:text-slate-300'}`}>
                  <input type="checkbox" className="sr-only" checked={on} onChange={() => setOption(slug, f.key, on ? cur.filter((c) => c !== o.value) : [...cur, o.value])} />
                  {o.label}
                </label>
              )
            })}
          </div>
          {f.help && <p className="mt-1 text-xs text-slate-500">{f.help}</p>}
        </div>
      )
    }
    if (f.kind === 'credential_set') {
      const rows = (credentials ?? []).filter((c) => !f.credentialKinds || f.credentialKinds.includes(c.kind))
      return (
        <div key={f.key}>
          <label htmlFor={id} className="mb-1 block text-sm font-medium">{f.label}</label>
          <select id={id} className={inputCls} value={String(value ?? '')} onChange={(e) => setOption(slug, f.key, e.target.value)}>
            <option value="">— Pick a credential set —</option>
            {rows.map((c) => (
              <option key={c.id} value={c.id}>{c.name} ({c.provider})</option>
            ))}
          </select>
          {f.help && <p className="mt-1 text-xs text-slate-500">{f.help}</p>}
        </div>
      )
    }
    if (f.kind === 'textarea') {
      return (
        <div key={f.key}>
          <label htmlFor={id} className="mb-1 block text-sm font-medium">{f.label}</label>
          <textarea id={id} className={inputCls} rows={f.rows ?? 3} value={String(value ?? '')} onChange={(e) => setOption(slug, f.key, e.target.value)} placeholder={f.placeholder} />
          {f.help && <p className="mt-1 text-xs text-slate-500">{f.help}</p>}
        </div>
      )
    }
    return (
      <div key={f.key}>
        <label htmlFor={id} className="mb-1 block text-sm font-medium">{f.label}</label>
        <input
          id={id}
          type={f.kind === 'number' ? 'number' : 'text'}
          className={inputCls}
          value={String(value ?? '')}
          onChange={(e) => setOption(slug, f.key, e.target.value)}
          placeholder={f.placeholder}
        />
        {f.help && <p className="mt-1 text-xs text-slate-500">{f.help}</p>}
      </div>
    )
  }

  function renderEngineOptions(slug: string) {
    if (slug === 'nmap') {
      return (
        <div className="mt-3 space-y-3 border-t border-slate-200 pt-3 dark:border-slate-700">
          <Field label="Ports" htmlFor="master-nmap-ports" hint="Leave blank to scan the ports the fast scanner found (or the usual ports when there was no fast scan).">
            <input id="master-nmap-ports" className={inputCls} value={nmapPorts} onChange={(e) => setNmapPorts(e.target.value)} placeholder="e.g. 22,80,443" />
          </Field>
          <p className="text-sm font-medium">Inside the Nmap step</p>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={nmapVuln} disabled={!canVuln} onChange={(e) => setNmapVuln(e.target.checked)} />
            <span>
              Include vulnerability scan (Nuclei)
              <span className="block text-xs text-slate-500 dark:text-slate-400">Runs Nuclei checks against discovered services. Findings appear on the Vulnerabilities page.</span>
              {!canVuln && <span className="mt-1 block"><PermissionNote permission="vuln.run" action="running vulnerability scans" /></span>}
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={nmapCreds} disabled={!canVuln} onChange={(e) => setNmapCreds(e.target.checked)} />
            <span>
              Default credential check
              <span className="block text-xs text-slate-500 dark:text-slate-400">Tries a small set of well-known default logins (at most 3 attempts per service, never a brute-force) on services this scan discovers open.</span>
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={nmapZap} disabled={!canZap} onChange={(e) => setNmapZap(e.target.checked)} />
            <span>
              Check websites for common weaknesses (OWASP ZAP)
              <span className="block text-xs text-slate-500 dark:text-slate-400">Safe mode — reads your websites and runs a gentle baseline probe. It does not change anything on the target.</span>
              {!canZap && <span className="mt-1 block"><PermissionNote permission="pentest.zap" action="running ZAP website checks" /></span>}
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={nmapMsCheck} disabled={!canMsCheck} onChange={(e) => setNmapMsCheck(e.target.checked)} />
            <span>
              Metasploit check — safe probe only
              <span className="block text-xs text-slate-500 dark:text-slate-400">Just probes whether a weakness exists. Changes nothing on the target. Proving or full exploitation is never part of a master scan.</span>
              {!canMsCheck && <span className="mt-1 block"><PermissionNote permission="pentest.metasploit.check" action="running Metasploit exploit checks" /></span>}
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={nmapSeed} onChange={(e) => setNmapSeed(e.target.checked)} />
            <span>
              Seed discovery — learn neighbours over SNMP
              <span className="block text-xs text-slate-500 dark:text-slate-400">Asks discovered devices for their neighbour tables. Only runs where SNMP answers, and only when the chain’s seed rule fires.</span>
            </span>
          </label>
        </div>
      )
    }
    if (slug === 'masscan' || slug === 'zmap') {
      const config = ENGINE_CONFIGS[slug]
      return (
        <div className="mt-3 grid gap-4 border-t border-slate-200 pt-3 sm:grid-cols-2 dark:border-slate-700">
          <Field label="Ports" htmlFor={`master-${slug}-ports`} hint={slug === 'zmap' ? 'ZMap scans exactly one port per run — that is how it is so fast.' : 'Port list or range, e.g. 22,80,443 or 1-1024.'}>
            <input id={`master-${slug}-ports`} className={inputCls} value={String(options[slug]?.ports ?? '')} onChange={(e) => setOption(slug, 'ports', e.target.value)} placeholder={config?.defaultPorts} />
          </Field>
          <Field label="Rate (packets/sec)" htmlFor={`master-${slug}-rate`} hint="Leave blank for the tool’s own default. No cap is applied.">
            <input id={`master-${slug}-rate`} className={inputCls} inputMode="decimal" value={String(options[slug]?.rate ?? '')} onChange={(e) => setOption(slug, 'rate', e.target.value)} placeholder={config?.defaultRate} />
          </Field>
        </div>
      )
    }
    const config = ENGINE_CONFIGS[slug]
    if (!config || config.fields.length === 0) return null
    // SNMP communities are secrets: they travel to the scanner only
    // for a single run and are never stored on a run row (brief
    // §1.3), so the master plan must not carry them. The stage
    // re-reads the saved communities from Settings instead.
    const fields = config.fields.filter((f) => !(slug === 'snmp' && f.key === 'communities'))
    return (
      <div className="mt-3 space-y-3 border-t border-slate-200 pt-3 dark:border-slate-700">
        {slug === 'snmp' && (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Community strings come from Settings → Credentials (saved communities) — type them there, not here. Tick “Also use saved communities” below and the stage will use them.
          </p>
        )}
        <div className="grid gap-4 sm:grid-cols-2">{fields.map((f) => renderField(slug, f))}</div>
      </div>
    )
  }

  const disabledNote = masterEnabled === false
    ? 'Master Scan is switched off — turn it on in Settings first.'
    : null

  return (
    <div>
      <PageHeader
        title="Master Scan"
        sub="Run every tool in turn against your targets — one scan, one report"
        actions={<HelpGuideLink guideId="master-scan" />}
      />

      {disabledNote && (
        <p className="mb-4 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="alert">
          {disabledNote}
        </p>
      )}
      {createError && <ErrorBox message={createError} />}

      <Card className="p-6">
        <Field label="Name (optional)" htmlFor="master-name">
          <input id="master-name" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Office LAN full sweep" />
        </Field>

        <Field
          label="Targets"
          htmlFor="master-targets"
          hint="One per line: IP, CIDR, range, hostname or domain. A domain runs the subdomain tools first and their results seed the port sweep."
        >
          <textarea
            id="master-targets"
            className={inputCls}
            rows={4}
            value={targetsText}
            onChange={(e) => { setTargetsText(e.target.value); setValidation(null) }}
            placeholder={'192.168.1.0/24\nexample.com'}
          />
        </Field>
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <Button variant="secondary" onClick={() => void validateTargets()} disabled={validating || targetList.length === 0}>
            {validating ? 'Checking…' : 'Validate'}
          </Button>
          {validateError && <span className="text-sm text-red-600 dark:text-red-400" role="alert">{validateError}</span>}
          {validation && (
            <span className={`text-sm ${validation.allowed ? 'text-teal-700 dark:text-teal-300' : 'text-red-600 dark:text-red-400'}`}>
              {validation.allowed ? (
                <>
                  {scopeSummary(validation)} — {validation.total_hosts} host{validation.total_hosts === 1 ? '' : 's'}
                  {hasDomain
                    ? ' · A domain was given, so the subdomain tools run first and their results seed the port sweep.'
                    : ' · No domain given, so the subdomain tools will be skipped.'}
                </>
              ) : (
                (validation.errors ?? []).join('; ') || 'These targets are not allowed.'
              )}
            </span>
          )}
        </div>

        <fieldset className="mb-6">
          <legend className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">How should the tools run?</legend>
          <div className="grid gap-2 md:grid-cols-3">
            {MODE_CARDS.map((m) => (
              <button
                key={m.value}
                type="button"
                onClick={() => setModeAndKeepSelection(m.value)}
                className={`rounded-lg border p-3 text-left ${mode === m.value ? 'border-teal-600 bg-teal-50 dark:bg-teal-950' : 'border-slate-200 hover:border-slate-400 dark:border-slate-700'}`}
                aria-pressed={mode === m.value}
              >
                <span className="block text-sm font-medium">{m.label}</span>
                <span className="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">{m.desc}</span>
              </button>
            ))}
          </div>
        </fieldset>

        <fieldset className="mb-6">
          <legend className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Which tools should run?</legend>
          <p className="mb-3 text-xs text-slate-500 dark:text-slate-400">
            Deep Discovery tools (neighbours, WMI, LAN sweep, banners, flow and the rest) are not listed — they watch
            continuously and are not run as steps of a scan.
          </p>
          {ENGINE_GROUPS.map((group) => (
            <div key={group.label} className="mb-4">
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">{group.label}</h3>
              <div className="space-y-2">
                {group.slugs.map((slug) => {
                  const reason = unavailableReason(slug)
                  const allowed = canRunEngine(slug)
                  const checked = selected.includes(slug)
                  const isOpen = expanded.has(slug)
                  return (
                    <div key={slug} className="rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                      <label className={`flex items-start gap-2 text-sm ${reason || !allowed ? 'opacity-60' : ''}`}>
                        <input
                          type="checkbox"
                          className="mt-0.5 h-4 w-4 accent-teal-600"
                          checked={checked}
                          disabled={!!reason || !allowed}
                          onChange={() => toggleEngine(slug)}
                        />
                        <span className="min-w-0 flex-1">
                          <span className="font-medium">{engineTitle(slug)}</span>
                          <span className="block text-xs text-slate-500 dark:text-slate-400">{engineDesc(slug)}</span>
                          {reason && <span className="mt-0.5 block text-xs font-medium text-slate-500 dark:text-slate-400">{reason}</span>}
                          {!reason && !allowed && (
                            <span className="mt-1 block"><PermissionNote permission={runPermFor(slug)} action={`running ${engineTitle(slug)}`} /></span>
                          )}
                        </span>
                      </label>
                      {checked && (
                        <div className="mt-2">
                          <button type="button" className="text-xs font-medium text-teal-600 hover:underline" onClick={() => setExpanded((prev) => {
                            const next = new Set(prev)
                            if (next.has(slug)) next.delete(slug)
                            else next.add(slug)
                            return next
                          })} aria-expanded={isOpen}>
                            {isOpen ? 'Hide options' : 'Options'}
                          </button>
                          {isOpen && renderEngineOptions(slug)}
                        </div>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          ))}
        </fieldset>

        {mode === 'sequential' && selected.length > 0 && (
          <div className="mb-6">
            <h3 className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Run order</h3>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">Use the arrows to change the order. Each tool runs only after the one above it finishes.</p>
            <ol className="space-y-1">
              {planOrder.map((slug, i) => (
                <li key={slug} className="flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                  <span className="w-6 shrink-0 text-xs text-slate-500">{i + 1}.</span>
                  <span className="min-w-0 flex-1 font-medium">{engineTitle(slug)}</span>
                  <button type="button" aria-label={`Move ${engineTitle(slug)} up`} disabled={i === 0} onClick={() => moveEngine(slug, -1)} className="rounded px-2 py-1 text-slate-600 hover:bg-slate-100 disabled:opacity-30 dark:text-slate-300 dark:hover:bg-slate-800">↑</button>
                  <button type="button" aria-label={`Move ${engineTitle(slug)} down`} disabled={i === planOrder.length - 1} onClick={() => moveEngine(slug, 1)} className="rounded px-2 py-1 text-slate-600 hover:bg-slate-100 disabled:opacity-30 dark:text-slate-300 dark:hover:bg-slate-800">↓</button>
                </li>
              ))}
            </ol>
          </div>
        )}

        {mode === 'parallel' && selected.length > 0 && estimate && (
          <div className="mb-6">
            <h3 className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Running groups</h3>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              Tools in one group start together; groups run in order. Up to 3 tools run at once — the rest queue behind
              other scans too, since every tool shares the same 3 scan slots.
            </p>
            <ol className="space-y-1">
              {estimate.groups.groups.map((g, i) => (
                <li key={i} className="rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                  <span className="font-medium">Group {i + 1}: </span>
                  {g.map((s) => engineTitle(s)).join(' + ')}
                </li>
              ))}
            </ol>
            {estimate.groups.notes.map((n, i) => (
              <p key={i} className="mt-2 text-xs text-slate-500 dark:text-slate-400">{n}</p>
            ))}
          </div>
        )}

        {mode === 'smart' && (
          <div className="mb-6">
            <h3 className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Fast scanner</h3>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              The chain sweeps ports with one fast scanner. Picking both is refused — two fast scanners at once can
              flood the local network.
            </p>
            <div className="flex flex-wrap gap-4" role="radiogroup" aria-label="Fast scanner">
              {(['masscan', 'zmap'] as const).map((choice) => (
                <label key={choice} className="flex items-center gap-2 text-sm font-medium">
                  <input
                    type="radio"
                    name="fast-scanner"
                    className="h-4 w-4 accent-teal-600"
                    checked={fastScanner === choice}
                    onChange={() => setFastScannerChoice(choice)}
                  />
                  {engineTitle(choice)}
                </label>
              ))}
            </div>
            {selected.includes('masscan') && selected.includes('zmap') && (
              <p className="mt-2 text-xs text-amber-700 dark:text-amber-300">
                Both fast scanners are picked, but only {engineTitle(fastScanner)} will run — switch to “One by one” to run both, one after the other.
              </p>
            )}

            <h3 className="mb-2 mt-6 text-sm font-medium text-slate-700 dark:text-slate-300">Hand-offs — what each result triggers</h3>
            <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
              The chain follows these rules in order. The run page shows which rules fired, what they passed on, and
              which did not fire and why.
            </p>
            <div className="space-y-2">
              {HANDOFF_RULES.map((rule) => (
                <label key={rule.id} className="flex items-start gap-2 rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-700">
                  <input
                    type="checkbox"
                    className="mt-0.5 h-4 w-4 accent-teal-600"
                    checked={handoffs[rule.id] ?? rule.defaultOn}
                    onChange={(e) => setHandoffs((prev) => ({ ...prev, [rule.id]: e.target.checked }))}
                  />
                  <span>
                    <span className="font-medium">{rule.name}</span>
                    <span className="block text-xs text-slate-500 dark:text-slate-400">{rule.note}</span>
                  </span>
                </label>
              ))}
            </div>
            <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
              Not part of a master scan in this version: Prowler (needs a cloud credential), Wifite and
              NetExec. BloodHound is built, but rule R20 is off — it is not a master-scan stage, so run it
              from its own page.
            </p>
          </div>
        )}

        {estimate && selected.length > 0 && (
          <div className="mb-6 rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm dark:border-slate-700 dark:bg-slate-800">
            <h3 className="font-medium">Estimate — approximate</h3>
            {estimate.sweep && estimate.sweep.packets !== null && estimate.sweep.rate !== null && estimate.sweep.seconds !== null ? (
              <p className="mt-1">
                ≈{estimate.sweep.packets.toLocaleString('en-GB')} packets at {estimate.sweep.rate.toLocaleString('en-GB')}/sec for the port sweep — {formatApproxDuration(estimate.sweep.seconds)}
              </p>
            ) : estimate.sweepSlug ? (
              <p className="mt-1">Couldn’t work out the port sweep time — check the targets and ports, or use Validate for hostnames.</p>
            ) : null}
            <p className="mt-1">
              {mode === 'sequential' && <>Estimated total {estimate.unknown ? 'at least ' : ''}≈{formatApproxDuration(estimate.sequentialTotal).replace(/^about /, '')}</>}
              {mode === 'parallel' && <>Estimated total {estimate.unknown ? 'at least ' : ''}≈{formatApproxDuration(estimate.parallelTotal).replace(/^about /, '')} (longest group; queuing behind other scans can add time)</>}
              {mode === 'smart' && (
                <>
                  Estimated total ≈{formatApproxDuration(estimate.smartMin).replace(/^about /, '')}–{formatApproxDuration(estimate.smartMax).replace(/^about /, '')}
                  {estimate.unknown ? ' — the top end is unknown until the subdomain tools answer, so it depends on what they find' : ' — the range is the chain’s fan-out: the low end is the tools that always run, the high end is everything picked'}
                </>
              )}
            </p>
            {estimate.sequentialTotal > 3600 && (
              <p className="mt-1 text-amber-700 dark:text-amber-300">This will take over an hour — you can cancel at any point and keep the results so far.</p>
            )}
            {hostCount !== null && hostCount > 256 && (
              <p className="mt-1 text-amber-700 dark:text-amber-300">This covers {hostCount.toLocaleString('en-GB')} hosts — the chain fans out per host, so this will take a while.</p>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={() => void create()} disabled={busy || !canRun || masterEnabled === false || selected.length === 0 || targetList.length === 0}>
            {busy ? 'Starting…' : 'Start master scan'}
          </Button>
          {!canRun && <PermissionNote permission="masterscan.run" action="running master scans" />}
          {masterEnabled === false && <span className="text-xs text-slate-500">Master Scan is switched off in Settings.</span>}
        </div>
      </Card>

      <Card className="mt-6">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 p-5 dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold">Past master scans</h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">Every run, newest first. Open one to see its stages, the rules that fired, and its combined report.</p>
          </div>
          {isSuperadmin && canDelete && selectedIds.size > 0 && (
            <Button variant="danger" onClick={() => setBulkConfirm(true)} disabled={bulkBusy}>
              Delete {selectedIds.size} selected
            </Button>
          )}
        </div>
        {runsLoading ? (
          <p className="p-5 text-sm text-slate-500">Loading master scans…</p>
        ) : runsError ? (
          <div className="p-5"><ErrorBox message={runsError} onRetry={() => void loadRuns()} /></div>
        ) : runs.length === 0 ? (
          <EmptyState title="No master scans yet" sub="Start one above — it runs every tool in turn and reports on the whole run." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  {isSuperadmin && canDelete && <th className="px-4 py-3"><span className="sr-only">Select</span></th>}
                  <th className="px-4 py-3">Name</th>
                  <th className="px-4 py-3">Targets</th>
                  <th className="px-4 py-3">Mode</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Time</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((run) => {
                  const targets = Array.isArray(run.targets) ? run.targets.join(', ') : String(run.targets ?? '')
                  return (
                    <tr key={String(run.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                      {isSuperadmin && canDelete && (
                        <td className="px-4 py-3">
                          <input
                            type="checkbox"
                            aria-label={`Select master scan ${run.name || run.id}`}
                            className="h-4 w-4 accent-teal-600"
                            checked={selectedIds.has(String(run.id))}
                            onChange={(e) => setSelectedIds((prev) => {
                              const next = new Set(prev)
                              if (e.target.checked) next.add(String(run.id))
                              else next.delete(String(run.id))
                              return next
                            })}
                          />
                        </td>
                      )}
                      <td className="px-4 py-3">
                        <Link to={`/master-scans/${run.id}`} className="font-medium text-teal-600 hover:underline">
                          {run.name || `Master scan ${String(run.id).slice(0, 8)}`}
                        </Link>
                      </td>
                      <td className="max-w-xs truncate px-4 py-3 font-mono text-xs" title={targets}>{targets}</td>
                      <td className="px-4 py-3 capitalize">{run.mode}</td>
                      <td className="px-4 py-3"><Badge color={statusColor(run.status)}>{run.status}</Badge></td>
                      <td className="px-4 py-3 text-xs text-slate-500">
                        {formatDateTime(run.created_at)}
                        {run.elapsed_seconds !== undefined && run.elapsed_seconds !== null ? ` · ${formatDuration(run.elapsed_seconds)}` : ''}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <ConfirmDialog
        open={bulkConfirm}
        onClose={() => setBulkConfirm(false)}
        onConfirm={() => void bulkDelete()}
        title={`Delete ${selectedIds.size} master scan${selectedIds.size === 1 ? '' : 's'}?`}
        message="This deletes the master runs and their stage runs and results. Devices, ports and reports made from them are kept."
        confirmLabel="Delete"
      />
    </div>
  )
}

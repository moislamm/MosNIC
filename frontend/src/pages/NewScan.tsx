import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, asArray, getErrorMessage } from '../api/client'
import type { AssetClass, MetasploitMode, ScanProfile, ScanResolveResult, TagInfo } from '../api/types'
import { Button, Card, Field, inputCls, useToast } from '../components/ui'
import { PermissionNote } from '../components/Access'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { TargetBuilder, scopeSummary, useTargetValidation, type ValidationState } from '../components/TargetScope'

const SCAN_TYPES = [
  // "Quick" is a ping sweep (-sn) when no ports are entered — it discovers
  // hosts but scans no ports. Entering ports turns it into a port scan.
  { value: 'quick', label: 'Quick scan', desc: 'Ping sweep — host discovery only, no port scan unless ports are entered' },
  { value: 'full', label: 'Full scan', desc: 'All 65,535 ports with service detection' },
  { value: 'os', label: 'OS detection', desc: 'Operating system fingerprinting' },
  { value: 'service', label: 'Service detection', desc: 'Service and version detection' },
  { value: 'udp', label: 'UDP scan', desc: 'Top UDP ports (slower)' },
  { value: 'vuln', label: 'Vulnerability scripts', desc: 'NSE vulnerability scripts (--script vuln) + Nuclei vulnerability scan' },
  { value: 'custom', label: 'Custom', desc: 'Choose your own ports and options' },
]

const TIMINGS = [
  { value: 'T0', label: 'T0 — Paranoid' },
  { value: 'T1', label: 'T1 — Sneaky' },
  { value: 'T2', label: 'T2 — Polite' },
  { value: 'T3', label: 'T3 — Normal' },
  { value: 'T4', label: 'T4 — Aggressive' },
  { value: 'T5', label: 'T5 — Insane' },
]

/** Metasploit tiers, in plain language. Each card says what the test
 *  does and what it can do to the target — no jargon, no module paths
 *  (the backend exposes no module catalogue, so there is no per-module
 *  picker; the tier chooses the built-in checks). */
const METASPLOIT_TIERS: {
  value: MetasploitMode
  title: string
  what: string
  risk: string
  needsConfirm: boolean
}[] = [
  {
    value: 'check',
    title: 'Check only — safe',
    what: 'Just probes whether a weakness exists. Changes nothing on the target.',
    risk: 'Risk to target: none.',
    needsConfirm: false,
  },
  {
    value: 'prove',
    title: 'Try to prove it — standard',
    what: 'Attempts safe exploitation to confirm the weakness is real. May briefly disrupt the tested service. No data is destroyed.',
    risk: 'Risk to target: low — a service may briefly stop responding.',
    needsConfirm: true,
  },
  {
    value: 'full',
    title: 'Full test — advanced',
    what: 'Full exploitation, including opening sessions on the target and follow-up checks inside it. Can crash a service or device.',
    risk: 'Risk to target: high — only run against a target you can afford to disrupt.',
    needsConfirm: true,
  },
]

function isValidTarget(t: string): boolean {
  const v = t.trim()
  if (!v) return false
  const ipv4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
  const cidr = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}\/([0-9]|[12][0-9]|3[0-2])$/
  const range = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}-(\d{1,3})$/
  const hostname = /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/
  return ipv4.test(v) || cidr.test(v) || range.test(v) || hostname.test(v)
}

/** 1.30.12 engine re-arrangement: a mode entry in Passive/Active
 *  Discovery renders this same wizard with one mode pre-selected.
 *  Pre-selection only sets the initial toggle state below — and only
 *  when the user holds that mode's permission, exactly as the toggle
 *  itself is disabled without it. It never bypasses a permission, a
 *  confirmation (Metasploit Prove/Full still need theirs), or the
 *  scope checks. The route Guard is scans.create, as for /scans/new;
 *  the nav entry and search result carry the mode permission, so a
 *  user without it does not see the entry, and a direct visit shows
 *  the toggle disabled with its PermissionNote, unselected. */
export type NewScanPreset =
  | 'nuclei-safe'
  | 'nuclei-full'
  | 'zap-active'
  | 'metasploit-check'
  | 'metasploit-prove'
  | 'metasploit-full'
  | 'default-creds'

const PRESET_HEADINGS: Record<NewScanPreset, { title: string; guideId: string }> = {
  'nuclei-safe': { title: 'Nuclei (Safe)', guideId: 'nuclei-safe' },
  'nuclei-full': { title: 'Nuclei (Full)', guideId: 'nuclei-full' },
  'zap-active': { title: 'ZAP (Active scan)', guideId: 'zap-active' },
  'metasploit-check': { title: 'Metasploit (Check)', guideId: 'metasploit-check' },
  'metasploit-prove': { title: 'Metasploit (Prove)', guideId: 'metasploit-prove' },
  'metasploit-full': { title: 'Metasploit (Full)', guideId: 'metasploit-full' },
  'default-creds': { title: 'Default credentials', guideId: 'default-creds' },
}

export default function NewScan({ preset }: { preset?: NewScanPreset } = {}) {
  const navigate = useNavigate()
  const { push } = useToast()
  const { hasPermission } = usePermissions()
  // Pen-test options are gated by role: a user without the permission
  // sees the option disabled with a plain explanation, never a button
  // that looks clickable and then fails.
  const canVuln = hasPermission('vuln.run')
  const canNucleiFull = hasPermission('vuln.nuclei.full')
  const canZap = hasPermission('pentest.zap')
  const canMsCheck = hasPermission('pentest.metasploit.check')
  const canMsProve = hasPermission('pentest.metasploit.prove')
  const canMsFull = hasPermission('pentest.metasploit.full')
  const msTierAllowed: Record<MetasploitMode, boolean> = { check: canMsCheck, prove: canMsProve, full: canMsFull }
  const [step, setStep] = useState(0)
  const [targetList, setTargetList] = useState<string[]>([])
  const [excludeList, setExcludeList] = useState<string[]>([])
  /** Latest /scans/validate answer for the current targets (via the
   *  TargetBuilder); null while it has never answered. */
  const [manualValidation, setManualValidation] = useState<ValidationState | null>(null)
  /** A10: scan-by-tag / scan-by-class. In selector mode the targets
   *  are the devices carrying the tag / in the class, resolved via
   *  GET /scans/resolve-targets and validated by the same
   *  /scans/validate call the manual builder uses (see
   *  selectorValidation below). POST /scans then sends only the
   *  selector — the backend re-resolves and re-validates, so a
   *  device added after this page loaded is still scanned. */
  const [targetMode, setTargetMode] = useState<'manual' | 'tag' | 'class'>('manual')
  const [selectorTag, setSelectorTag] = useState('')
  const [selectorClass, setSelectorClass] = useState('')
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  const [resolved, setResolved] = useState<ScanResolveResult | null>(null)
  const [resolving, setResolving] = useState(false)
  const [resolveError, setResolveError] = useState('')
  const selectorTargets = targetMode === 'manual' ? [] : (resolved?.targets ?? [])
  const selectorValidation = useTargetValidation(selectorTargets, [])
  /** The validation that gates starting: the manual builder's answer
   *  in manual mode, the selector hook's answer in selector mode. */
  const validation = targetMode === 'manual' ? manualValidation : selectorValidation
  /** Host-count limit from settings (max_scan_hosts, default 1024). */
  const [maxHosts, setMaxHosts] = useState(1024)
  const [targetError, setTargetError] = useState('')
  const [name, setName] = useState('')
  const [scanType, setScanType] = useState('quick')
  const [profileId, setProfileId] = useState('')
  const [profiles, setProfiles] = useState<ScanProfile[]>([])
  const [ports, setPorts] = useState('')
  const [timing, setTiming] = useState('T4')
  const [osDetection, setOsDetection] = useState(true)
  const [serviceDetection, setServiceDetection] = useState(true)
  const [udpScan, setUdpScan] = useState(false)
  /** Nuclei vulnerability scan. Implied (and locked on) when the scan
   *  type is 'vuln'/'vulnerability': that type already runs the NSE
   *  vulnerability scripts, and Nuclei runs alongside them. */
  const [vulnScan, setVulnScan] = useState(
    (preset === 'nuclei-safe' && canVuln) ||
    (preset === 'nuclei-full' && canVuln && canNucleiFull))
  // Nuclei Full (1.33.1): default OFF everywhere; only the explicit
  // /nuclei-full mode pre-selects it, never pre-confirms it.
  const [nucleiFull, setNucleiFull] = useState(
    preset === 'nuclei-full' && canVuln && canNucleiFull)
  const [nucleiFullConfirmed, setNucleiFullConfirmed] = useState(false)
  const vulnImplied = scanType === 'vuln' || scanType === 'vulnerability'
  const vulnerabilityScan = vulnScan || vulnImplied
  /** OWASP ZAP website check (safe mode: passive scan + gentle baseline
   *  probe of discovered web services; changes nothing on the target). */
  const [zapScan, setZapScan] = useState(preset === 'zap-active' && canZap)
  /** Default-credential check (scanner/default_creds.py): tries the
   *  curated default logins (max 3 attempts per service, never a
   *  brute-force) on services this scan discovers open. Default is
   *  ON for vulnerability scans and OFF otherwise; toggling the box
   *  makes the choice explicit for this scan. `null` = not yet
   *  touched, so the default follows the vulnerability-scan toggle. */
  const [credsOverride, setCredsOverride] = useState<boolean | null>(
    preset === 'default-creds' ? canVuln : preset === 'nuclei-safe' ? false : null,
  )
  const defaultCredsCheck = credsOverride ?? vulnerabilityScan
  /** Metasploit exploit checks. Off by default; the tier chooses how
   *  far the test goes. 'prove'/'full' need an explicit confirmation
   *  naming the targets before the scan can start. */
  const presetMsTier: MetasploitMode | null =
    preset === 'metasploit-check' ? 'check' : preset === 'metasploit-prove' ? 'prove' : preset === 'metasploit-full' ? 'full' : null
  const [msEnabled, setMsEnabled] = useState(presetMsTier !== null && msTierAllowed[presetMsTier])
  /** Seed discovery (A9, Alembic 0022): SNMP / CDP / LLDP / WMI
   *  probing on the hosts this scan discovers. All off by default.
   *  A profile's toggles are inherited when a profile is picked
   *  (applyProfile); the boxes below then show the profile's values
   *  and can be changed for this scan. CDP/LLDP read neighbour tables
   *  over SNMP (raw L2 frames do not reach this container); WMI only
   *  probes when Windows credentials are set in Settings. */
  const [snmpDiscovery, setSnmpDiscovery] = useState(false)
  const [cdpDiscovery, setCdpDiscovery] = useState(false)
  const [lldpDiscovery, setLldpDiscovery] = useState(false)
  const [wmiDiscovery, setWmiDiscovery] = useState(false)
  const [msMode, setMsMode] = useState<MetasploitMode>(presetMsTier !== null && msTierAllowed[presetMsTier] ? presetMsTier : 'check')
  const [msConfirmChecked, setMsConfirmChecked] = useState(false)
  const [msTypedTarget, setMsTypedTarget] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const msTier = METASPLOIT_TIERS.find((t) => t.value === msMode) || METASPLOIT_TIERS[0]
  const msNeedsConfirm = msEnabled && msTier.needsConfirm
  /** Confirmation is only valid for the current targets and tier:
   *  changing the targets (step 1) or the tier clears it, so the
   *  checkbox + typed target always name the test that will actually
   *  run. (Without this, confirming 'prove' then switching to 'full'
   *  would carry a stale confirmation for the wrong tier.) */
  useEffect(() => {
    setMsConfirmChecked(false)
    setMsTypedTarget('')
  }, [targetList, msMode])
  // Full confirmation is bound to the current target list.
  useEffect(() => { setNucleiFullConfirmed(false) }, [targetList])
  const nucleiFullOn = nucleiFull && vulnerabilityScan && canNucleiFull
  const nucleiFullBlockedReason = nucleiFullOn && !nucleiFullConfirmed
    ? 'Confirm Nuclei Full mode in “Ports & options” to start this scan.' : ''
  const msConfirmed = !msNeedsConfirm || (msConfirmChecked && targetList.length > 0 && msTypedTarget.trim() === targetList[0])
  const msBlockedReason = msNeedsConfirm && !msConfirmed ? 'Confirm the Metasploit test in “Ports & options” to start this scan.' : ''

  useEffect(() => {
    api.get('/profiles').then((d) => setProfiles(asArray<ScanProfile>(d))).catch(() => setProfiles([]))
    api
      .get<{ max_scan_hosts?: number | string }>('/settings')
      .then((s) => {
        const n = Number(s.max_scan_hosts)
        if (Number.isFinite(n) && n >= 1) setMaxHosts(n)
      })
      .catch(() => undefined)
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
  }, [])

  /** A10: resolve the tag/class selector to device IPs whenever the
   *  mode or the chosen value changes. The resolved IPs become the
   *  target list (so the review step and the Metasploit confirmation
   *  see them), and the selector hook validates them against the
   *  scope rules. */
  useEffect(() => {
    if (targetMode === 'manual') {
      setResolved(null)
      setResolveError('')
      return
    }
    const value = targetMode === 'tag' ? selectorTag : selectorClass
    if (!value) {
      setResolved(null)
      setTargetList([])
      setResolveError('')
      return
    }
    setResolving(true)
    setResolveError('')
    api
      .resolveScanTargets(targetMode === 'tag' ? { tag: value } : { asset_class: value })
      .then((r) => {
        setResolved(r)
        setTargetList(r.targets)
        if (r.targets.length === 0) setResolveError(`No devices match ${targetMode === 'tag' ? `tag “${value}”` : `class “${value}”`} — nothing to scan.`)
      })
      .catch((e) => {
        setResolved(null)
        setTargetList([])
        setResolveError(getErrorMessage(e))
      })
      .finally(() => setResolving(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [targetMode, selectorTag, selectorClass])

  /** Whether the current targets are blocked by the scope check
   *  (validation answer or host limit — public checks removed
   *  2026-11-29). */
  const scopeBlockedReason = (() => {
    const r = validation?.result
    if (!r) return ''
    if (!r.allowed) return (r.errors ?? []).join('; ') || 'These targets are not allowed.'
    if (r.total_hosts > maxHosts) return `${r.total_hosts} hosts exceeds the scan limit of ${maxHosts} hosts.`
    return ''
  })()

  function validateTargets(): boolean {
    if (targetMode !== 'manual') {
      if (!resolved || resolved.targets.length === 0) {
        setTargetError(resolveError || 'Choose a tag or class with at least one device.')
        return false
      }
      if (scopeBlockedReason) {
        setTargetError(scopeBlockedReason)
        return false
      }
      setTargetError('')
      return true
    }
    if (targetList.length === 0) {
      setTargetError('Enter at least one target.')
      return false
    }
    const bad = targetList.filter((t) => !isValidTarget(t))
    if (bad.length) {
      setTargetError(`Invalid target(s): ${bad.slice(0, 3).join(', ')}${bad.length > 3 ? '…' : ''}. Use an IP, CIDR (e.g. 192.168.1.0/24), range, or hostname.`)
      return false
    }
    // The API's answer (when it has arrived) is authoritative: a
    // rejected or over-limit scope blocks moving on — the same
    // message the API gave.
    if (scopeBlockedReason) {
      setTargetError(scopeBlockedReason)
      return false
    }
    setTargetError('')
    return true
  }

  function applyProfile(id: string) {
    setProfileId(id)
    const p = profiles.find((x) => String(x.id) === id)
    if (!p) return
    setScanType(p.scan_type || scanType)
    setVulnScan(p.scan_type === 'vuln' || p.scan_type === 'vulnerability')
    setPorts(p.ports || '')
    setTiming(p.timing || 'T4')
    setOsDetection(p.os_detection ?? true)
    setServiceDetection(p.service_detection ?? true)
    setUdpScan(p.udp_scan ?? false)
    setSnmpDiscovery(p.snmp_discovery ?? false)
    setCdpDiscovery(p.cdp_discovery ?? false)
    setLldpDiscovery(p.lldp_discovery ?? false)
    setWmiDiscovery(p.wmi_discovery ?? false)
    // Full is never stored on or inherited from a profile.
    setNucleiFull(false)
    setNucleiFullConfirmed(false)
  }

  async function startScan() {
    if (msNeedsConfirm && !msConfirmed) {
      setError(msBlockedReason)
      return
    }
    if (nucleiFullBlockedReason) {
      setError(nucleiFullBlockedReason)
      return
    }
    if (scopeBlockedReason) {
      setError(scopeBlockedReason)
      return
    }
    setBusy(true)
    setError('')
    try {
      const scan = await api.post<{ id: string | number }>('/scans', {
        // A10: in selector mode the backend re-resolves the tag/class
        // at creation time (and re-validates scope + audit-logs the
        // selector), so only the selector is sent — never targets.
        ...(targetMode === 'tag'
          ? { tag: selectorTag }
          : targetMode === 'class'
            ? { asset_class: selectorClass }
            : { targets: targetList, exclude: excludeList.length ? excludeList : undefined }),
        scan_type: scanType,
        profile_id: profileId || null,
        ports: ports || undefined,
        timing,
        os_detection: osDetection,
        service_detection: serviceDetection,
        udp_scan: udpScan,
        vulnerability_scan: vulnerabilityScan,
        nuclei_full_mode: nucleiFullOn,
        nuclei_full_confirmed: nucleiFullOn && nucleiFullConfirmed,
        default_creds_check: defaultCredsCheck,
        snmp_discovery: snmpDiscovery,
        cdp_discovery: cdpDiscovery,
        lldp_discovery: lldpDiscovery,
        wmi_discovery: wmiDiscovery,
        zap_scan: zapScan,
        metasploit_checks: msEnabled,
        // The tier only applies when exploit checks are on. For
        // 'prove'/'full' the backend 422s unless BOTH the confirmation
        // flag AND the confirmed target are sent
        // (schemas._metasploit_gate): the typed first target is the
        // confirmation target — it must name one of the scan's targets.
        metasploit_mode: msEnabled ? msMode : undefined,
        metasploit_confirmed: msNeedsConfirm ? true : undefined,
        metasploit_confirm_target: msNeedsConfirm && msConfirmed ? msTypedTarget.trim() : undefined,
        // "vuln" is a plain scan_type to the backend; the NSE scripts are
        // what actually run the vulnerability checks.
        nse_scripts: scanType === 'vuln' ? ['vuln'] : undefined,
        name: name || undefined,
      })
      push('success', 'Scan started')
      navigate(`/scans/${scan.id}`)
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const steps = ['Targets', 'Scan type & profile', 'Ports & options', 'Review & start']

  return (
    <div>
      <PageHeader
        title={preset ? PRESET_HEADINGS[preset].title : 'New Scan'}
        sub={preset ? 'New Scan with this mode pre-selected — review the targets and options before starting' : 'Configure and launch a network scan'}
        actions={<HelpGuideLink guideId={preset ? PRESET_HEADINGS[preset].guideId : 'new-scan'} />}
      />
      <div className="mb-6 flex flex-wrap gap-2" aria-label="Wizard steps">
        {steps.map((s, i) => (
          <span
            key={s}
            className={`rounded-full px-3 py-1 text-xs font-medium ${i === step ? 'bg-teal-600 text-white' : i < step ? 'bg-teal-100 text-teal-800 dark:bg-teal-900/50 dark:text-teal-300' : 'bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300'}`}
          >
            {i + 1}. {s}
          </span>
        ))}
      </div>

      {error && (
        <p className="mb-4 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
          {error}
        </p>
      )}

      <Card className="max-w-3xl p-6">
        {step === 0 && (
          <div>
            <Field label="Scan name (optional)" htmlFor="scan-name">
              <input id="scan-name" className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Office LAN weekly sweep" />
            </Field>
            {/* A10: pick targets by hand, by tag, or by asset class. */}
            <div className="mb-4 flex flex-wrap gap-4" role="radiogroup" aria-label="How to choose targets">
              {([
                { value: 'manual', label: 'Enter targets' },
                { value: 'tag', label: 'Scan by tag' },
                { value: 'class', label: 'Scan by asset class' },
              ] as const).map((o) => (
                <label key={o.value} className="flex items-center gap-2 text-sm font-medium">
                  <input
                    type="radio"
                    name="target-mode"
                    className="h-4 w-4 accent-teal-600"
                    checked={targetMode === o.value}
                    onChange={() => { setTargetMode(o.value); setTargetList([]) }}
                  />
                  {o.label}
                </label>
              ))}
            </div>
            {targetMode !== 'manual' && (
              <div>
                {targetMode === 'tag' ? (
                  <Field label="Tag to scan" htmlFor="scan-tag" hint="Every device carrying this tag will be scanned.">
                    <select id="scan-tag" className={inputCls} value={selectorTag} onChange={(e) => setSelectorTag(e.target.value)}>
                      <option value="">Choose a tag…</option>
                      {allTags.map((t) => (
                        <option key={t.id} value={t.name}>{t.name} ({t.device_count} device{t.device_count === 1 ? '' : 's'})</option>
                      ))}
                    </select>
                  </Field>
                ) : (
                  <Field label="Asset class to scan" htmlFor="scan-class" hint="Every device in this class will be scanned.">
                    <select id="scan-class" className={inputCls} value={selectorClass} onChange={(e) => setSelectorClass(e.target.value)}>
                      <option value="">Choose a class…</option>
                      {assetClasses.map((c) => (
                        <option key={c.id} value={c.name}>{c.name} ({c.device_count ?? 0} device{(c.device_count ?? 0) === 1 ? '' : 's'})</option>
                      ))}
                    </select>
                  </Field>
                )}
                {resolving && <p className="mb-3 text-sm text-slate-500">Resolving devices…</p>}
                {resolveError && <p className="mb-3 text-sm text-red-600 dark:text-red-400" role="alert">{resolveError}</p>}
                {resolved && resolved.targets.length > 0 && (
                  <div className="mb-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm dark:border-slate-700 dark:bg-slate-800">
                    <p className="font-medium">{resolved.device_count} device{resolved.device_count === 1 ? '' : 's'} will be scanned:</p>
                    <p className="mt-1 font-mono text-xs break-all">{resolved.targets.join(', ')}</p>
                    {selectorValidation.result && (
                      <p className="mt-2 flex flex-wrap items-center gap-2">
                        <span className="text-xs text-slate-500">{scopeSummary(selectorValidation.result)} — {selectorValidation.result.total_hosts} hosts</span>
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}
            {targetMode === 'manual' && (
              <TargetBuilder
                targets={targetList}
                onTargetsChange={setTargetList}
                exclude={excludeList}
                onExcludeChange={setExcludeList}
                maxHosts={maxHosts}
                onValidation={setManualValidation}
                showPresets
              />
            )}
            {targetError && <p className="mb-3 text-sm text-red-600 dark:text-red-400" role="alert">{targetError}</p>}
          </div>
        )}

        {step === 1 && (
          <div>
            <Field label="Scan profile preset" htmlFor="profile">
              <select id="profile" className={inputCls} value={profileId} onChange={(e) => applyProfile(e.target.value)}>
                <option value="">No preset — choose a scan type below</option>
                {profiles.map((p) => (
                  <option key={String(p.id)} value={String(p.id)}>
                    {p.name}
                    {p.is_builtin ? ' (built-in)' : ''}
                  </option>
                ))}
              </select>
            </Field>
            <fieldset>
              <legend className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">Scan type</legend>
              <div className="grid gap-2 sm:grid-cols-2">
                {SCAN_TYPES.map((t) => (
                  <button
                    key={t.value}
                    type="button"
                    onClick={() => setScanType(t.value)}
                    className={`rounded-lg border p-3 text-left ${scanType === t.value ? 'border-teal-600 bg-teal-50 dark:bg-teal-950' : 'border-slate-200 hover:border-slate-400 dark:border-slate-700'}`}
                    aria-pressed={scanType === t.value}
                  >
                    <span className="block text-sm font-medium">{t.label}</span>
                    <span className="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">{t.desc}</span>
                  </button>
                ))}
                </div>
            </fieldset>
          </div>
        )}

        {step === 2 && (
          <div>
            <Field
              label="Ports"
              htmlFor="ports"
              hint={
                scanType === 'quick'
                  ? 'Quick scan is a ping sweep with no ports — enter ports here to scan ports instead of just discovering hosts.'
                  : 'Leave blank for the scan type default. Examples: 22,80,443 or 1-1024 or U:53,161.'
              }
            >
              <input id="ports" className={inputCls} value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="e.g. 22,80,443" />
            </Field>
            <Field label="Timing template" htmlFor="timing">
              <select id="timing" className={inputCls} value={timing} onChange={(e) => setTiming(e.target.value)}>
                {TIMINGS.map((t) => (
                  <option key={t.value} value={t.value}>{t.label}</option>
                ))}
              </select>
            </Field>
            <div className="flex flex-col gap-3">
              {[
                { label: 'OS detection (-O)', value: osDetection, set: setOsDetection },
                { label: 'Service / version detection (-sV)', value: serviceDetection, set: setServiceDetection },
                { label: 'UDP scan (-sU)', value: udpScan, set: setUdpScan },
              ].map((o) => (
                <label key={o.label} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={o.value} onChange={(e) => o.set(e.target.checked)} />
                  {o.label}
                </label>
              ))}
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 accent-teal-600"
                  checked={vulnerabilityScan}
                  disabled={vulnImplied || !canVuln}
                  onChange={(e) => { setVulnScan(e.target.checked); if (!e.target.checked) { setNucleiFull(false); setNucleiFullConfirmed(false) } }}
                />
                <span>
                  Include vulnerability scan (Nuclei)
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    {vulnImplied
                      ? 'Always on for the Vulnerability scripts scan type — runs NSE vulnerability scripts (--script vuln) plus Nuclei checks against discovered services.'
                      : 'Runs Nuclei vulnerability checks against discovered services in addition to the network scan. Findings appear on the Vulnerabilities page.'}
                  </span>
                  {!canVuln && !vulnImplied && (
                    <span className="mt-1 block"><PermissionNote permission="vuln.run" action="running vulnerability scans" /></span>
                  )}
                </span>
              </label>
              <div className="ml-6">
                <label className="flex items-start gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 h-4 w-4 accent-amber-600"
                    checked={nucleiFullOn}
                    disabled={!vulnerabilityScan || !canNucleiFull}
                    onChange={(e) => { setNucleiFull(e.target.checked); setNucleiFullConfirmed(false) }}
                  />
                  <span>
                    Full mode — include intrusive templates
                    <span className="block text-xs text-slate-500 dark:text-slate-400">
                      Safe mode stays the default. Full mode also runs the template groups Safe mode excludes. Own LAN only.
                    </span>
                    {!canNucleiFull && (
                      <span className="mt-1 block"><PermissionNote permission="vuln.nuclei.full" action="running Nuclei Full mode" /></span>
                    )}
                  </span>
                </label>
                {nucleiFullOn && (
                  <div className="mt-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-100" role="alert">
                    <p className="font-semibold">Full mode can disrupt services.</p>
                    <p className="mt-1">
                      It runs templates tagged dos, intrusive, fuzz, bruteforce, local, txt-service and default-login against {targetList.length ? targetList.join(', ') : 'the targets you choose'}. These can slow or crash services, trigger lockouts, and change device state. Only run it against your own LAN, ideally in a maintenance window.
                    </p>
                    <label className="mt-2 flex items-start gap-2">
                      <input type="checkbox" className="mt-0.5 h-4 w-4 accent-amber-600" checked={nucleiFullConfirmed} onChange={(e) => setNucleiFullConfirmed(e.target.checked)} />
                      <span>I understand and confirm Full mode against {targetList.length ? targetList.join(', ') : 'these targets'}.</span>
                    </label>
                  </div>
                )}
              </div>
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 accent-teal-600"
                  checked={defaultCredsCheck}
                  disabled={!canVuln && !vulnerabilityScan}
                  onChange={(e) => setCredsOverride(e.target.checked)}
                />
                <span>
                  Default credential check
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    {vulnerabilityScan
                      ? 'On by default for vulnerability scans — tries a small set of well-known default logins (at most 3 attempts per service) on services this scan discovers open. Uncheck to turn it off for this scan.'
                      : 'Tries a small set of well-known default logins (at most 3 attempts per service, never a brute-force) on services this scan discovers open. A working default login is reported as a finding on the Vulnerabilities page.'}
                  </span>
                  {!canVuln && !vulnerabilityScan && (
                    <span className="mt-1 block"><PermissionNote permission="vuln.run" action="running default-credential checks" /></span>
                  )}
                </span>
              </label>
            </div>

            <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
              <h3 className="text-sm font-semibold">Seed discovery (optional)</h3>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Ask discovered devices to describe themselves, so the inventory learns more than the network scan alone finds. Only the protocols you turn on are probed, and only on hosts this scan discovers — nothing is probed for a protocol left off.
              </p>
              {[
                { label: 'SNMP — ask devices for their description', value: snmpDiscovery, set: setSnmpDiscovery, hint: 'Reads the device description, name and type over SNMP (read-only) using the community string in Settings. With no community configured, nothing is probed.' },
                { label: 'CDP — learn Cisco neighbours', value: cdpDiscovery, set: setCdpDiscovery, hint: 'Reads the neighbour table (Cisco Discovery Protocol) from switches over SNMP — which devices are plugged into each other. Needs SNMP on with a community configured; raw CDP frames cannot reach this scanner.' },
                { label: 'LLDP — learn neighbours (standard)', value: lldpDiscovery, set: setLldpDiscovery, hint: 'Reads the neighbour table (Link Layer Discovery Protocol, the open standard) from switches over SNMP. Needs SNMP on with a community configured, like CDP.' },
                { label: 'WMI — ask Windows hosts about themselves', value: wmiDiscovery, set: setWmiDiscovery, hint: 'Queries Windows hosts (operating system and computer name) over WMI. Only runs when Windows credentials are set in Settings — with no credentials, nothing is probed.' },
              ].map((o) => (
                <label key={o.label} className="mt-3 flex items-start gap-2 text-sm">
                  <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={o.value} onChange={(e) => o.set(e.target.checked)} />
                  <span>
                    {o.label}
                    <span className="block text-xs text-slate-500 dark:text-slate-400">{o.hint}</span>
                  </span>
                </label>
              ))}
            </div>

            <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
              <h3 className="text-sm font-semibold">Penetration testing (optional)</h3>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                These go further than the network scan above. They only ever test the targets listed in step 1, on your own network.
              </p>

              <label className="mt-4 flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={zapScan} disabled={!canZap} onChange={(e) => setZapScan(e.target.checked)} />
                <span>
                  Check websites for common weaknesses (OWASP ZAP)
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    Reads your websites and runs a gentle baseline probe for common problems (outdated software, insecure settings). Safe mode — it does not change anything on the target.
                  </span>
                  {!canZap && (
                    <span className="mt-1 block"><PermissionNote permission="pentest.zap" action="running ZAP website checks" /></span>
                  )}
                </span>
              </label>

              <label className="mt-4 flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={msEnabled} disabled={!canMsCheck} onChange={(e) => setMsEnabled(e.target.checked)} />
                <span>
                  Exploit checks (Metasploit)
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    Actively tests whether weaknesses can actually be used to get in. Off by default — choose how far it goes below. Only targets the scanned hosts on your network.
                  </span>
                  {!canMsCheck && (
                    <span className="mt-1 block"><PermissionNote permission="pentest.metasploit.check" action="running Metasploit exploit checks" /></span>
                  )}
                </span>
              </label>

              {msEnabled && (
                <div className="mt-3">
                  <fieldset>
                    <legend className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-300">How far should the exploit test go?</legend>
                    <div className="grid gap-2">
                      {METASPLOIT_TIERS.map((t) => {
                        const allowed = msTierAllowed[t.value]
                        return (
                          <button
                            key={t.value}
                            type="button"
                            disabled={!allowed}
                            title={allowed ? undefined : `Your role doesn't include this tier — it needs the “${t.value === 'prove' ? 'Run Metasploit prove tests' : 'Run full Metasploit exploitation'}” permission (pentest.metasploit.${t.value}). Ask a superadmin.`}
                            onClick={() => setMsMode(t.value)}
                            className={`rounded-lg border p-3 text-left disabled:cursor-not-allowed disabled:opacity-50 ${msMode === t.value ? 'border-teal-600 bg-teal-50 dark:bg-teal-950' : 'border-slate-200 hover:border-slate-400 dark:border-slate-700'}`}
                            aria-pressed={msMode === t.value}
                          >
                            <span className="block text-sm font-medium">
                              {t.title}
                              {t.needsConfirm && <span className="ml-2 rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800 dark:bg-amber-900/50 dark:text-amber-300">Needs confirmation</span>}
                              {!allowed && <span className="ml-2 rounded-full bg-slate-200 px-2 py-0.5 text-xs font-medium text-slate-600 dark:bg-slate-700 dark:text-slate-300">Not in your role</span>}
                            </span>
                            <span className="mt-0.5 block text-xs text-slate-500 dark:text-slate-400">{t.what}</span>
                            <span className="mt-0.5 block text-xs font-medium text-slate-600 dark:text-slate-300">{t.risk}</span>
                          </button>
                        )
                      })}
                    </div>
                  </fieldset>
                  <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                    Metasploit runs the checks built in for the tier you choose. Choosing individual modules is not available yet.
                  </p>

                  {msNeedsConfirm && (
                    <div className="mt-3 rounded-lg border border-amber-300 bg-amber-50 p-4 dark:border-amber-800 dark:bg-amber-950" role="group" aria-label="Confirm Metasploit test">
                      <p className="text-sm font-semibold text-amber-800 dark:text-amber-200">Confirmation needed</p>
                      <p className="mt-1 text-sm text-amber-800 dark:text-amber-200">
                        “{msTier.title}” will actively test {targetList.length ? targetList.join(', ') : 'your targets'}.{' '}
                        {msMode === 'prove'
                          ? 'It may briefly disrupt the tested service, but destroys no data.'
                          : 'It can crash a service or device — only run it against a target you can afford to disrupt.'}
                      </p>
                      <label className="mt-3 flex items-start gap-2 text-sm text-amber-900 dark:text-amber-100">
                        <input
                          type="checkbox"
                          className="mt-0.5 h-4 w-4 accent-amber-600"
                          checked={msConfirmChecked}
                          onChange={(e) => setMsConfirmChecked(e.target.checked)}
                        />
                        <span>
                          Yes, run “{msTier.title}” against {targetList.length ? targetList.join(', ') : 'these targets'}.
                        </span>
                      </label>
                      <Field
                        label={`Type the first target to confirm (${targetList[0] || 'no target entered yet'})`}
                        htmlFor="ms-confirm-target"
                        hint="This must match the first target exactly. Changing the targets clears this confirmation."
                      >
                        <input
                          id="ms-confirm-target"
                          className={inputCls}
                          value={msTypedTarget}
                          onChange={(e) => setMsTypedTarget(e.target.value)}
                          placeholder={targetList[0] || 'e.g. 192.168.1.10'}
                          autoComplete="off"
                        />
                      </Field>
                      {msConfirmChecked && msTypedTarget && !msConfirmed && (
                        <p className="text-sm text-red-600 dark:text-red-400" role="alert">
                          The typed target does not match “{targetList[0]}”.
                        </p>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {step === 3 && (
          <div>
            <h2 className="mb-3 text-base font-semibold">Review</h2>
            <dl className="grid gap-2 text-sm sm:grid-cols-2">
              <div><dt className="text-slate-500">Targets</dt><dd className="font-mono break-all">{targetList.join(', ')}</dd><dd className="mt-1 flex flex-wrap gap-2">{validation?.result && <span className="text-xs text-slate-500">{scopeSummary(validation.result)} — {validation.result.total_hosts} hosts</span>}</dd></div>
              <div><dt className="text-slate-500">Scan type</dt><dd>{SCAN_TYPES.find((t) => t.value === scanType)?.label || scanType}{scanType === 'quick' && !ports ? ' — ping sweep (host discovery only, no ports scanned)' : ''}{scanType === 'quick' && ports ? ` — port scan of ${ports}` : ''}</dd></div>
              <div><dt className="text-slate-500">Profile</dt><dd>{profiles.find((p) => String(p.id) === profileId)?.name || 'None'}</dd></div>
              <div><dt className="text-slate-500">Ports</dt><dd>{ports || 'Default for scan type'}</dd></div>
              <div><dt className="text-slate-500">Timing</dt><dd>{timing}</dd></div>
              <div><dt className="text-slate-500">Options</dt><dd>{[osDetection && 'OS detection', serviceDetection && 'Service detection', udpScan && 'UDP', vulnerabilityScan && (nucleiFullOn ? 'Vulnerability scan (Nuclei) — Full mode' : 'Vulnerability scan (Nuclei)'), defaultCredsCheck && 'Default credential check', snmpDiscovery && 'SNMP discovery', cdpDiscovery && 'CDP discovery', lldpDiscovery && 'LLDP discovery', wmiDiscovery && 'WMI discovery', zapScan && 'Website check (ZAP)'].filter(Boolean).join(', ') || 'None'}</dd></div>
              <div>
                <dt className="text-slate-500">Exploit checks (Metasploit)</dt>
                <dd>
                  {!msEnabled
                    ? 'Off'
                    : `${msTier.title}${msNeedsConfirm ? (msConfirmed ? ' — confirmed' : ' — needs confirmation (see “Ports & options”)') : ' — no confirmation needed'}`}
                </dd>
              </div>
            </dl>
            {nucleiFullBlockedReason && (
              <p className="mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="alert">
                {nucleiFullBlockedReason}
              </p>
            )}
            {msBlockedReason && (
              <p className="mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="alert">
                {msBlockedReason}
              </p>
            )}
            {scopeBlockedReason && (
              <p className="mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="alert">
                {scopeBlockedReason}
              </p>
            )}
          </div>
        )}

        <div className="mt-6 flex justify-between gap-2">
          <Button variant="secondary" disabled={step === 0} onClick={() => setStep((s) => s - 1)}>
            Back
          </Button>
          {step < 3 ? (
            <Button
              onClick={() => {
                if (step === 0 && !validateTargets()) return
                setStep((s) => s + 1)
              }}
            >
              Next
            </Button>
          ) : (
            <Button onClick={startScan} disabled={busy || (msNeedsConfirm && !msConfirmed) || !!nucleiFullBlockedReason || !!scopeBlockedReason || targetList.length === 0} title={nucleiFullBlockedReason || msBlockedReason || scopeBlockedReason || undefined}>
              {busy ? 'Starting…' : 'Start scan'}
            </Button>
          )}
        </div>
      </Card>
    </div>
  )
}

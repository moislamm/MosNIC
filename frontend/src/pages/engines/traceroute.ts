/**
 * Traceroute shared logic (MosNIC 1.34.0, traceroute brief §3–§6):
 * probe catalogue, destination parsing/classification, form
 * validation, hop-row parsing, plain-language interpretation and
 * compare-diff flattening. Pure functions only — the form and the
 * results view render from these, and the tests pin them.
 *
 * Backend contract: POST /traceroute/runs {target, options}; hop
 * rows are kind='hop', value='ttl:ip-or-*', source='probe', with the
 * per-hop detail in `extra`. Run options are normalised server-side
 * and carry destination_input / destination_ip / probe_type /
 * destination_port / transport / source_label / summary.
 */
import type { EngineResult, EngineRun } from '../../api/types'

export type ProbeType = 'icmp' | 'udp' | 'tcp' | 'http' | 'https' | 'dns'

export interface ProbePreset {
  value: ProbeType
  label: string
  desc: string
  /** Default destination port; null for ICMP (no port). */
  defaultPort: number | null
  /** Port is fixed by the preset (HTTP/HTTPS) rather than editable. */
  portFixed?: boolean
}

export const PROBE_PRESETS: ProbePreset[] = [
  { value: 'icmp', label: 'ICMP', desc: 'Standard ping-style path. Some networks block or rate-limit it.', defaultPort: null },
  { value: 'udp', label: 'UDP', desc: 'Classic traceroute. Good when ICMP is filtered.', defaultPort: 33434 },
  { value: 'tcp', label: 'TCP', desc: 'The path as TCP traffic sees it. Choose a port in Advanced.', defaultPort: 443 },
  { value: 'http', label: 'HTTP (TCP/80)', desc: 'TCP path to port 80, as web traffic would travel. No web page is fetched.', defaultPort: 80, portFixed: true },
  { value: 'https', label: 'HTTPS (TCP/443)', desc: 'TCP path to port 443, as secure web traffic would travel. No TLS handshake is made.', defaultPort: 443, portFixed: true },
  { value: 'dns', label: 'DNS (port 53)', desc: 'Path to a DNS server on port 53 (UDP, or TCP in Advanced).', defaultPort: 53 },
]

export function probePreset(value: string): ProbePreset {
  return PROBE_PRESETS.find((p) => p.value === value) ?? PROBE_PRESETS[0]
}

export interface TracerouteFormState {
  destination: string
  probeType: ProbeType
  destinationPort: string
  dnsTransport: 'udp' | 'tcp'
  addressFamily: 'auto' | 'ipv4' | 'ipv6'
  maxHops: string
  probesPerHop: string
  timeoutSeconds: string
  intervalMs: string
  packetSize: string
  firstTtl: string
  parisMode: boolean
  reverseDns: boolean
  publicConfirmed: boolean
  confirmDestination: string
}

export const DEFAULT_FORM: TracerouteFormState = {
  destination: '',
  probeType: 'https',
  destinationPort: '',
  dnsTransport: 'udp',
  addressFamily: 'auto',
  maxHops: '30',
  probesPerHop: '10',
  timeoutSeconds: '2',
  intervalMs: '50',
  packetSize: '64',
  firstTtl: '1',
  parisMode: true,
  reverseDns: true,
  publicConfirmed: false,
  confirmDestination: '',
}

/** Settings keys (Settings → Engines → Traceroute). The form reads
 *  the same keys so a saved default is what the next run starts
 *  from; alternative spellings are accepted on read so a backend
 *  rename cannot silently drop the defaults. */
export const TRACEROUTE_SETTING_KEYS = [
  'traceroute_enabled',
  'traceroute_public_enabled',
  'traceroute_default_probe_type',
  'traceroute_default_max_hops',
  'traceroute_default_probes_per_hop',
  'traceroute_default_timeout_seconds',
  'traceroute_default_interval_ms',
  'traceroute_default_packet_size',
  'traceroute_paris_mode',
  'traceroute_reverse_dns',
] as const

function settingText(settings: Record<string, unknown>, keys: string[]): string | null {
  for (const k of keys) {
    const v = settings[k]
    if (v !== undefined && v !== null && String(v).trim() !== '') return String(v).trim()
  }
  return null
}

function settingBool(settings: Record<string, unknown>, keys: string[]): boolean | null {
  const raw = settingText(settings, keys)
  if (raw === null) return null
  return raw.toLowerCase() === 'true' || raw === '1'
}

/** Form defaults from GET /settings, falling back to DEFAULT_FORM
 *  for anything missing or unparseable. */
export function formDefaultsFromSettings(
  settings: Record<string, unknown> | null | undefined,
): TracerouteFormState {
  const out = { ...DEFAULT_FORM }
  if (!settings) return out
  const probe = settingText(settings, ['traceroute_default_probe_type', 'traceroute_probe_type'])
  if (probe && PROBE_PRESETS.some((p) => p.value === probe)) out.probeType = probe as ProbeType
  const num = (keys: string[], field: keyof TracerouteFormState) => {
    const raw = settingText(settings, keys)
    if (raw !== null && Number.isFinite(Number(raw))) {
      ;(out as Record<string, unknown>)[field] = raw
    }
  }
  num(['traceroute_default_max_hops', 'traceroute_max_hops'], 'maxHops')
  num(['traceroute_default_probes_per_hop', 'traceroute_probes_per_hop'], 'probesPerHop')
  num(['traceroute_default_timeout_seconds', 'traceroute_timeout_seconds'], 'timeoutSeconds')
  num(['traceroute_default_interval_ms', 'traceroute_interval_ms'], 'intervalMs')
  num(['traceroute_default_packet_size', 'traceroute_packet_size'], 'packetSize')
  const paris = settingBool(settings, ['traceroute_paris_mode', 'traceroute_default_paris_mode'])
  if (paris !== null) out.parisMode = paris
  const rdns = settingBool(settings, ['traceroute_reverse_dns', 'traceroute_default_reverse_dns'])
  if (rdns !== null) out.reverseDns = rdns
  return out
}

export function publicEnabledFromSettings(
  settings: Record<string, unknown> | null | undefined,
): boolean | null {
  if (!settings) return null
  return settingBool(settings, ['traceroute_public_enabled'])
}

/** Parse what the user typed: a pasted http(s) URL yields its host
 *  (and probe preset / explicit port); anything else is taken as a
 *  hostname or IP. The URL itself is never fetched. */
export interface ParsedDestination {
  destination: string
  probeType?: ProbeType
  port?: number
  fromUrl: boolean
}

export function parseDestinationInput(raw: string): ParsedDestination {
  const text = raw.trim()
  if (/^https?:\/\//i.test(text)) {
    try {
      const url = new URL(text)
      const host = url.hostname.replace(/^\[|\]$/g, '')
      if (host) {
        return {
          destination: host,
          probeType: url.protocol === 'https:' ? 'https' : 'http',
          port: url.port ? Number(url.port) : undefined,
          fromUrl: true,
        }
      }
    } catch {
      // Not a parseable URL — fall through and let validation say so.
    }
  }
  return { destination: text.replace(/^\[(.*)\]$/, '$1'), fromUrl: false }
}

export type DestinationClass = 'private' | 'public' | 'maybe-public' | 'blocked' | 'invalid'

const LOCAL_SUFFIXES = ['.local', '.lan', '.home', '.corp', '.internal', '.intranet', '.home.arpa']

function ipv4Parts(text: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(text)
  if (!m) return null
  const parts = m.slice(1).map(Number)
  return parts.every((n) => n >= 0 && n <= 255) ? parts : null
}

/** Classify a destination for the public-destination warning. This
 *  is a UI hint only — the server resolves the name and enforces
 *  the real policy (a public-looking name may resolve privately
 *  and the other way round). */
export function classifyDestination(raw: string): { cls: DestinationClass; reason: string } {
  const text = parseDestinationInput(raw).destination.trim().toLowerCase().replace(/\.$/, '')
  if (!text) return { cls: 'invalid', reason: 'Type a destination — one hostname or IP address.' }
  if (/[\s,;|&$`'"\\<>]/.test(text) || text.includes('/')) {
    return { cls: 'invalid', reason: 'One destination only — no lists, ranges, CIDR blocks or shell characters.' }
  }
  const v4 = ipv4Parts(text)
  if (v4) {
    const [a, b] = v4
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return { cls: 'private', reason: 'A private (LAN) address.' }
    }
    if (a === 127 || a === 0 || (a === 169 && b === 254) || a >= 224 || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 51)) || (a === 203 && b === 0)) {
      return { cls: 'blocked', reason: 'Loopback, link-local, multicast and reserved addresses cannot be traceroute destinations.' }
    }
    if (a === 100 && b >= 64 && b <= 127) {
      return { cls: 'blocked', reason: 'CGNAT / provider-local addresses are blocked as destinations (they may still appear as hops).' }
    }
    return { cls: 'public', reason: 'A public internet address.' }
  }
  if (/^\d+\.\d+\.\d+\.\d+$/.test(text)) {
    return { cls: 'invalid', reason: 'That is not a valid IPv4 address.' }
  }
  if (text.includes(':')) {
    // IPv6 literal (zone ids are not accepted).
    if (!/^[0-9a-f:]+(\.\d+\.\d+\.\d+\.\d+)?$/.test(text) || text.includes('%')) {
      return { cls: 'invalid', reason: 'That is not a valid IPv6 address.' }
    }
    if (text === '::1' || text === '::') return { cls: 'blocked', reason: 'Loopback / unspecified addresses cannot be traceroute destinations.' }
    if (/^fe[89ab]/.test(text)) return { cls: 'blocked', reason: 'Link-local addresses cannot be traceroute destinations.' }
    if (/^f[cd]/.test(text)) return { cls: 'private', reason: 'A private (ULA) IPv6 address.' }
    if (/^ff/.test(text) || text.startsWith('2001:db8')) {
      return { cls: 'blocked', reason: 'Multicast and documentation addresses cannot be traceroute destinations.' }
    }
    return { cls: 'public', reason: 'A public IPv6 address.' }
  }
  // Hostname.
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(text)) {
    return { cls: 'invalid', reason: 'Type one hostname or IP address, for example 192.168.1.1 or example.com.' }
  }
  if (!text.includes('.') || LOCAL_SUFFIXES.some((s) => text.endsWith(s))) {
    return { cls: 'private', reason: 'A local hostname.' }
  }
  return { cls: 'maybe-public', reason: 'This name may resolve to a public internet address.' }
}

export function needsPublicConfirm(cls: DestinationClass): boolean {
  return cls === 'public' || cls === 'maybe-public'
}

function intInRange(raw: string, label: string, min: number, max: number): string | null {
  const n = Number(raw)
  if (raw.trim() === '' || !Number.isInteger(n) || n < min || n > max) {
    return `${label} must be a whole number between ${min} and ${max}.`
  }
  return null
}

/** Validate the form; returns a plain-language error or null. The
 *  server validates again — this only saves a round trip. */
export function validateTracerouteForm(state: TracerouteFormState): string | null {
  const parsed = parseDestinationInput(state.destination)
  const { cls, reason } = classifyDestination(state.destination)
  if (cls === 'invalid' || cls === 'blocked') return reason
  const preset = probePreset(state.probeType)
  if (preset.defaultPort !== null && !preset.portFixed && state.destinationPort.trim() !== '') {
    const err = intInRange(state.destinationPort, 'Destination port', 1, 65535)
    if (err) return err
  }
  const checks: [string, string, number, number][] = [
    [state.maxHops, 'Max hops', 1, 64],
    [state.probesPerHop, 'Probes per hop', 1, 200],
    [state.intervalMs, 'Probe interval (ms)', 10, 5000],
    [state.packetSize, 'Packet size (bytes)', 28, 512],
    [state.firstTtl, 'First TTL', 1, 64],
  ]
  for (const [raw, label, min, max] of checks) {
    const err = intInRange(raw, label, min, max)
    if (err) return err
  }
  const timeout = Number(state.timeoutSeconds)
  if (state.timeoutSeconds.trim() === '' || !Number.isFinite(timeout) || timeout < 0.2 || timeout > 5) {
    return 'Timeout must be between 0.2 and 5 seconds.'
  }
  if (Number(state.firstTtl) > Number(state.maxHops)) {
    return 'First TTL cannot be higher than max hops.'
  }
  if (needsPublicConfirm(cls)) {
    if (!state.publicConfirmed) {
      return 'This looks like a public destination — tick the public-destination confirmation first.'
    }
    if (state.confirmDestination.trim() !== parsed.destination) {
      return `Type the destination exactly (${parsed.destination}) to confirm the public run.`
    }
  }
  return null
}

/** The create body for POST /traceroute/runs. */
export function buildTracerouteBody(state: TracerouteFormState): {
  target: string
  options: Record<string, unknown>
} {
  const parsed = parseDestinationInput(state.destination)
  const preset = probePreset(state.probeType)
  let port: number | null = preset.defaultPort
  if (preset.defaultPort !== null && !preset.portFixed && state.destinationPort.trim() !== '') {
    port = Number(state.destinationPort)
  }
  const cls = classifyDestination(state.destination).cls
  return {
    target: parsed.destination,
    options: {
      probe_type: state.probeType,
      destination_port: port,
      dns_transport: state.dnsTransport,
      address_family: state.addressFamily,
      max_hops: Number(state.maxHops),
      probes_per_hop: Number(state.probesPerHop),
      timeout_seconds: Number(state.timeoutSeconds),
      interval_ms: Number(state.intervalMs),
      packet_size: Number(state.packetSize),
      first_ttl: Number(state.firstTtl),
      paris_mode: state.parisMode,
      reverse_dns: state.reverseDns,
      source_node_id: null,
      public_confirmed: needsPublicConfirm(cls) ? state.publicConfirmed : false,
      confirm_destination: needsPublicConfirm(cls) ? state.confirmDestination.trim() : '',
    },
  }
}

// ---------------------------------------------------------------------------
// Hop rows
// ---------------------------------------------------------------------------

export interface Hop {
  ttl: number
  responderIp: string | null
  responderName: string | null
  addressFamily: string | null
  scope: string | null
  sent: number | null
  received: number | null
  lossPct: number | null
  lastMs: number | null
  avgMs: number | null
  bestMs: number | null
  worstMs: number | null
  jitterMs: number | null
  replyTypes: string[]
  asn: string | null
  asnOrg: string | null
  countryCode: string | null
  countryName: string | null
  city: string | null
  region: string | null
  geoPlacement: string | null
  latitude: number | null
  longitude: number | null
  geoEdition: string | null
  isDestination: boolean
  isPrivate: boolean
  annotations: string[]
}

function num(v: unknown): number | null {
  if (typeof v === 'number' && Number.isFinite(v)) return v
  if (typeof v === 'string' && v.trim() !== '' && Number.isFinite(Number(v))) return Number(v)
  return null
}

function text(v: unknown): string | null {
  if (typeof v === 'string' && v.trim() !== '') return v
  if (typeof v === 'number') return String(v)
  return null
}

function textList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => text(x)).filter((x): x is string => x !== null)
  const single = text(v)
  return single ? [single] : []
}

/** One hop row from a result row; null for non-hop rows. The value
 *  'ttl:ip-or-*' is the fallback when `extra` is thin (imports). */
export function hopFromResult(r: EngineResult): Hop | null {
  if (r.kind !== 'hop') return null
  const extra = r.extra ?? {}
  let ttl = num(extra.ttl)
  let ip = text(extra.responder_ip)
  const m = /^(\d+):(.+)$/.exec(r.value ?? '')
  if (m) {
    if (ttl === null) ttl = Number(m[1])
    if (!ip && m[2] !== '*') ip = m[2]
  }
  if (ttl === null) return null
  const asnRaw = extra.asn
  return {
    ttl,
    responderIp: ip,
    responderName: text(extra.responder_name),
    addressFamily: text(extra.address_family),
    scope: text(extra.scope),
    sent: num(extra.sent),
    received: num(extra.received),
    lossPct: num(extra.loss_pct),
    lastMs: num(extra.last_ms),
    avgMs: num(extra.avg_ms),
    bestMs: num(extra.best_ms),
    worstMs: num(extra.worst_ms),
    jitterMs: num(extra.jitter_ms),
    replyTypes: textList(extra.reply_types),
    asn: asnRaw === null || asnRaw === undefined || asnRaw === '' ? null : String(asnRaw).replace(/^AS/i, ''),
    asnOrg: text(extra.asn_org),
    countryCode: text(extra.country_code),
    countryName: text(extra.country_name),
    city: text(extra.city),
    region: text(extra.region),
    geoPlacement: text(extra.geo_placement) ?? text(extra.placement),
    latitude: num(extra.latitude),
    longitude: num(extra.longitude),
    geoEdition: text(extra.geo_edition),
    isDestination: extra.is_destination === true,
    isPrivate: extra.is_private === true,
    annotations: textList(extra.annotations),
  }
}

export function hopsFromResults(results: EngineResult[]): Hop[] {
  return results
    .map(hopFromResult)
    .filter((h): h is Hop => h !== null)
    .sort((a, b) => a.ttl - b.ttl || (a.responderIp ?? '').localeCompare(b.responderIp ?? ''))
}

/** Hops grouped by TTL (a TTL may have several responders — ECMP —
 *  or one silent row). */
export function groupHopsByTtl(hops: Hop[]): { ttl: number; hops: Hop[] }[] {
  const groups = new Map<number, Hop[]>()
  for (const h of hops) {
    const list = groups.get(h.ttl) ?? []
    list.push(h)
    groups.set(h.ttl, list)
  }
  return [...groups.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([ttl, list]) => ({ ttl, hops: list }))
}

export interface RunSummary {
  reached: boolean | null
  hopCount: number | null
  finalAvgMs: number | null
  finalLossPct: number | null
  silentHops: number[]
  asnPath: string[]
  notes: string[]
  geoAttribution: string | null
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : null
}

export function runOptions(run: EngineRun | null | undefined): Record<string, unknown> {
  return asRecord(run?.options) ?? {}
}

export function runSummary(run: EngineRun | null | undefined): RunSummary {
  const summary = asRecord(runOptions(run).summary) ?? {}
  const silent = Array.isArray(summary.silent_hops)
    ? summary.silent_hops.map(num).filter((n): n is number => n !== null)
    : []
  return {
    reached: typeof summary.reached === 'boolean' ? summary.reached : null,
    hopCount: num(summary.hop_count),
    finalAvgMs: num(summary.final_avg_ms),
    finalLossPct: num(summary.final_loss_pct),
    silentHops: silent,
    asnPath: textList(summary.asn_path),
    notes: textList(summary.notes),
    geoAttribution: text(summary.geo_attribution),
  }
}

export function formatMs(v: number | null): string {
  if (v === null) return '—'
  return `${v < 10 ? v.toFixed(2) : v < 100 ? v.toFixed(1) : Math.round(v)} ms`
}

export function formatPct(v: number | null): string {
  if (v === null) return '—'
  return `${Number.isInteger(v) ? v : v.toFixed(1)}%`
}

/** Plain-language interpretation. Server notes win; otherwise the
 *  notes are derived from the hops actually shown — never invented
 *  beyond them. */
export function interpretationNotes(
  run: EngineRun | null | undefined,
  hops: Hop[],
): string[] {
  const summary = runSummary(run)
  if (summary.notes.length > 0) return summary.notes
  const notes: string[] = []
  const groups = groupHopsByTtl(hops)
  const destination = hops.find((h) => h.isDestination)
  if (summary.reached === true || destination) {
    const ttl = destination?.ttl ?? summary.hopCount
    notes.push(
      `Destination reached${ttl ? ` in ${ttl} hop${ttl === 1 ? '' : 's'}` : ''}` +
        `${summary.finalAvgMs !== null ? `, final average ${formatMs(summary.finalAvgMs)}` : ''}` +
        `${summary.finalLossPct !== null ? `, probe-reply loss ${formatPct(summary.finalLossPct)}` : ''}.`,
    )
  } else if (hops.length > 0) {
    notes.push('The destination did not reply within the hop limit — the partial path is still shown.')
  }
  const silent = groups.filter((g) => g.hops.every((h) => !h.responderIp)).map((g) => g.ttl)
  if (silent.length > 0) {
    const laterReplies = groups.some(
      (g) => g.ttl > silent[silent.length - 1] && g.hops.some((h) => h.responderIp),
    )
    notes.push(
      `Hop${silent.length === 1 ? '' : 's'} ${silent.join(', ')} did not reply` +
        (laterReplies
          ? '; later hops did, so traffic passed through. A hop that does not reply is not necessarily down.'
          : '. A hop that does not reply is not necessarily down.'),
    )
  }
  // Loss that persists to the destination vs middle-hop-only loss.
  const lossy = hops.filter((h) => (h.lossPct ?? 0) > 0 && h.responderIp)
  if (lossy.length > 0) {
    const finalLoss = destination?.lossPct ?? summary.finalLossPct
    if (finalLoss !== null && finalLoss !== undefined && finalLoss > 0) {
      notes.push(
        `Probe-reply loss continues to the destination (${formatPct(finalLoss)}), so it is worth investigating.`,
      )
    } else {
      notes.push(
        'Loss at a middle hop that does not continue to later hops is usually probe rate-limiting by that router, not lost user traffic.',
      )
    }
  }
  const asns: string[] = []
  for (const h of hops) {
    if (h.asn && asns[asns.length - 1] !== h.asn) asns.push(h.asn)
  }
  const asnPath = summary.asnPath.length > 0 ? summary.asnPath : asns
  if (asnPath.length > 1) {
    notes.push(`Provider path (ASN): ${asnPath.map((a) => `AS${String(a).replace(/^AS/i, '')}`).join(' → ')}.`)
  }
  const firstPublic = hops.find((h) => h.responderIp && !h.isPrivate && h.scope !== 'private')
  const hasPrivate = hops.some((h) => h.isPrivate || h.scope === 'private')
  if (firstPublic && hasPrivate) {
    notes.push(`Traffic leaves the local network around hop ${firstPublic.ttl}.`)
  }
  const multi = groups.filter((g) => g.hops.filter((h) => h.responderIp).length > 1)
  if (multi.length > 0) {
    notes.push(
      `Hop${multi.length === 1 ? '' : 's'} ${multi.map((g) => g.ttl).join(', ')} answered from more than one router — parallel paths (ECMP) are in use.`,
    )
  }
  return notes
}

// ---------------------------------------------------------------------------
// Compare diff (flexible shape)
// ---------------------------------------------------------------------------

function diffValue(v: unknown): string {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'boolean') return v ? 'yes' : 'no'
  if (typeof v === 'number' || typeof v === 'string') return String(v)
  if (Array.isArray(v)) return v.map(diffValue).join(', ')
  const rec = asRecord(v)
  if (rec) {
    return Object.entries(rec)
      .map(([k, val]) => `${k}: ${diffValue(val)}`)
      .join(' · ')
  }
  return String(v)
}

function diffEntryText(entry: unknown): string {
  if (typeof entry === 'string') return entry
  const rec = asRecord(entry)
  if (!rec) return diffValue(entry)
  const message = text(rec.message ?? rec.summary ?? rec.description ?? rec.note)
  if (message) return message
  const ttl = rec.ttl ?? rec.hop
  const field = text(rec.field ?? rec.key ?? rec.what)
  const before = rec.before ?? rec.from ?? rec.old ?? rec.a ?? rec.left
  const after = rec.after ?? rec.to ?? rec.new ?? rec.b ?? rec.right
  const parts: string[] = []
  if (ttl !== undefined && ttl !== null) parts.push(`Hop ${String(ttl)}`)
  if (field) parts.push(field.replace(/_/g, ' '))
  if (before !== undefined || after !== undefined) {
    parts.push(`${diffValue(before)} → ${diffValue(after)}`)
  }
  if (parts.length > 0) return parts.join(': ')
  return Object.entries(rec)
    .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${diffValue(v)}`)
    .join(' · ')
}

/** Flatten the compare endpoint's diff object into readable lines,
 *  whatever exact shape the backend chose. */
export function compareDiffLines(diff: unknown): string[] {
  const rec = asRecord(diff)
  if (!rec) {
    return Array.isArray(diff) ? diff.map(diffEntryText).filter(Boolean).slice(0, 100) : []
  }
  const lines: string[] = []
  for (const key of ['changes', 'differences', 'changed_hops', 'hops', 'rows', 'entries']) {
    const list = rec[key]
    if (Array.isArray(list)) {
      for (const entry of list) lines.push(diffEntryText(entry))
    }
  }
  const skip = new Set(['changes', 'differences', 'changed_hops', 'hops', 'rows', 'entries'])
  for (const [key, value] of Object.entries(rec)) {
    if (skip.has(key) || value === null || value === undefined) continue
    if (Array.isArray(value)) {
      if (value.length > 0) lines.push(`${key.replace(/_/g, ' ')}: ${value.map(diffEntryText).join('; ')}`)
    } else if (typeof value === 'object') {
      const inner = asRecord(value)
      if (inner && (inner.before !== undefined || inner.after !== undefined || inner.from !== undefined || inner.to !== undefined)) {
        lines.push(`${key.replace(/_/g, ' ')}: ${diffEntryText(inner)}`)
      } else if (inner && Object.keys(inner).length > 0) {
        lines.push(`${key.replace(/_/g, ' ')}: ${diffValue(inner)}`)
      }
    } else {
      lines.push(`${key.replace(/_/g, ' ')}: ${diffValue(value)}`)
    }
  }
  return lines.filter((l) => l.trim() !== '').slice(0, 100)
}

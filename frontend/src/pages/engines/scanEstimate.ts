/**
 * Duration estimate for masscan / ZMap runs (MosNIC 1.10.0, Bug 3;
 * hostname support 1.10.1).
 *
 * Pure frontend maths — no backend call — UNLESS the caller passes
 * the resolved host count from a POST /{slug}-runs/validate preview
 * (see estimateScan's resolvedHosts): hostnames only resolve
 * server-side (scope.py: PQDN/FQDN/domain/wildcard, CT expansion,
 * wordlist), so the raw string cannot be counted here. Without a
 * preview, hostnames still return null and the UI says so instead
 * of inventing a number.
 *
 * The target grammar parsed here (single IP, CIDR, full-IP range
 * "a.b.c.d-e.f.g.h", comma/newline lists) mirrors backend
 * services/scope.py parse_target, including its host counts:
 * a CIDR counts num_addresses (a /24 is 256 hosts, network +
 * broadcast included) and a range counts end-start+1. Overlapping
 * entries are summed, not de-duplicated (the backend de-dupes), so
 * the result is an estimate — every number shown is prefixed ≈.
 *
 * IPv6 and hostnames are not counted here — countHosts returns null
 * and the UI says so instead of inventing a number. No caps anywhere:
 * the rate is whatever the user typed (or the engine default when
 * blank); a higher rate simply means a shorter estimate.
 */

export interface ScanEstimate {
  /** Hosts across all targets, or null when a target is unparseable. */
  hosts: number | null
  /** Ports across the port list, or null when it is unparseable. */
  ports: number | null
  /** hosts × ports, or null when either side is unknown. */
  packets: number | null
  /** Packets/sec used for the estimate, or null when unknown. */
  rate: number | null
  /** Estimated seconds (packets / rate), or null when unknown. */
  seconds: number | null
}

function parseIpv4(s: string): number | null {
  const parts = s.split('.')
  if (parts.length !== 4) return null
  let n = 0
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null
    const v = Number(p)
    if (v < 0 || v > 255) return null
    n = n * 256 + v
  }
  return n
}

/** Hosts in one target entry, or null when it is not an IPv4 IP /
 *  CIDR / full-IP range. Hostnames and IPv6 return null. */
export function countHostsInEntry(entry: string): number | null {
  const raw = entry.trim()
  if (!raw || raw.includes(':')) return null
  const slash = raw.indexOf('/')
  if (slash >= 0) {
    const ip = parseIpv4(raw.slice(0, slash))
    const prefix = Number(raw.slice(slash + 1))
    if (ip === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null
    return 2 ** (32 - prefix)
  }
  const dash = raw.indexOf('-')
  if (dash >= 0) {
    const start = parseIpv4(raw.slice(0, dash).trim())
    const end = parseIpv4(raw.slice(dash + 1).trim())
    if (start === null || end === null || end < start) return null
    return end - start + 1
  }
  return parseIpv4(raw) === null ? null : 1
}

/** Hosts across a target string (or list), or null when any entry
 *  is unparseable. Empty input returns null (nothing to estimate). */
export function countHosts(targets: string | string[]): number | null {
  const entries = (Array.isArray(targets) ? targets : targets.split(/[\n,]+/))
    .map((t) => t.trim())
    .filter(Boolean)
  if (entries.length === 0) return null
  let total = 0
  for (const e of entries) {
    const n = countHostsInEntry(e)
    if (n === null) return null
    total += n
  }
  return total
}

/** Ports in a port list ("22,80,443" / "1-1024" / mixes), or null
 *  when any token is unparseable. Duplicates are counted once. */
export function countPorts(ports: string): number | null {
  const tokens = ports.split(',').map((t) => t.trim()).filter(Boolean)
  if (tokens.length === 0) return null
  const seen = new Set<number>()
  for (const tok of tokens) {
    const dash = tok.indexOf('-')
    if (dash >= 0) {
      const lo = Number(tok.slice(0, dash).trim())
      const hi = Number(tok.slice(dash + 1).trim())
      if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 1 || hi > 65535 || hi < lo) return null
      for (let p = lo; p <= hi; p++) seen.add(p)
    } else {
      const p = Number(tok)
      if (!Number.isInteger(p) || p < 1 || p > 65535) return null
      seen.add(p)
    }
  }
  return seen.size
}

/** Effective rate: the typed rate when it parses to a positive
 *  number, else the engine default (masscan 100, ZMap 10000), else
 *  null (unknown — the UI then shows no time estimate). */
export function parseRate(raw: string | number | null | undefined, fallback?: string | null): number | null {
  const v = typeof raw === 'number' ? raw : Number(String(raw ?? '').trim())
  if (Number.isFinite(v) && v > 0) return v
  const f = Number(String(fallback ?? '').trim())
  return Number.isFinite(f) && f > 0 ? f : null
}

export function estimateScan(
  targets: string | string[],
  ports: string,
  rateRaw: string | number | null | undefined,
  fallbackRate?: string | null,
  /** Host count from a POST /{slug}-runs/validate preview, when
   *  the form has one (or the stored run's expanded_targets count,
   *  for a running/completed run). Hostnames resolve server-side
   *  only, so this is the only honest count for them. Null /
   *  undefined falls back to parsing the raw string — hostnames
   *  without a preview still show "couldn't work it out", never
   *  an invented number. */
  resolvedHosts?: number | null,
): ScanEstimate {
  const hosts = resolvedHosts != null ? resolvedHosts : countHosts(targets)
  const portCount = countPorts(ports)
  const rate = parseRate(rateRaw, fallbackRate)
  const packets = hosts !== null && portCount !== null ? hosts * portCount : null
  const seconds = packets !== null && rate !== null && rate > 0 ? packets / rate : null
  return { hosts, ports: portCount, packets, rate, seconds }
}

/** "about 44 minutes" / "about 2 hours 5 minutes" / "about 30 seconds". */
export function formatApproxDuration(seconds: number): string {
  const s = Math.round(seconds)
  if (s < 60) return `about ${s} second${s === 1 ? '' : 's'}`
  const m = Math.round(s / 60)
  if (m < 60) return `about ${m} minute${m === 1 ? '' : 's'}`
  const h = Math.floor(m / 60)
  const rem = m % 60
  return rem === 0 ? `about ${h} hour${h === 1 ? '' : 's'}` : `about ${h} hour${h === 1 ? '' : 's'} ${rem} minute${rem === 1 ? '' : 's'}`
}

function formatCount(n: number): string {
  return n.toLocaleString('en-GB')
}

/**
 * One plain-language line for the run form, e.g.
 * "≈262,144 packets at 100/sec — about 44 minutes".
 * Returns null when there is nothing to estimate yet (no targets
 * or no ports typed); returns a "couldn't work it out" line when
 * the targets/ports are present but unparseable.
 *
 * timeoutSeconds is the effective wall-clock timeout for this
 * engine from Settings (masscan_timeout_seconds /
 * zmap_timeout_seconds): null = unknown (setting not loaded —
 * no clause), 0 = no time limit. The estimate must never show a
 * duration the app will not let the run reach (1.10.1 item 7):
 * when a timeout is set and the estimate exceeds it, the line
 * warns instead of promising a duration the run cannot have.
 */
export function timeoutClause(seconds: number | null, timeoutSeconds: number | null | undefined): string | null {
  if (timeoutSeconds === undefined || timeoutSeconds === null) return null
  if (timeoutSeconds <= 0) return 'No time limit — this run will not be stopped.'
  if (seconds !== null && seconds > timeoutSeconds) {
    return `Warning: this run would be stopped after ${formatApproxDuration(timeoutSeconds)} by your timeout setting — set it to 0 in Settings for no limit.`
  }
  return null
}

export function formatScanEstimate(
  e: ScanEstimate,
  hasInput: boolean,
  timeoutSeconds?: number | null,
): string | null {
  if (e.packets !== null && e.rate !== null && e.seconds !== null) {
    const base = `≈${formatCount(e.packets)} packets at ${formatCount(e.rate)}/sec — ${formatApproxDuration(e.seconds)}`
    const clause = timeoutClause(e.seconds, timeoutSeconds)
    return clause ? `${base} · ${clause}` : base
  }
  if (!hasInput) return null
  return 'Couldn’t work out how long this will take from the targets/ports above — check the format (IP, CIDR or range, e.g. 192.168.1.0/24), or use Resolve for hostnames.'
}

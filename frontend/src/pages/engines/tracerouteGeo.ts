/**
 * Visual traceroute geo-map pure logic: hop classification (plotted
 * vs honestly not plotted), path segment building (dashed across
 * unplotted/filtered hops, ASN boundaries) and hop filtering.
 * Mirrors backend/app/services/traceroute_path.py semantics.
 */
import type { Hop } from './traceroute'

export type HopPlacement = 'city' | 'country' | 'unknown' | 'not_applicable'

export interface HopClassification {
  plotted: boolean
  placement: HopPlacement
  reason: string
}

export function classifyHop(h: Hop): HopClassification {
  const scope = (h.scope ?? '').toLowerCase()
  if (!h.responderIp || scope === 'silent') {
    return { plotted: false, placement: 'not_applicable', reason: 'Silent — no reply, so no location is known' }
  }
  if (scope === 'cgnat') {
    return { plotted: false, placement: 'not_applicable', reason: 'CGNAT / provider-local — not plotted' }
  }
  if (scope === 'private' || scope === 'blocked' || h.isPrivate) {
    return { plotted: false, placement: 'not_applicable', reason: 'Private/local address — not plotted' }
  }
  const hasCoords =
    h.latitude !== null && h.longitude !== null &&
    Math.abs(h.latitude) <= 90 && Math.abs(h.longitude) <= 180
  if (!hasCoords) {
    return { plotted: false, placement: 'unknown', reason: 'Public hop with no geo location in DB-IP Lite' }
  }
  const placement: HopPlacement =
    h.geoPlacement === 'city' || h.geoPlacement === 'country'
      ? h.geoPlacement
      : h.city ? 'city' : 'country'
  return {
    plotted: true,
    placement,
    reason: placement === 'city'
      ? 'Approximate city location'
      : 'Country-level only — placed at the country centre',
  }
}

export interface PlottedHop {
  hop: Hop
  point: [number, number]
  placement: HopPlacement
}

export interface PathSegment {
  from: PlottedHop
  to: PlottedHop
  /** Dashed when unplotted or filtered-out hops sit between the two
   *  plotted points — a visual connector, not a direct route claim. */
  dashed: boolean
  skippedTtls: number[]
  asnBoundary: boolean
  asnLabel: string | null
}

/** Plotted hops in TTL order (ECMP responders each plotted). */
export function plottedHops(hops: Hop[]): PlottedHop[] {
  const out: PlottedHop[] = []
  for (const hop of hops) {
    const cls = classifyHop(hop)
    if (cls.plotted && hop.latitude !== null && hop.longitude !== null) {
      out.push({ hop, point: [hop.latitude, hop.longitude], placement: cls.placement })
    }
  }
  return out
}

/**
 * Segments between consecutive plotted hops of the *shown* set.
 * `allHops` is the unfiltered path: any TTL between two plotted
 * points that is not itself a shown plotted hop makes the segment
 * dashed and is listed, so filtering never falsifies the path.
 */
export function buildSegments(shown: Hop[], allHops: Hop[]): PathSegment[] {
  const plotted = plottedHops(shown)
  const shownPlottedTtls = new Set(plotted.map((p) => p.hop.ttl))
  const allTtls = [...new Set(allHops.map((h) => h.ttl))].sort((a, b) => a - b)
  const segments: PathSegment[] = []
  for (let i = 1; i < plotted.length; i += 1) {
    const from = plotted[i - 1]
    const to = plotted[i]
    const skipped = allTtls.filter(
      (ttl) => ttl > from.hop.ttl && ttl < to.hop.ttl && !shownPlottedTtls.has(ttl),
    )
    const asnBoundary = Boolean(
      from.hop.asn && to.hop.asn && from.hop.asn !== to.hop.asn,
    )
    segments.push({
      from,
      to,
      dashed: skipped.length > 0 || to.hop.ttl - from.hop.ttl > 1,
      skippedTtls: skipped,
      asnBoundary,
      asnLabel: asnBoundary
        ? `AS${from.hop.asn}${from.hop.asnOrg ? ` ${from.hop.asnOrg}` : ''} → AS${to.hop.asn}${to.hop.asnOrg ? ` ${to.hop.asnOrg}` : ''}`
        : null,
    })
  }
  return segments
}

// ---------------------------------------------------------------------------
// Hop filters
// ---------------------------------------------------------------------------

export interface HopFilters {
  keyword: string
  asn: string
  isp: string
  country: string
  city: string
  ip: string
  minLoss: string
  maxLoss: string
  minLatency: string
  maxLatency: string
  scope: string // '' | silent | private | cgnat | public | no-geo | country-only | destination
  destinationOnly: boolean
}

export const EMPTY_HOP_FILTERS: HopFilters = {
  keyword: '', asn: '', isp: '', country: '', city: '', ip: '',
  minLoss: '', maxLoss: '', minLatency: '', maxLatency: '',
  scope: '', destinationOnly: false,
}

export function hopFiltersActive(f: HopFilters): boolean {
  return Object.entries(f).some(([, v]) => v !== '' && v !== false)
}

/** IPv4 CIDR / exact-IP match; IPv6 exact/prefix text match. Returns
 *  null when the filter text is not a usable IP/subnet. */
export function ipMatchesFilter(ip: string | null, filter: string): boolean | null {
  const text = filter.trim()
  if (!text) return true
  const [addr, prefixRaw] = text.split('/')
  const parts = addr.split('.').map(Number)
  const isV4 = parts.length === 4 && parts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
  if (!isV4) {
    // IPv6: exact match, or CIDR via prefix-bit compare on groups.
    if (!addr.includes(':')) return null
    if (!ip) return false
    if (prefixRaw === undefined) return ip.toLowerCase() === addr.toLowerCase()
    const prefix = Number(prefixRaw)
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null
    const expand = (s: string): number[] | null => {
      const [left, right] = s.toLowerCase().split('::')
      const l = left ? left.split(':').filter(Boolean) : []
      const r = right ? right.split(':').filter(Boolean) : []
      if (right === undefined && l.length !== 8) return null
      const groups = [...l, ...Array(Math.max(0, 8 - l.length - r.length)).fill('0'), ...r]
      if (groups.length !== 8) return null
      const nums = groups.map((g) => parseInt(g, 16))
      return nums.every((n) => Number.isFinite(n) && n >= 0 && n <= 0xffff) ? nums : null
    }
    const a = expand(addr)
    const b = expand(ip)
    if (!a || !b) return ip.toLowerCase() === addr.toLowerCase()
    let remaining = prefix
    for (let i = 0; i < 8 && remaining > 0; i += 1) {
      const bits = Math.min(16, remaining)
      const mask = bits === 16 ? 0xffff : (0xffff << (16 - bits)) & 0xffff
      if ((a[i] & mask) !== (b[i] & mask)) return false
      remaining -= bits
    }
    return true
  }
  const prefix = prefixRaw === undefined ? 32 : Number(prefixRaw)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null
  if (!ip) return false
  const ipParts = ip.split('.').map(Number)
  if (ipParts.length !== 4 || ipParts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false
  const toInt = (p: number[]) => ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return (toInt(parts) & mask) === (toInt(ipParts) & mask)
}

function numInRange(value: number | null, min: string, max: string): boolean {
  if (min.trim() !== '' && (value === null || value < Number(min))) return false
  if (max.trim() !== '' && (value === null || value > Number(max))) return false
  return true
}

export function hopMatchesFilters(h: Hop, f: HopFilters): boolean {
  const cls = classifyHop(h)
  const scope = (h.scope ?? '').toLowerCase()
  if (f.destinationOnly && !h.isDestination) return false
  if (f.asn.trim()) {
    const want = f.asn.trim().replace(/^AS/i, '')
    if (h.asn !== want) return false
  }
  if (f.isp.trim() && !(h.asnOrg ?? '').toLowerCase().includes(f.isp.trim().toLowerCase())) return false
  if (f.country.trim()) {
    const q = f.country.trim().toLowerCase()
    if (!(h.countryCode ?? '').toLowerCase().includes(q) &&
        !(h.countryName ?? '').toLowerCase().includes(q)) return false
  }
  if (f.city.trim() && !(h.city ?? '').toLowerCase().includes(f.city.trim().toLowerCase())) return false
  if (f.ip.trim()) {
    const matched = ipMatchesFilter(h.responderIp, f.ip)
    if (matched !== true) return false
  }
  if (!numInRange(h.lossPct, f.minLoss, f.maxLoss)) return false
  if (!numInRange(h.avgMs, f.minLatency, f.maxLatency)) return false
  if (f.scope) {
    const ok =
      f.scope === 'silent' ? !h.responderIp || scope === 'silent'
      : f.scope === 'private' ? scope === 'private' || h.isPrivate
      : f.scope === 'cgnat' ? scope === 'cgnat'
      : f.scope === 'public' ? Boolean(h.responderIp) && scope === 'public'
      : f.scope === 'no-geo' ? Boolean(h.responderIp) && scope === 'public' && !cls.plotted
      : f.scope === 'country-only' ? cls.plotted && cls.placement === 'country'
      : f.scope === 'destination' ? h.isDestination
      : false
    if (!ok) return false
  }
  if (f.keyword.trim()) {
    const haystack = [h.responderIp, h.responderName, h.asn ? `AS${h.asn}` : '',
      h.asnOrg, h.countryCode, h.countryName, h.city, h.region, h.scope,
      ...h.replyTypes, ...h.annotations].filter(Boolean).join(' ').toLowerCase()
    const words = f.keyword.trim().toLowerCase().split(/\s+/)
    if (!words.every((w) => haystack.includes(w))) return false
  }
  return true
}

export function filterHops(hops: Hop[], f: HopFilters): Hop[] {
  return hops.filter((h) => hopMatchesFilters(h, f))
}

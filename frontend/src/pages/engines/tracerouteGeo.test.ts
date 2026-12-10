import { describe, expect, it } from 'vitest'
import type { Hop } from './traceroute'
import {
  EMPTY_HOP_FILTERS, buildSegments, classifyHop, filterHops,
  ipMatchesFilter, plottedHops,
} from './tracerouteGeo'

function hop(partial: Partial<Hop>): Hop {
  return {
    ttl: 1, responderIp: null, responderName: null, addressFamily: 'ipv4',
    scope: 'public', sent: 10, received: 10, lossPct: 0, lastMs: 1,
    avgMs: 1, bestMs: 1, worstMs: 1, jitterMs: 0, replyTypes: [],
    asn: null, asnOrg: null, countryCode: null, countryName: null,
    city: null, region: null, geoPlacement: null, latitude: null,
    longitude: null, geoEdition: null, isDestination: false,
    isPrivate: false, annotations: [], ...partial,
  }
}

const HOPS: Hop[] = [
  hop({ ttl: 1, responderIp: '192.168.1.1', scope: 'private', isPrivate: true }),
  hop({ ttl: 2, responderIp: null, scope: 'silent', lossPct: 100, avgMs: null }),
  hop({ ttl: 3, responderIp: '100.64.1.1', scope: 'cgnat', isPrivate: true }),
  hop({ ttl: 4, responderIp: '203.0.113.9', asn: '64500', asnOrg: 'Example Transit',
    city: 'London', countryCode: 'GB', countryName: 'United Kingdom',
    latitude: 51.5, longitude: -0.12, geoPlacement: 'city', lossPct: 10, avgMs: 20 }),
  hop({ ttl: 5, responderIp: '198.51.100.7', asn: '64501', asnOrg: 'Example Cloud',
    countryCode: 'FR', countryName: 'France', latitude: 46.6, longitude: 2.5,
    geoPlacement: 'country', avgMs: 35, isDestination: true }),
  hop({ ttl: 6, responderIp: '198.51.100.8', asn: '64501', asnOrg: 'Example Cloud', avgMs: 36 }),
]

describe('classifyHop', () => {
  it('never plots private/CGNAT/silent/no-geo hops', () => {
    expect(HOPS.map((h) => classifyHop(h).plotted))
      .toEqual([false, false, false, true, true, false])
    expect(classifyHop(HOPS[4]).placement).toBe('country')
    expect(classifyHop(HOPS[5]).placement).toBe('unknown')
    expect(plottedHops(HOPS).map((p) => p.hop.ttl)).toEqual([4, 5])
  })
})

describe('buildSegments', () => {
  it('marks ASN boundaries and dashed gaps honestly', () => {
    const segments = buildSegments(HOPS, HOPS)
    expect(segments).toHaveLength(1)
    expect(segments[0].asnBoundary).toBe(true)
    expect(segments[0].asnLabel).toContain('AS64500')
    expect(segments[0].dashed).toBe(false)
  })
  it('filtering a plotted hop out makes the connector dashed', () => {
    const shown = filterHops(HOPS, { ...EMPTY_HOP_FILTERS, asn: '64501' })
    // Only hop 5 plotted in shown set: no segment, nothing invented.
    expect(buildSegments(shown, HOPS)).toHaveLength(0)
    const withGap = [
      ...HOPS,
      hop({ ttl: 7, responderIp: '198.51.100.9', asn: '64501',
        latitude: 48.8, longitude: 2.3, geoPlacement: 'city', city: 'Paris' }),
    ]
    const filtered = withGap.filter((h) => h.ttl !== 5)
    const segments = buildSegments(filtered, withGap)
    const last = segments[segments.length - 1]
    expect(last.dashed).toBe(true)
    expect(last.skippedTtls).toContain(5)
  })
})

describe('filterHops', () => {
  const ttls = (patch: Partial<typeof EMPTY_HOP_FILTERS>) =>
    filterHops(HOPS, { ...EMPTY_HOP_FILTERS, ...patch }).map((h) => h.ttl)
  it('filters by asn/isp/country/city/ip/subnet', () => {
    expect(ttls({ asn: 'AS64501' })).toEqual([5, 6])
    expect(ttls({ isp: 'transit' })).toEqual([4])
    expect(ttls({ country: 'france' })).toEqual([5])
    expect(ttls({ city: 'london' })).toEqual([4])
    expect(ttls({ ip: '198.51.100.0/24' })).toEqual([5, 6])
  })
  it('filters by loss/latency/scope/destination/keyword', () => {
    expect(ttls({ minLoss: '5' })).toEqual([2, 4])
    expect(ttls({ maxLatency: '21' })).toEqual([1, 3, 4])
    expect(ttls({ scope: 'silent' })).toEqual([2])
    expect(ttls({ scope: 'no-geo' })).toEqual([6])
    expect(ttls({ scope: 'country-only' })).toEqual([5])
    expect(ttls({ destinationOnly: true })).toEqual([5])
    expect(ttls({ keyword: 'example cloud' })).toEqual([5, 6])
  })
})

describe('ipMatchesFilter', () => {
  it('handles v4 CIDR, exact, invalid and v6 prefix', () => {
    expect(ipMatchesFilter('203.0.113.9', '203.0.113.0/24')).toBe(true)
    expect(ipMatchesFilter('203.0.114.9', '203.0.113.0/24')).toBe(false)
    expect(ipMatchesFilter('203.0.113.9', '203.0.113.9')).toBe(true)
    expect(ipMatchesFilter('203.0.113.9', 'bogus')).toBeNull()
    expect(ipMatchesFilter('2001:db8::1', '2001:db8::/32')).toBe(true)
    expect(ipMatchesFilter(null, '203.0.113.0/24')).toBe(false)
  })
})

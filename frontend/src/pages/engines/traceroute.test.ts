/**
 * Traceroute logic (MosNIC 1.34.0): destination parsing and
 * classification, form validation and create body, settings
 * defaults, hop parsing/grouping, interpretation honesty and the
 * flexible compare diff. Plus the permission grants and the
 * engine config shape.
 */
import { describe, expect, it } from 'vitest'
import {
  ALL_PERMISSIONS,
  DEFAULT_ROLE_PERMISSIONS,
  FALLBACK_CATALOGUE,
  PERMISSION_GROUP_ORDER,
} from '../../api/permissions'
import type { EngineResult, EngineRun } from '../../api/types'
import { tracerouteConfig } from './engineConfigs'
import {
  DEFAULT_FORM,
  buildTracerouteBody,
  classifyDestination,
  compareDiffLines,
  formDefaultsFromSettings,
  groupHopsByTtl,
  hopsFromResults,
  interpretationNotes,
  parseDestinationInput,
  validateTracerouteForm,
  type TracerouteFormState,
} from './traceroute'

function form(patch: Partial<TracerouteFormState> = {}): TracerouteFormState {
  return { ...DEFAULT_FORM, destination: '192.168.1.1', ...patch }
}

describe('destination parsing and classification', () => {
  it('reduces a pasted URL to host + preset, never fetching it', () => {
    expect(parseDestinationInput('https://example.com/some/page?x=1')).toEqual({
      destination: 'example.com',
      probeType: 'https',
      port: undefined,
      fromUrl: true,
    })
    expect(parseDestinationInput('http://192.168.1.5:8080/').destination).toBe('192.168.1.5')
    expect(parseDestinationInput('[2001:db8::1]').destination).toBe('2001:db8::1')
  })

  it('classifies private, public, maybe-public, blocked and invalid', () => {
    expect(classifyDestination('192.168.1.1').cls).toBe('private')
    expect(classifyDestination('10.0.0.5').cls).toBe('private')
    expect(classifyDestination('172.16.0.5').cls).toBe('private')
    expect(classifyDestination('fd00::1').cls).toBe('private')
    expect(classifyDestination('router.local').cls).toBe('private')
    expect(classifyDestination('gateway').cls).toBe('private')
    expect(classifyDestination('8.8.8.8').cls).toBe('public')
    expect(classifyDestination('2606:4700:4700::1111').cls).toBe('public')
    expect(classifyDestination('example.com').cls).toBe('maybe-public')
    expect(classifyDestination('127.0.0.1').cls).toBe('blocked')
    expect(classifyDestination('100.64.0.1').cls).toBe('blocked')
    expect(classifyDestination('fe80::1').cls).toBe('blocked')
    expect(classifyDestination('192.168.1.0/24').cls).toBe('invalid')
    expect(classifyDestination('a.example.com, b.example.com').cls).toBe('invalid')
    expect(classifyDestination('999.1.1.1').cls).toBe('invalid')
    expect(classifyDestination('').cls).toBe('invalid')
  })
})

describe('form validation and create body', () => {
  it('builds the contract body for a LAN run (HTTPS default)', () => {
    const body = buildTracerouteBody(form())
    expect(body.target).toBe('192.168.1.1')
    expect(body.options).toMatchObject({
      probe_type: 'https',
      destination_port: 443,
      dns_transport: 'udp',
      address_family: 'auto',
      max_hops: 30,
      probes_per_hop: 10,
      timeout_seconds: 2,
      interval_ms: 50,
      packet_size: 64,
      first_ttl: 1,
      paris_mode: true,
      reverse_dns: true,
      source_node_id: null,
      public_confirmed: false,
      confirm_destination: '',
    })
    expect(validateTracerouteForm(form())).toBeNull()
  })

  it('preset ports: https 443 fixed, tcp editable, dns transport carried', () => {
    expect(buildTracerouteBody(form({ probeType: 'https', destinationPort: '8443' })).options.destination_port).toBe(443)
    expect(buildTracerouteBody(form({ probeType: 'http' })).options.destination_port).toBe(80)
    expect(buildTracerouteBody(form({ probeType: 'tcp', destinationPort: '22' })).options.destination_port).toBe(22)
    expect(buildTracerouteBody(form({ probeType: 'tcp' })).options.destination_port).toBe(443)
    expect(buildTracerouteBody(form({ probeType: 'udp' })).options.destination_port).toBe(33434)
    const dns = buildTracerouteBody(form({ probeType: 'dns', dnsTransport: 'tcp' }))
    expect(dns.options.destination_port).toBe(53)
    expect(dns.options.dns_transport).toBe('tcp')
  })

  it('public destinations need the tick and the typed destination', () => {
    const pub = form({ destination: '8.8.8.8', probeType: 'https' })
    expect(validateTracerouteForm(pub)).toMatch(/public-destination confirmation/)
    expect(validateTracerouteForm({ ...pub, publicConfirmed: true })).toMatch(/Type the destination exactly/)
    const ok = { ...pub, publicConfirmed: true, confirmDestination: '8.8.8.8' }
    expect(validateTracerouteForm(ok)).toBeNull()
    expect(buildTracerouteBody(ok).options).toMatchObject({
      public_confirmed: true,
      confirm_destination: '8.8.8.8',
    })
    // A public-looking name is treated the same way.
    expect(validateTracerouteForm(form({ destination: 'example.com' }))).toMatch(/public/)
  })

  it('rejects out-of-range advanced values and blocked destinations', () => {
    expect(validateTracerouteForm(form({ maxHops: '65' }))).toMatch(/Max hops/)
    expect(validateTracerouteForm(form({ probesPerHop: '0' }))).toMatch(/Probes per hop/)
    expect(validateTracerouteForm(form({ timeoutSeconds: '9' }))).toMatch(/Timeout/)
    expect(validateTracerouteForm(form({ firstTtl: '31' }))).toMatch(/First TTL/)
    expect(validateTracerouteForm(form({ probeType: 'tcp', destinationPort: '70000' }))).toMatch(/Destination port/)
    expect(validateTracerouteForm(form({ destination: '127.0.0.1' }))).toMatch(/cannot be traceroute destinations/)
  })

  it('settings defaults pre-fill the form', () => {
    const defaults = formDefaultsFromSettings({
      traceroute_default_probe_type: 'https',
      traceroute_default_max_hops: '20',
      traceroute_default_probes_per_hop: '50',
      traceroute_paris_mode: 'false',
      traceroute_reverse_dns: 'true',
    })
    expect(defaults.probeType).toBe('https')
    expect(defaults.maxHops).toBe('20')
    expect(defaults.probesPerHop).toBe('50')
    expect(defaults.parisMode).toBe(false)
    expect(defaults.reverseDns).toBe(true)
    expect(formDefaultsFromSettings(null)).toEqual(DEFAULT_FORM)
    expect(formDefaultsFromSettings({ traceroute_default_probe_type: 'bogus' }).probeType).toBe('https')
  })
})

const HOP_ROWS: EngineResult[] = [
  {
    id: 1, kind: 'hop', value: '1:192.168.1.1', source: 'probe',
    extra: {
      ttl: 1, responder_ip: '192.168.1.1', responder_name: 'gateway.local',
      address_family: 'ipv4', scope: 'private', sent: 10, received: 10, loss_pct: 0,
      last_ms: 1.2, avg_ms: 1.1, best_ms: 0.9, worst_ms: 1.8, jitter_ms: 0.2,
      reply_types: ['time_exceeded'], is_private: true, is_destination: false,
    },
  },
  {
    id: 2, kind: 'hop', value: '2:*', source: 'probe',
    extra: { ttl: 2, responder_ip: null, sent: 10, received: 0, loss_pct: 100 },
  },
  {
    id: 3, kind: 'hop', value: '3:203.0.113.9', source: 'probe',
    extra: {
      ttl: 3, responder_ip: '203.0.113.9', scope: 'public', sent: 10, received: 8,
      loss_pct: 20, avg_ms: 12.5, jitter_ms: 1.4, asn: 64500, asn_org: 'Example ISP',
      country_code: 'GB', country_name: 'United Kingdom', city: 'London',
      latitude: 51.5, longitude: -0.12, geo_edition: 'dbip-lite', is_destination: true,
    },
  },
  { id: 4, kind: 'host', value: 'not-a-hop', source: 'probe', extra: {} },
]

describe('hop parsing and interpretation', () => {
  it('parses hop rows, keeps silent hops, groups by TTL', () => {
    const hops = hopsFromResults(HOP_ROWS)
    expect(hops).toHaveLength(3)
    expect(hops[1].responderIp).toBeNull()
    expect(hops[2].asn).toBe('64500')
    expect(hops[2].isDestination).toBe(true)
    expect(groupHopsByTtl(hops).map((g) => g.ttl)).toEqual([1, 2, 3])
    // Value fallback when extra is thin (imports).
    const thin = hopsFromResults([{ kind: 'hop', value: '4:2001:db8::5', source: 'import', extra: {} }])
    expect(thin[0].ttl).toBe(4)
    expect(thin[0].responderIp).toBe('2001:db8::5')
  })

  it('server notes win; otherwise notes are derived honestly', () => {
    const hops = hopsFromResults(HOP_ROWS)
    const withNotes = {
      id: '1', target: 'x', status: 'completed',
      options: { summary: { reached: true, notes: ['Server note.'] } },
    } as EngineRun
    expect(interpretationNotes(withNotes, hops)).toEqual(['Server note.'])
    const derived = interpretationNotes(null, hops).join(' ')
    expect(derived).toMatch(/Destination reached in 3 hops/)
    expect(derived).toMatch(/did not reply/)
    expect(derived).toMatch(/not necessarily down/)
    expect(derived).toMatch(/continues to the destination/)
    expect(derived).toMatch(/leaves the local network around hop 3/)
  })

  it('middle-hop-only loss is downgraded to rate-limiting', () => {
    const rows: EngineResult[] = [
      { kind: 'hop', value: '1:192.168.1.1', extra: { ttl: 1, responder_ip: '192.168.1.1', loss_pct: 50, is_private: true } },
      { kind: 'hop', value: '2:192.168.1.5', extra: { ttl: 2, responder_ip: '192.168.1.5', loss_pct: 0, is_destination: true } },
    ]
    const notes = interpretationNotes(null, hopsFromResults(rows)).join(' ')
    expect(notes).toMatch(/usually probe rate-limiting/)
  })
})

describe('compare diff flattening', () => {
  it('handles changed-hop arrays and scalar summaries', () => {
    const lines = compareDiffLines({
      changed_hops: [
        { ttl: 3, field: 'responder_ip', before: '203.0.113.1', after: '203.0.113.9' },
        { ttl: 4, message: 'Hop 4 went silent' },
      ],
      reached: { before: true, after: false },
      hop_count_delta: 2,
    })
    expect(lines).toContain('Hop 3: responder ip: 203.0.113.1 → 203.0.113.9')
    expect(lines).toContain('Hop 4 went silent')
    expect(lines.some((l) => l.includes('reached'))).toBe(true)
    expect(lines.some((l) => l.includes('hop count delta: 2'))).toBe(true)
    expect(compareDiffLines({})).toEqual([])
    expect(compareDiffLines(null)).toEqual([])
  })
})

describe('permissions and config (1.34.0)', () => {
  const KEYS = [
    'traceroute.view', 'traceroute.run', 'traceroute.run.public', 'traceroute.cancel',
    'traceroute.import', 'traceroute.export', 'traceroute.archive', 'traceroute.delete',
  ]
  it('catalogue carries exactly the 8 keys in their own group', () => {
    const group = FALLBACK_CATALOGUE.find((g) => g.group === 'Passive Discovery — Traceroute')
    expect(group?.permissions.map((p) => p.key)).toEqual(KEYS)
    expect(PERMISSION_GROUP_ORDER).toContain('Passive Discovery — Traceroute')
    for (const k of KEYS) expect(ALL_PERMISSIONS).toContain(k)
  })

  it('junior view+run, senior all but delete, manager/super all', () => {
    const junior = DEFAULT_ROLE_PERMISSIONS.junior
    expect(junior).toContain('traceroute.view')
    expect(junior).toContain('traceroute.run')
    expect(junior).not.toContain('traceroute.run.public')
    expect(junior).not.toContain('traceroute.delete')
    const senior = DEFAULT_ROLE_PERMISSIONS.senior
    for (const k of KEYS.filter((k) => k !== 'traceroute.delete')) expect(senior).toContain(k)
    expect(senior).not.toContain('traceroute.delete')
    for (const k of KEYS) {
      expect(DEFAULT_ROLE_PERMISSIONS.manager).toContain(k)
      expect(DEFAULT_ROLE_PERMISSIONS.superadmin).toContain(k)
    }
  })

  it('config is a table engine with the custom results surface', () => {
    expect(tracerouteConfig.slug).toBe('traceroute')
    expect(tracerouteConfig.isScanEngine).toBe(false)
    expect(tracerouteConfig.resultKinds).toEqual(['hop'])
    expect(tracerouteConfig.resultsReplaceGeneric).toBe(true)
    expect(tracerouteConfig.hideGraphTab).toBe(true)
    expect(tracerouteConfig.versionNote).toContain('1.34.0')
  })
})

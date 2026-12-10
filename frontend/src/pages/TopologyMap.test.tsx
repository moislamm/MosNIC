/**
 * @vitest-environment jsdom
 *
 * Topology world map (MosNIC 1.30.14): the Map view joins the
 * Combined/L2/L3 switcher, saved defaults are adopted on first
 * load, source/verdict filters re-fetch with API params, saving
 * defaults POSTs the preset + threshold, and the geo-missing /
 * threshold empty states use the brief §7 wording. The Leaflet
 * component itself is mocked — jsdom cannot run Leaflet — so these
 * tests cover the page's filter/state logic around it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { forwardRef, type ReactNode } from 'react'

vi.mock('../api/client', () => ({
  api: {
    get: vi.fn(),
    getAssetClasses: vi.fn(),
    getTags: vi.fn(),
  },
  buildQuery: (params: Record<string, unknown>) => {
    const q = new URLSearchParams()
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
    const s = q.toString()
    return s ? `?${s}` : ''
  },
  getErrorMessage: (e: unknown) => (e instanceof Error ? e.message : 'Unknown error'),
}))

vi.mock('../api/topologyMap', () => ({
  getTopologyMap: vi.fn(),
  saveTopologyMapDefaults: vi.fn(),
  formatMapBytes: (bytes: number | null | undefined) =>
    bytes === null || bytes === undefined ? '—' : bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : `${bytes} B`,
}))

vi.mock('../api/discovery', () => ({
  getTopologyChildren: vi.fn(),
}))

vi.mock('../components/Layout', () => ({
  PageHeader: ({ title, sub, actions }: { title: string; sub?: string; actions?: ReactNode }) => (
    <div>
      <h1>{title}</h1>
      {sub && <p>{sub}</p>}
      {actions}
    </div>
  ),
}))

vi.mock('../components/HelpGuide', () => ({
  HelpGuideLink: () => null,
}))

vi.mock('../components/ForceGraph', () => ({
  default: forwardRef<HTMLDivElement>(function ForceGraphMock(_, ref) {
    return <div ref={ref} data-testid="force-graph" />
  }),
  NodeIcon: () => null,
}))

vi.mock('../components/Posture', () => ({
  SCORE_COLORS: { good: '#16a34a', fair: '#d97706', poor: '#ea580c', critical: '#dc2626' },
  SCORE_LABELS: { good: 'Good', fair: 'Fair', poor: 'Poor', critical: 'Critical' },
  ScoreBadge: () => null,
  scoreBand: () => 'good',
}))

vi.mock('../components/TopologyMap', () => ({
  default: ({ markers, lines }: { markers: unknown[]; lines: unknown[] }) => (
    <div data-testid="topology-map">
      {markers.length} markers · {lines.length} lines
    </div>
  ),
}))

vi.mock('../theme', () => ({
  storedIconSet: () => 'standard',
}))

import { api } from '../api/client'
import { getTopologyMap, saveTopologyMapDefaults, type TopologyMapResponse } from '../api/topologyMap'
import Topology from './Topology'

afterEach(() => cleanup())
beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(api.get).mockImplementation(async (path: string) => {
    if (path.startsWith('/topology')) {
      return {
        nodes: [
          {
            id: 1,
            ip: '192.168.1.10',
            hostname: 'nas',
            os_name: null,
            mac_vendor: null,
            status: 'active',
            subnet: '192.168.1.0/24',
            open_ports: 2,
            score: 90,
            band: 'good',
            device_type: 'server',
          },
        ],
        edges: [],
        edge_meaning: 'Confirmed links are solid.',
      } as never
    }
    return {} as never
  })
  vi.mocked(api.getAssetClasses).mockResolvedValue([])
  vi.mocked(api.getTags).mockResolvedValue([])
  vi.mocked(saveTopologyMapDefaults).mockResolvedValue({ range_preset: 'today', min_bytes: 1024 * 1024 })
})

function geo(overrides: Record<string, unknown> = {}) {
  return {
    country: 'GB',
    country_name: 'United Kingdom',
    city: 'London',
    region: 'England',
    latitude: 51.5,
    longitude: -0.12,
    asn: 12345,
    asn_org: 'Example ISP',
    placement: 'city',
    fetched_at: '2026-12-07T00:00:00Z',
    cached: true,
    ...overrides,
  }
}

function mapData(overrides: Partial<TopologyMapResponse> = {}): TopologyMapResponse {
  return {
    geo_status: {
      state: 'ready',
      edition: '2026-12',
      edition_label: 'December 2026 edition',
      downloaded_at: '2026-12-05T00:00:00Z',
      last_attempt_at: '2026-12-05T00:00:00Z',
      last_error: null,
      files: { city: true, country: true, asn: true },
      attribution: 'IP Geolocation by DB-IP',
    },
    home: { ip: '203.0.113.10', geo: geo() as never },
    home_known: true,
    ioc_enabled: false,
    markers: [
      {
        ip: '203.0.113.10',
        label: 'You — home',
        kind: 'home',
        device_id: null,
        finding_id: null,
        hostname: null,
        band: null,
        score: null,
        open_ports: null,
        geo: geo() as never,
      },
      {
        ip: '198.51.100.20',
        label: 'example-host',
        kind: 'device',
        device_id: 7,
        finding_id: null,
        hostname: 'example-host',
        band: 'fair',
        score: 65,
        open_ports: 3,
        geo: geo({ country: 'US', country_name: 'United States', city: 'New York', asn_org: 'Other Net' }) as never,
      },
    ],
    markers_total: 2,
    markers_truncated: false,
    lines: [
      {
        src_ip: '203.0.113.10',
        dst_ip: '198.51.100.20',
        src_label: 'You — home',
        dst_label: 'example-host',
        src_is_home: true,
        dst_is_home: false,
        src_geo: geo() as never,
        dst_geo: geo({ country: 'US', country_name: 'United States' }) as never,
        bytes: 5 * 1024 * 1024,
        packets: 4000,
        flow_count: 12,
        verdict: 'not_checked',
        width_px: 5,
      },
    ],
    sources: [{ value: '203.0.113.10', label: 'You — home', bytes: 5 * 1024 * 1024 }],
    destinations: [{ value: '198.51.100.20', label: 'example-host', bytes: 5 * 1024 * 1024 }],
    could_not_place: [],
    could_not_place_count: 0,
    totals: { pairs: 1, bytes: 5 * 1024 * 1024, lines_shown: 1, lines_below_threshold: 0, traffic_in_range: true },
    range: { from: null, to: null, clamped: false, retention_days: 90 },
    defaults: { range_preset: 'today', min_bytes: 1024 * 1024 },
    ...overrides,
  }
}

async function renderAndOpenMap() {
  render(
    <MemoryRouter>
      <Topology />
    </MemoryRouter>,
  )
  // Graph is the default view, with its own toolbar.
  expect(await screen.findByTestId('force-graph')).toBeTruthy()
  expect(screen.getByText('Fit to screen')).toBeTruthy()
  fireEvent.click(screen.getByRole('button', { name: 'Map' }))
}

describe('Topology Map view (1.30.14)', () => {
  it('switch renders filter bar, legend and attribution; filters and save-defaults hit the API', async () => {
    vi.mocked(getTopologyMap).mockResolvedValue(mapData())
    await renderAndOpenMap()

    expect(await screen.findByTestId('topology-map')).toBeTruthy()
    expect(screen.getByText('2 markers · 1 lines')).toBeTruthy()
    // Graph chrome is hidden in Map view; subtitle reflects it.
    expect(screen.queryByText('Fit to screen')).toBeNull()
    expect(screen.getByText(/Map view · public IPs and line traffic/)).toBeTruthy()
    // First load is bare so the backend applies saved defaults,
    // which are then adopted into the controls.
    expect(getTopologyMap).toHaveBeenCalledWith({})
    await waitFor(() =>
      expect(getTopologyMap).toHaveBeenCalledWith(
        expect.objectContaining({ min_bytes: 1024 * 1024, from: expect.any(String), to: expect.any(String) }),
      ),
    )
    expect((screen.getByLabelText('Minimum traffic threshold') as HTMLSelectElement).value).toBe(String(1024 * 1024))
    // Legend, including the threat-feeds-off wording, and footer.
    expect(screen.getByText('Malicious')).toBeTruthy()
    expect(screen.getAllByText('Clean').length).toBeGreaterThan(0)
    expect(screen.getByText('Not checked — threat feeds are off')).toBeTruthy()
    expect(screen.getByText('Thicker line = more data')).toBeTruthy()
    expect(screen.getByText(/Lines from home cover all traffic from your LAN/)).toBeTruthy()
    const attribution = screen.getByRole('link', { name: 'IP Geolocation by DB-IP' })
    expect(attribution.getAttribute('href')).toBe('https://db-ip.com')
    expect(screen.getByText(/December 2026 edition/)).toBeTruthy()

    // Save defaults POSTs the adopted preset + threshold.
    fireEvent.click(screen.getByRole('button', { name: 'Save as my defaults' }))
    await waitFor(() =>
      expect(saveTopologyMapDefaults).toHaveBeenCalledWith({ range_preset: 'today', min_bytes: 1024 * 1024 }),
    )
    expect(await screen.findByText(/Saved as your defaults/)).toBeTruthy()

    // Source + verdict filters re-fetch with API params.
    fireEvent.change(screen.getByLabelText('Filter by source'), { target: { value: '203.0.113.10' } })
    await waitFor(() =>
      expect(getTopologyMap).toHaveBeenLastCalledWith(
        expect.objectContaining({ src: '203.0.113.10', min_bytes: 1024 * 1024 }),
      ),
    )
    fireEvent.change(screen.getByLabelText('Filter by verdict'), { target: { value: 'malicious' } })
    await waitFor(() =>
      expect(getTopologyMap).toHaveBeenLastCalledWith(
        expect.objectContaining({ src: '203.0.113.10', verdict: 'malicious' }),
      ),
    )

    // Marker search is client-side and honest when nothing matches.
    fireEvent.change(screen.getByLabelText('Search plotted IPs'), { target: { value: 'no-such-host' } })
    expect(await screen.findByText('No plotted IPs match these filters.')).toBeTruthy()
    expect(screen.getByText('0 markers · 1 lines')).toBeTruthy()
  })

  it('geo missing: §7 downloading wording, filter bar disabled, nothing plotted', async () => {
    vi.mocked(getTopologyMap).mockResolvedValue(
      mapData({
        geo_status: {
          state: 'missing',
          edition: null,
          edition_label: null,
          downloaded_at: null,
          last_attempt_at: null,
          last_error: null,
          files: { city: false, country: false, asn: false },
          attribution: 'IP Geolocation by DB-IP',
        },
        markers: [],
        markers_total: 0,
        lines: [],
        sources: [],
        destinations: [],
        totals: { pairs: 0, bytes: 0, lines_shown: 0, lines_below_threshold: 0, traffic_in_range: false },
      }),
    )
    await renderAndOpenMap()

    expect(
      await screen.findByText(
        'Location data is still downloading — the map will light up once the database is on the server.',
      ),
    ).toBeTruthy()
    expect(screen.getByText('0 markers · 0 lines')).toBeTruthy()
    expect((screen.getByLabelText('Filter by source') as HTMLSelectElement).disabled).toBe(true)
    expect((screen.getByLabelText('Minimum traffic threshold') as HTMLSelectElement).disabled).toBe(true)
  })

  it('threshold hiding everything and could-not-place use the §7 wording', async () => {
    vi.mocked(getTopologyMap).mockResolvedValue(
      mapData({
        lines: [],
        could_not_place: [{ ip: '198.51.100.99', reason: null }],
        could_not_place_count: 1,
        totals: { pairs: 3, bytes: 9000, lines_shown: 0, lines_below_threshold: 3, traffic_in_range: true },
      }),
    )
    await renderAndOpenMap()

    expect(
      await screen.findByText(
        'No lines above the minimum traffic for this range — lower the threshold to see smaller flows.',
      ),
    ).toBeTruthy()
    expect(screen.getByText('Could not place: 198.51.100.99 — no coordinates for this address.')).toBeTruthy()
  })
})

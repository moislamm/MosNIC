/**
 * @vitest-environment jsdom
 * Visual traceroute cards: map/path/details/table render, hop
 * filters show filtered-out counts, cards collapse with
 * aria-expanded, page search hides non-matching cards.
 * Leaflet map + WHOIS button mocked (jsdom cannot run Leaflet).
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'

vi.mock('./TracerouteGeoMap', () => ({
  default: () => <div data-testid="geo-map">Geo map mock</div>,
  hopKey: (h: { ttl: number; responderIp: string | null }) =>
    `${h.ttl}:${h.responderIp ?? '*'}`,
}))
vi.mock('../../components/IntelLookup', () => ({
  IntelButton: ({ target }: { target: string }) => (
    <button type="button">WHOIS / DNS {target}</button>
  ),
  isPublicIp: (ip: string) => !ip.startsWith('192.168.'),
}))
vi.mock('../../api/client', () => ({
  compareTracerouteRuns: vi.fn(),
  getErrorMessage: (e: unknown) => String(e),
}))

import TracerouteResults from './TracerouteResults'
import type { EngineResult, EngineRun } from '../../api/types'

function result(ttl: number, ip: string | null, extra: Record<string, unknown>): EngineResult {
  return {
    id: `r${ttl}`, kind: 'hop', value: `${ttl}:${ip ?? '*'}`, source: 'https',
    extra: { ttl, responder_ip: ip, ...extra },
  } as EngineResult
}

const RESULTS = [
  result(1, '192.168.1.1', { scope: 'private', is_private: true, avg_ms: 1, loss_pct: 0 }),
  result(2, null, { scope: 'silent', loss_pct: 100 }),
  result(3, '203.0.113.9', {
    scope: 'public', asn: '64500', asn_org: 'Example Transit', city: 'London',
    country_code: 'GB', country_name: 'United Kingdom', latitude: 51.5,
    longitude: -0.12, geo_placement: 'city', avg_ms: 20, loss_pct: 0,
    sent: 10, received: 10, is_destination: true,
  }),
]
const RUN = {
  id: 'run-1', target: 'example.com', status: 'completed',
  options: {
    destination_input: 'example.com', destination_ip: '203.0.113.9',
    probe_type: 'https', destination_port: 443,
    summary: { reached: true, hop_count: 3, asn_path: ['64500'] },
  },
} as unknown as EngineRun

afterEach(() => { cleanup(); localStorage.clear() })

describe('TracerouteResults visual geo cards', () => {
  it('renders map, path, not-plotted reasons and details on selection', () => {
    render(<TracerouteResults results={RESULTS} run={RUN} runs={[RUN]} />)
    expect(screen.getByTestId('geo-map')).toBeTruthy()
    expect(screen.getByText('Geo map')).toBeTruthy()
    expect(screen.getByText(/Not plotted/)).toBeTruthy()
    expect(screen.getAllByText(/Private\/local address/).length).toBeGreaterThan(0)
    fireEvent.click(screen.getByRole('button', { name: /Hop 3/ }))
    expect(screen.getByText('Network / ASN organisation')).toBeTruthy()
    expect(screen.getByText(/WHOIS \/ DNS 203\.0\.113\.9/)).toBeTruthy()
  })

  it('hop filters report filtered-out count and clear resets', () => {
    render(<TracerouteResults results={RESULTS} run={RUN} runs={[RUN]} />)
    fireEvent.click(screen.getByLabelText('Expand Hop filters'))
    fireEvent.change(screen.getByLabelText('ISP / network organisation'),
      { target: { value: 'Transit' } })
    expect(screen.getAllByText(/1 of 3 hops shown/).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/2 filtered out/).length).toBeGreaterThan(0)
    fireEvent.click(screen.getByText('Clear hop filters'))
    expect(screen.getAllByText(/3 of 3 hops shown/).length).toBeGreaterThan(0)
  })

  it('cards collapse with aria-expanded and page search hides others', () => {
    const { rerender } = render(
      <TracerouteResults results={RESULTS} run={RUN} runs={[RUN]} />)
    const toggle = screen.getByLabelText('Collapse Geo map')
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
    fireEvent.click(toggle)
    expect(screen.getByLabelText('Expand Geo map')
      .getAttribute('aria-expanded')).toBe('false')
    rerender(<TracerouteResults results={RESULTS} run={RUN} runs={[RUN]}
      cardSearch="compare" />)
    // Compare card needs other runs; map card hidden by search.
    const mapCard = screen.getByText('Geo map').closest('.hidden')
    expect(mapCard).toBeTruthy()
  })
})

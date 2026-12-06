/**
 * @vitest-environment jsdom
 *
 * Traffic Applications / Domains tabs regression (MosNIC 1.30.8).
 *
 * Before 1.30.8 the backend built top_apps/top_domains with bytes
 * only — no flow_count, no share — while the tabs rendered
 * `{a.flow_count.toLocaleString('en-GB')}`, so opening either tab
 * threw "Cannot read properties of undefined (reading
 * 'toLocaleString')" and the ErrorBoundary took the whole page.
 * The backend now returns both fields; the render is null-safe
 * anyway (fmtCount shows '—' for a genuinely unknown value, never
 * a fabricated number), and these tests pin that: a row missing
 * flow_count/share must render, not crash.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, render, screen, within } from '@testing-library/react'

vi.mock('../api/traffic', () => ({
  bulkDeleteTrafficRollups: vi.fn(),
  createTrafficCollector: vi.fn(),
  deleteTrafficCollector: vi.fn(),
  exportTrafficRollups: vi.fn(),
  getDeviceTraffic: vi.fn(),
  getTrafficApplications: vi.fn(),
  getTrafficDomains: vi.fn(),
  getTrafficOverview: vi.fn(),
  getTrafficStatus: vi.fn(),
  ignoreUnidentifiedDevice: vi.fn(),
  listTrafficCollectors: vi.fn(),
  listTrafficRollups: vi.fn(),
  listUnidentifiedDevices: vi.fn(),
  rotateTrafficCollectorToken: vi.fn(),
  runTrafficAggregate: vi.fn(),
}))

import { getTrafficApplications, getTrafficDomains } from '../api/traffic'
import { ApplicationsTab, DomainsTab } from './Traffic'

afterEach(() => cleanup())

describe('ApplicationsTab (1.30.8)', () => {
  it('renders rows missing flow_count/share as — instead of crashing', async () => {
    vi.mocked(getTrafficApplications).mockResolvedValue({
      // The pre-1.30.8 backend shape: bytes only.
      applications: [
        { app_label: 'HTTPS (port guess)', app_source: 'port_guess', bytes: 3000 },
        { app_label: 'Unknown', app_source: null, bytes: 500 },
      ],
      unknown_app_share: 0.1,
      total_bytes: 3500,
    })
    render(<ApplicationsTab hours={24} />)
    const row = await screen.findByText('HTTPS (port guess)')
    expect(row).toBeTruthy()
    expect(screen.getByText('Unknown')).toBeTruthy()
    // Flows + Share are both unknown on the HTTPS row: two '—'.
    const cells = within(row.closest('tr') as HTMLElement).getAllByText('—')
    expect(cells).toHaveLength(2)
  })

  it('renders flow_count and share when the backend provides them', async () => {
    vi.mocked(getTrafficApplications).mockResolvedValue({
      applications: [
        { app_label: 'HTTPS (port guess)', app_source: 'port_guess', bytes: 3000, flow_count: 1234, share: 3000 / 3500 },
      ],
      unknown_app_share: 0,
      total_bytes: 3500,
    })
    render(<ApplicationsTab hours={24} />)
    const row = await screen.findByText('HTTPS (port guess)')
    const tr = row.closest('tr') as HTMLElement
    expect(within(tr).getByText('1,234')).toBeTruthy()
    expect(within(tr).getByText('85.7%')).toBeTruthy()
  })
})

describe('DomainsTab (1.30.8)', () => {
  it('renders rows missing flow_count/share as — instead of crashing', async () => {
    vi.mocked(getTrafficDomains).mockResolvedValue({
      domains: [
        { domain: 'example.com', domain_source: 'dns', bytes: 4000 },
      ],
      total_bytes: 4000,
    })
    render(<DomainsTab hours={24} />)
    const row = await screen.findByText('example.com')
    expect(row).toBeTruthy()
    const cells = within(row.closest('tr') as HTMLElement).getAllByText('—')
    expect(cells).toHaveLength(2)
  })

  it('renders flow_count and share when the backend provides them', async () => {
    vi.mocked(getTrafficDomains).mockResolvedValue({
      domains: [
        { domain: 'example.com', domain_source: 'dns', bytes: 4000, flow_count: 42, share: 0.8 },
      ],
      total_bytes: 5000,
    })
    render(<DomainsTab hours={24} />)
    const row = await screen.findByText('example.com')
    const tr = row.closest('tr') as HTMLElement
    expect(within(tr).getByText('42')).toBeTruthy()
    expect(within(tr).getByText('80.0%')).toBeTruthy()
  })
})

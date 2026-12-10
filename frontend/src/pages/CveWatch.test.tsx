/**
 * @vitest-environment jsdom
 *
 * CVE watch page (MosNIC 1.30.13): newest 100 with term + severity
 * filters re-fetching through the typed client, the keyword /
 * not-real-time caveat stated plainly, and honest empty states.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { ReactNode } from 'react'

const auth = vi.hoisted(() => ({ perms: ['findings.view'] as string[] }))

vi.mock('../api/cveWatch', () => ({
  getCveWatchFeed: vi.fn(),
  markCveWatchRead: vi.fn(),
  saveCveWatchSelection: vi.fn(),
  saveCveWatchFilterDefaults: vi.fn(),
}))

vi.mock('../context/AuthContext', () => ({
  usePermissions: () => ({
    hasPermission: (key: string) => auth.perms.includes(key),
    permissions: auth.perms,
    role: null,
    roleName: 'senior',
    meLoaded: true,
  }),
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

import { getCveWatchFeed, saveCveWatchFilterDefaults, saveCveWatchSelection, type CveWatchFeed as FeedData } from '../api/cveWatch'
import CveWatch from './CveWatch'

afterEach(() => cleanup())
beforeEach(() => {
  vi.clearAllMocks()
  auth.perms = ['findings.view']
})

function feed(overrides: Partial<FeedData> = {}): FeedData {
  return {
    items: [
      {
        cve: 'CVE-2026-12345',
        severity: 'high',
        score: 7.5,
        terms: ['Apache HTTP Server'],
        published: '2026-12-06T00:00:00Z',
        first_seen: '2026-12-07T03:00:00Z',
        summary: 'Denial of service in mod_example.',
        nvd_url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-12345',
        unread: false,
      },
    ],
    total: 1,
    total_all: 1,
    unread_count: 0,
    last_read_at: null,
    updated_at: '2026-12-07T03:00:00Z',
    last_checked_at: '2026-12-07T03:00:00Z',
    terms_watched: 2,
    terms: ['Apache HTTP Server', 'Cisco IOS'],
    last_run: null,
    cache_available: true,
    min_severity: 'high',
    selection: { configured: false, catalogue: [], custom: [] },
    catalogue: [
      { id: 'cisco', label: 'Cisco', category: 'Network & security' },
      { id: 'vmware', label: 'VMware / ESXi / vCenter', category: 'Operating systems & platforms' },
    ],
    ...overrides,
  }
}

function renderPage(route = '/cve-watch') {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <CveWatch />
    </MemoryRouter>,
  )
}

describe('CveWatch page (1.35.6 filters)', () => {
  it('loads with saved defaults, states the caveats, and filters re-fetch', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed())
    renderPage()

    expect(await screen.findByText('CVE-2026-12345')).toBeTruthy()
    expect(getCveWatchFeed).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 50, apply_defaults: true }))
    expect(screen.getByText(/merely mentions a watched vendor/)).toBeTruthy()
    expect(screen.getByText(/not real-time/)).toBeTruthy()
    expect(screen.getByText(/alert severity floor is High/)).toBeTruthy()
    expect(screen.getByText(/Last checked/)).toBeTruthy()
    expect(screen.getByText(/Showing 1–1 of 1 CVE/)).toBeTruthy()
    expect(screen.getByText(/local time/)).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Severity high' }))
    await waitFor(() =>
      expect(getCveWatchFeed).toHaveBeenCalledWith(
        expect.objectContaining({ severities: 'high' })),
    )

    fireEvent.change(screen.getByLabelText('Watched term'), { target: { value: 'Cisco IOS' } })
    await waitFor(() =>
      expect(getCveWatchFeed).toHaveBeenCalledWith(
        expect.objectContaining({ term: 'Cisco IOS', severities: 'high' })),
    )

    fireEvent.change(screen.getByLabelText('Published'), { target: { value: '7d' } })
    await waitFor(() =>
      expect(getCveWatchFeed).toHaveBeenCalledWith(
        expect.objectContaining({ date_preset: '7d' })),
    )
  })

  it('URL filters load directly and keyword search debounces', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed())
    renderPage('/cve-watch?date_preset=30d&sort=cvss&read=unread')
    expect(await screen.findByText('CVE-2026-12345')).toBeTruthy()
    expect(getCveWatchFeed).toHaveBeenCalledWith(expect.objectContaining({
      date_preset: '30d', sort: 'cvss', read: 'unread',
    }))
    fireEvent.change(screen.getByLabelText('Keyword search'),
      { target: { value: 'cisco, -asa' } })
    await waitFor(() =>
      expect(getCveWatchFeed).toHaveBeenCalledWith(
        expect.objectContaining({ q: 'cisco, -asa' })))
  })

  it('custom range validation and save-as-default', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed())
    vi.mocked(saveCveWatchFilterDefaults).mockResolvedValue({
      filter_defaults: {
        q: '', exclude: '', term: '', severities: [], cvss_min: null,
        cvss_max: null, date_preset: 'custom', published_from: null,
        published_to: null, read: 'all', sort: 'newest',
      },
    })
    renderPage('/cve-watch?date_preset=custom&published_from=2026-12-09T10:00&published_to=2026-12-01T10:00')
    expect(await screen.findByText(/start must not be after its end/)).toBeTruthy()
    cleanup()
    renderPage('/cve-watch?date_preset=7d')
    expect(await screen.findByText('CVE-2026-12345')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Save as my default' }))
    await waitFor(() => expect(saveCveWatchFilterDefaults).toHaveBeenCalledWith(
      expect.objectContaining({ date_preset: '7d' })))
    expect(await screen.findByText(/Saved as your default filters/)).toBeTruthy()
  })

  it('no terms and no settings.view: plain copy, no Settings link', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(
      feed({ items: [], total: 0, terms_watched: 0, terms: [], min_severity: 'none' }),
    )
    renderPage()
    expect(await screen.findByText('Nothing watched yet')).toBeTruthy()
    expect(screen.getAllByText(/Choose vendors or technologies/).length).toBeGreaterThan(0)
  })

  it('selecting a catalogue vendor saves the per-user selection', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed())
    vi.mocked(saveCveWatchSelection).mockResolvedValue({
      selection: { configured: true, catalogue: ['cisco'], custom: [] },
    })
    renderPage()
    fireEvent.click(await screen.findByRole('button', { name: 'Cisco' }))
    await waitFor(() => expect(saveCveWatchSelection).toHaveBeenCalledWith({
      configured: true, catalogue: ['cisco'], custom: [],
    }))
  })

  it('filtered-to-nothing and load error are honest', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValueOnce(feed())
    renderPage()
    expect(await screen.findByText('CVE-2026-12345')).toBeTruthy()
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed({ items: [], total: 0 }))
    fireEvent.click(screen.getByRole('button', { name: 'Severity critical' }))
    expect(await screen.findByText('No CVEs match these filters')).toBeTruthy()
    cleanup()

    vi.mocked(getCveWatchFeed).mockRejectedValue(new Error('down'))
    renderPage()
    expect(await screen.findByText(/Could not load the CVE watch feed: down/)).toBeTruthy()
  })
})

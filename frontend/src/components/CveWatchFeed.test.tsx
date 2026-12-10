/**
 * @vitest-environment jsdom
 *
 * CVE watch header feed (MosNIC 1.30.13): the unread badge shows on
 * mount, opening fetches fresh, marks all read and clears the badge,
 * rows link to NVD in a new tab, and the honest empty states render.
 * No findings.view = no button and no fetch.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

const auth = vi.hoisted(() => ({ perms: ['findings.view', 'settings.view'] as string[] }))

vi.mock('../api/cveWatch', () => ({
  getCveWatchFeed: vi.fn(),
  markCveWatchRead: vi.fn(),
  saveCveWatchSelection: vi.fn(),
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

import { getCveWatchFeed, markCveWatchRead, type CveWatchFeed as FeedData } from '../api/cveWatch'
import CveWatchFeed, { CveWatchTicker } from './CveWatchFeed'

afterEach(() => cleanup())
beforeEach(() => {
  vi.clearAllMocks()
  auth.perms = ['findings.view', 'settings.view']
})

function feed(overrides: Partial<FeedData> = {}): FeedData {
  return {
    items: [
      {
        cve: 'CVE-2026-12345',
        severity: 'critical',
        score: 9.8,
        terms: ['Cisco IOS'],
        published: '2026-12-06T00:00:00Z',
        first_seen: '2026-12-07T03:00:00Z',
        summary: 'Remote code execution in the web interface.',
        nvd_url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-12345',
        unread: true,
      },
    ],
    total: 1,
    unread_count: 3,
    last_read_at: null,
    updated_at: '2026-12-07T03:00:00Z',
    last_checked_at: '2026-12-07T03:00:00Z',
    terms_watched: 1,
    terms: ['Cisco IOS'],
    last_run: null,
    cache_available: true,
    min_severity: 'none',
    ...overrides,
  }
}

function renderFeed() {
  return render(
    <MemoryRouter>
      <CveWatchFeed />
    </MemoryRouter>,
  )
}

describe('CveWatchFeed header dropdown (1.30.13)', () => {
  it('shows the unread badge, and opening marks all read and clears it', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed())
    vi.mocked(markCveWatchRead).mockResolvedValue({ last_read_at: '2026-12-07T09:00:00Z', unread_count: 0 })
    renderFeed()

    const button = await screen.findByRole('button', { name: 'CVE watch feed, 3 unread' })
    expect(screen.getByTestId('cve-watch-unread-badge').textContent).toBe('3')
    expect(getCveWatchFeed).toHaveBeenCalledWith(expect.objectContaining({ limit: 10, apply_defaults: true }))

    fireEvent.click(button)
    expect((await screen.findAllByText('CVE-2026-12345')).length).toBeGreaterThan(0)
    expect(screen.getAllByText('Critical · 9.8').length).toBeGreaterThan(0)
    expect(screen.getByText('Matched: Cisco IOS')).toBeTruthy()
    const row = screen.getByRole('link', { name: /CVE-2026-12345 on NVD/ }) as HTMLAnchorElement
    expect(row.href).toBe('https://nvd.nist.gov/vuln/detail/CVE-2026-12345')
    expect(row.target).toBe('_blank')
    expect(screen.getByRole('link', { name: 'View all' }).getAttribute('href')).toBe('/cve-watch')
    expect(screen.getByText(/Last checked/)).toBeTruthy()

    await waitFor(() => expect(markCveWatchRead).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(screen.queryByTestId('cve-watch-unread-badge')).toBeNull())
    // Fetched on mount and again on open — no polling.
    expect(getCveWatchFeed).toHaveBeenCalledTimes(2)
  })

  it('Escape closes the panel', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed({ unread_count: 0 }))
    vi.mocked(markCveWatchRead).mockResolvedValue({ last_read_at: null, unread_count: 0 })
    renderFeed()
    fireEvent.click(await screen.findByRole('button', { name: 'CVE watch feed' }))
    expect(await screen.findByRole('dialog', { name: 'CVE watch feed' })).toBeTruthy()
    fireEvent.keyDown(document, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'CVE watch feed' })).toBeNull())
  })

  it('no terms watched: honest empty state with a Settings link', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(
      feed({ items: [], total: 0, unread_count: 0, terms_watched: 0, terms: [] }),
    )
    vi.mocked(markCveWatchRead).mockResolvedValue({ last_read_at: null, unread_count: 0 })
    renderFeed()
    fireEvent.click(await screen.findByRole('button', { name: 'CVE watch feed' }))
    expect(await screen.findByText('Nothing watched yet')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Choose vendors' }).getAttribute('href')).toBe('/cve-watch')
  })

  it('cache unavailable and load error are stated, never faked', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(
      feed({ items: [], total: 0, unread_count: 0, cache_available: false, last_checked_at: null, updated_at: null }),
    )
    vi.mocked(markCveWatchRead).mockResolvedValue({ last_read_at: null, unread_count: 0 })
    renderFeed()
    fireEvent.click(await screen.findByRole('button', { name: 'CVE watch feed' }))
    expect(await screen.findByText('Watch data unavailable')).toBeTruthy()
    cleanup()

    vi.mocked(getCveWatchFeed).mockRejectedValue(new Error('boom'))
    renderFeed()
    fireEvent.click(await screen.findByRole('button', { name: 'CVE watch feed' }))
    expect(await screen.findByText(/Could not load the CVE watch feed: boom/)).toBeTruthy()
  })

  it('without findings.view nothing renders and nothing is fetched', async () => {
    auth.perms = ['dashboard.view']
    renderFeed()
    expect(screen.queryByRole('button', { name: /CVE watch feed/ })).toBeNull()
    expect(getCveWatchFeed).not.toHaveBeenCalled()
  })
})

describe('CVE ticker + lookup sources (1.35.10)', () => {
  it('ticker shows items, duplicate is aria-hidden/unfocusable, display does not mark read', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed())
    renderFeed()
    const ticker = await screen.findByTestId('cve-watch-ticker')
    expect(ticker.getAttribute('aria-label')).toContain('ticker')
    const links = ticker.querySelectorAll('a')
    expect(links.length).toBe(2)
    expect(links[0].getAttribute('href')).toContain('nvd.nist.gov')
    expect(links[1].getAttribute('tabindex')).toBe('-1')
    expect(links[1].closest('[aria-hidden="true"]')).toBeTruthy()
    expect(markCveWatchRead).not.toHaveBeenCalled()
  })

  it('empty ticker renders nothing', () => {
    const { container } = render(<MemoryRouter><CveWatchTicker items={[]} /></MemoryRouter>)
    expect(container.querySelector('[data-testid="cve-watch-ticker"]')).toBeNull()
  })

  it('dropdown rows carry labelled lookup sources, safe rel', async () => {
    vi.mocked(getCveWatchFeed).mockResolvedValue(feed())
    vi.mocked(markCveWatchRead).mockResolvedValue({ last_read_at: null, unread_count: 0 })
    renderFeed()
    fireEvent.click(await screen.findByRole('button', { name: /CVE watch feed/ }))
    for (const label of ['NVD', 'CVE.org', 'CISA KEV lookup', 'OSV', 'GitHub Advisory']) {
      const link = await screen.findByRole('link', { name: new RegExp(`CVE-2026-12345 — ${label.replace('.', '\\.')}`) })
      expect(link.getAttribute('rel')).toContain('noopener')
      expect(link.getAttribute('target')).toBe('_blank')
    }
  })
})

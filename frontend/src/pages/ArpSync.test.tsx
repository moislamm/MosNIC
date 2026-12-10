/**
 * @vitest-environment jsdom
 *
 * ARP sync collapsible cards (1.35.9): per-section and per-source
 * toggles (aria-expanded), collapse/expand all, persisted state,
 * sensible defaults, summaries/errors visible while collapsed,
 * filters kept. API + auth mocked.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { ReactNode } from 'react'

vi.mock('../api/client', () => ({
  asArray: (d: unknown) => (Array.isArray(d) ? d : []),
  getArpRetention: vi.fn(async () => ({ arp_runs_keep_last: 5 })),
  getErrorMessage: (e: unknown) => String(e),
  listArpConflicts: vi.fn(async () => []),
  listArpEntries: vi.fn(async () => ({ items: [], total: 0 })),
  listArpInterfaces: vi.fn(async () => []),
  listArpRunsPage: vi.fn(async () => ({ items: [], total: 0 })),
  listArpSources: vi.fn(async () => [{
    id: 1, name: 'fw', kind: 'opnsense', method: 'api',
    host: '192.168.1.1', port: null, enabled: true,
    interval_minutes: 30, last_sync_at: null, last_sync_status: 'failed',
    last_sync_rows: null, last_error: 'boom',
  }]),
  purgeArpEntries: vi.fn(async () => ({})),
  purgeArpRuns: vi.fn(async () => ({})),
  resolveArpConflict: vi.fn(async () => ({})),
  syncAllArpSources: vi.fn(async () => ({})),
  syncArpSourceNow: vi.fn(async () => ({})),
}))

vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (key: string) =>
      ['arpsync.view', 'arpsync.sync', 'purge.run'].includes(key),
  }),
}))

vi.mock('../components/Layout', () => ({
  PageHeader: ({ title, sub, actions }: {
    title: string; sub?: string; actions?: ReactNode
  }) => (
    <div><h1>{title}</h1>{sub && <p>{sub}</p>}{actions}</div>
  ),
}))

vi.mock('../components/HelpGuide', () => ({ HelpGuideLink: () => null }))
vi.mock('../components/Access', () => ({ PermissionNote: () => null }))

import ArpSync from './ArpSync'
import { ToastProvider } from '../components/ui'

afterEach(() => cleanup())
beforeEach(() => { localStorage.clear() })

function renderPage() {
  return render(<MemoryRouter><ToastProvider><ArpSync /></ToastProvider></MemoryRouter>)
}

describe('ArpSync collapsible cards (1.35.9)', () => {
  it('defaults: tables visible, verification/retention folded, error summary shown', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('Sources')).toBeTruthy())
    expect(screen.getByLabelText('Expand Verification status')
      .getAttribute('aria-expanded')).toBe('false')
    expect(screen.getByLabelText('Collapse Sources')
      .getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByLabelText('Collapse Entries')).toBeTruthy()
    expect(screen.getByLabelText('Expand Data retention')).toBeTruthy()
    // Source error is visible in the header summary + card.
    expect(screen.getByText(/1 with errors/)).toBeTruthy()
    expect(screen.getByText(/Last error: boom/)).toBeTruthy()
  })

  it('toggle, collapse/expand all, persistence, filters kept', async () => {
    renderPage()
    await waitFor(() => expect(screen.getByText('Entries')).toBeTruthy())
    fireEvent.change(screen.getByLabelText('Search entries'),
      { target: { value: 'printer' } })
    // Collapse Entries: body hides, filter stays in the header.
    fireEvent.click(screen.getByLabelText('Collapse Entries'))
    expect(screen.queryByText(/No entries match|No ARP entries yet/)).toBeNull()
    expect((screen.getByLabelText('Search entries') as HTMLInputElement)
      .value).toBe('printer')
    expect(JSON.parse(localStorage.getItem('mosnic.arpSyncCollapsed') ?? '{}')
      .entries).toBe(true)
    // Per-source toggle.
    fireEvent.click(screen.getByLabelText('Collapse source fw'))
    expect(screen.getByLabelText('Expand source fw')).toBeTruthy()
    expect(screen.getByText(/Last error: boom/)).toBeTruthy()
    // Expand all restores everything incl. verification.
    fireEvent.click(screen.getByText('Expand all'))
    await waitFor(() =>
      expect(screen.getByText(/Live-verified:/)).toBeTruthy())
    expect(screen.getByLabelText('Collapse Verification status')).toBeTruthy()
    // Collapse all folds sections but summaries remain.
    fireEvent.click(screen.getByText('Collapse all'))
    expect(screen.queryByText(/Live-verified:/)).toBeNull()
    expect(screen.getAllByText(/1 enabled \/ 1 total/).length).toBeGreaterThan(0)
    expect(screen.getByText(/none pending/)).toBeTruthy()
  })

  it('persisted state is restored on remount', async () => {
    localStorage.setItem('mosnic.arpSyncCollapsed',
      JSON.stringify({ entries: true, verification: false }))
    renderPage()
    await waitFor(() => expect(screen.getByText('Entries')).toBeTruthy())
    expect(screen.getByLabelText('Expand Entries')).toBeTruthy()
    expect(screen.getByText(/Live-verified:/)).toBeTruthy()
  })
})

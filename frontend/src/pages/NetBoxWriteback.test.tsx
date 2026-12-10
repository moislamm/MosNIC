/**
 * @vitest-environment jsdom
 *
 * NetBox write-back tab (1.35.0): off state, dry-run diff and slug
 * validation. API is mocked at the client boundary.
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'

vi.mock('../api/client', () => ({
  api: {
    get: vi.fn(async (path: string) => {
      if (path.includes('/sites')) {
        return {
          configured: true, error: null,
          sites: [{ id: 5, name: 'Home', slug: 'home' }],
          default_site: { name: null, slug: null, use_default_site: false },
        }
      }
      if (path.includes('/schedule')) {
        return {
          schedule: {
            enabled: false, frequency: 'daily', run_time: '02:00',
            timezone: 'Europe/London', weekday: 0, day_of_month: 1,
            interval_minutes: 60, cron_expression: '',
            auto_apply: false, scope: null, next_run: null,
            next_run_utc: null, next_run_local: null,
            last_run_at: null, last_status: 'never', last_run_id: null,
            last_counts: null, last_error: null, last_trigger: null,
            scope_summary: { scoped: false },
          },
          gates: { writeback_enabled: false, mode: 'review',
            global_auto_apply: false, auto_apply_possible: false },
          history: [],
        }
      }
      if (path.includes('/status')) {
        return {
          enabled: false, mode: 'review', configured: true,
          url: 'http://netbox.test:8000', has_write_token: true,
          tag_name: 'MosNIC discovered', tag_slug: 'mosnic-discovered',
          default_site_name: '', use_default_site: false,
          neighbour_creation: false, prefix_bootstrap: false,
          cable_creation: false,
          auto_apply: false, unresolved_open: 1, object_links: 0,
          object_types: ['devices', 'interfaces', 'ip_addresses', 'vlans', 'modules', 'platforms', 'supporting'],
          object_types_configured: false,
          effective_object_types: ['devices', 'interfaces', 'ip_addresses', 'vlans', 'modules', 'platforms', 'supporting'],
          auto_included_object_types: [],
          latest_run: null,
        }
      }
      return {
        items: [{
          id: 'item-1', object_type: 'site', mosnic_key: 'site:x',
          name: 'sw1', action: 'unresolved', status: 'open',
          reason: 'NetBox has no sites', reason_code: 'missing_site',
          actions: ['set_default_site'], candidates: [],
          field_changes: [], netbox_id: null,
        }],
      }
    }),
    post: vi.fn(async () => ({})),
    put: vi.fn(async () => ({})),
  },
  getErrorMessage: (e: unknown) => String(e),
}))

import NetBoxWriteback, { isValidSlug } from './NetBoxWriteback'

describe('NetBoxWriteback (1.35.0)', () => {
  it('shows the off state and unresolved queue', async () => {
    render(
      <MemoryRouter>
        <NetBoxWriteback />
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getByText(/Write-back is disabled/)).toBeTruthy())
    expect(screen.getByText(/NetBox has no sites/)).toBeTruthy()
    expect(screen.getByText(/mosnic-discovered/)).toBeTruthy()
    expect(screen.getByText('What to write back')).toBeTruthy()
    expect(screen.getAllByText('Devices only').length).toBeGreaterThan(0)
    expect(screen.getAllByText('Site').length).toBeGreaterThan(0)
    expect(screen.getAllByText(/Auto \(mapping \/ prefix \/ default\)/).length).toBeGreaterThan(0)
    expect(screen.getByText('Scan IP inventory scope')).toBeTruthy()
    expect(screen.getByText('Preview scope')).toBeTruthy()
    expect(screen.getByText(/writing back Devices, Interfaces/)).toBeTruthy()
    expect(screen.getByText('Slugs')).toBeTruthy()
    expect(screen.getByText('Scheduled run')).toBeTruthy()
    expect(screen.getByLabelText('Search write-back cards')).toBeTruthy()
  })

  it('search filters cards, collapse toggles, state kept', async () => {
    cleanup()
    localStorage.clear()
    render(
      <MemoryRouter>
        <NetBoxWriteback />
      </MemoryRouter>,
    )
    await waitFor(() => expect(screen.getByText(/Write-back is disabled/)).toBeTruthy())
    // Schedule card starts collapsed; expand via its toggle.
    const toggle = screen.getByLabelText('Expand Scheduled run')
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(toggle)
    await waitFor(() => expect(screen.getByText('Schedule off')).toBeTruthy())
    // Search narrows to matching cards and expands them.
    fireEvent.change(screen.getByLabelText('Search write-back cards'),
      { target: { value: 'tenant slug' } })
    await waitFor(() => expect(screen.getByText(/card\(s\) match/)).toBeTruthy())
    expect(screen.getByText('Slugs')).toBeTruthy()
    expect(screen.queryByText('Scan IP inventory scope')).toBeNull()
    // Clear restores all cards.
    fireEvent.click(screen.getByText('Clear search'))
    await waitFor(() =>
      expect(screen.getByText('Scan IP inventory scope')).toBeTruthy())
    // Collapse all / expand all.
    fireEvent.click(screen.getByText('Collapse all'))
    expect(screen.queryByText('Preview scope')).toBeNull()
    fireEvent.click(screen.getByText('Expand all'))
    await waitFor(() => expect(screen.getByText('Preview scope')).toBeTruthy())
  })

  it('validates slugs', () => {
    expect(isValidSlug('mosnic-discovered')).toBe(true)
    expect(isValidSlug('Bad Slug!')).toBe(false)
    expect(isValidSlug('-leading')).toBe(false)
  })
})

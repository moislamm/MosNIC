/**
 * @vitest-environment jsdom
 *
 * NetBox write-back slug overrides + schedule card (1.35.9):
 * building/validation, preset round-trip, defaults payload, and
 * the schedule card's saved-snapshot/gate rendering. API mocked.
 */
import { render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

vi.mock('../api/client', () => ({
  api: {
    get: vi.fn(async () => ({
      schedule: {
        enabled: false, frequency: 'daily', run_time: '02:00',
        timezone: 'Europe/London', weekday: 0, day_of_month: 1,
        interval_minutes: 60, cron_expression: '', auto_apply: false,
        scope: null, next_run: null, next_run_utc: null,
        next_run_local: null, last_run_at: null, last_status: 'never',
        last_run_id: null, last_counts: null, last_error: null,
        last_trigger: null, scope_summary: { scoped: false },
      },
      gates: {
        writeback_enabled: false, mode: 'review',
        global_auto_apply: false, auto_apply_possible: false,
      },
      history: [],
    })),
    post: vi.fn(async () => ({})),
    put: vi.fn(async () => ({})),
  },
  getErrorMessage: (e: unknown) => String(e),
}))

import {
  buildSlugOverrides, DEFAULT_SLUG_OVERRIDES, hasSlugOverrides,
  slugDefaultsPayload, slugOverridesFromScope, validateSlugOverrides,
} from './NetBoxSlugs'
import NetBoxSchedule from './NetBoxSchedule'
import { buildScope, DEFAULT_SCOPE } from './NetBoxScope'
import { DEFAULT_SITE_SELECTION } from './NetBoxSiteSelect'

describe('NetBoxSlugs (1.35.9)', () => {
  it('empty rows are untouched; names auto-slug', () => {
    expect(hasSlugOverrides(DEFAULT_SLUG_OVERRIDES)).toBe(false)
    const state = {
      ...DEFAULT_SLUG_OVERRIDES,
      role: { name: 'Core Switch', slug: 'core-switch', slug_edited: false },
      tenant: { name: 'Household', slug: 'household', slug_edited: false },
    }
    expect(buildSlugOverrides(state)).toEqual({
      save_as_defaults: false,
      role: { name: 'Core Switch', slug: 'core-switch' },
      tenant: { name: 'Household', slug: 'household' },
    })
    expect(slugDefaultsPayload(state)).toEqual({
      netbox_writeback_default_role_name: 'Core Switch',
      netbox_writeback_default_role_slug: 'core-switch',
      netbox_writeback_default_tenant_name: 'Household',
      netbox_writeback_default_tenant_slug: 'household',
    })
  })

  it('validates slug without name and bad slugs', () => {
    expect(validateSlugOverrides({
      ...DEFAULT_SLUG_OVERRIDES,
      tag: { name: '', slug: 'x', slug_edited: true },
    })).toMatch(/enter a name/)
    expect(validateSlugOverrides({
      ...DEFAULT_SLUG_OVERRIDES,
      tag: { name: 'Ok', slug: 'Bad Slug!', slug_edited: true },
    })).toMatch(/lowercase/)
    expect(validateSlugOverrides(DEFAULT_SLUG_OVERRIDES)).toBeNull()
  })

  it('preset/scope round-trip carries slugs with site', () => {
    const state = slugOverridesFromScope({
      role: { name: 'Core Switch', slug: 'core-sw' },
      save_as_defaults: true,
    })
    expect(state.role.slug).toBe('core-sw')
    const scope = buildScope(DEFAULT_SCOPE, DEFAULT_SITE_SELECTION, state)
    expect(scope.site).toEqual({ mode: 'auto' })
    expect(scope.slugs).toEqual({
      save_as_defaults: true,
      role: { name: 'Core Switch', slug: 'core-sw' },
    })
  })

  it('schedule card defaults off, dry-run only, no snapshot', async () => {
    render(
      <NetBoxSchedule
        busy={false}
        selectionError={null}
        getCurrentScope={() => ({ candidate_source: 'discovery' })}
      />,
    )
    await waitFor(() => expect(screen.getByText('Schedule off')).toBeTruthy())
    expect(screen.getByText('Dry-run only')).toBeTruthy()
    expect(screen.getByText(/Nothing saved yet/)).toBeTruthy()
    expect(screen.getByText(/Save schedule \(capture current selections\)/)).toBeTruthy()
    expect(screen.getByText(/review\/strict never/)).toBeTruthy()
  })
})

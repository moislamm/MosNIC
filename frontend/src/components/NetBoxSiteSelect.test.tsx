/**
 * NetBox write-back site selection: Auto / existing / new choice
 * building, slug derivation, validation and preset round-trip.
 */
import { describe, expect, it } from 'vitest'
import {
  buildSiteSelection,
  DEFAULT_SITE_SELECTION,
  siteSelectionFromScope,
  slugifySiteName,
  validateSiteSelection,
} from './NetBoxSiteSelect'
import { buildScope, DEFAULT_SCOPE } from './NetBoxScope'

describe('NetBoxSiteSelect', () => {
  it('defaults to Auto and rides in the scope', () => {
    expect(buildSiteSelection(DEFAULT_SITE_SELECTION)).toEqual({
      mode: 'auto',
    })
    const scope = buildScope(DEFAULT_SCOPE, DEFAULT_SITE_SELECTION)
    expect(scope.site).toEqual({ mode: 'auto' })
    expect(validateSiteSelection(DEFAULT_SITE_SELECTION)).toBeNull()
  })

  it('builds a new-site choice with auto slug', () => {
    const state = {
      ...DEFAULT_SITE_SELECTION,
      mode: 'new' as const,
      name: 'Branch Office',
      slug: slugifySiteName('Branch Office'),
      save_as_default: true,
    }
    expect(buildSiteSelection(state)).toEqual({
      mode: 'new',
      netbox_id: null,
      name: 'Branch Office',
      slug: 'branch-office',
      save_as_default: true,
    })
    expect(validateSiteSelection(state)).toBeNull()
  })

  it('builds an existing-site choice and validates picks', () => {
    const state = {
      ...DEFAULT_SITE_SELECTION,
      mode: 'existing' as const,
      netbox_id: 9,
      name: 'Office',
      slug: 'office',
      slug_edited: true,
    }
    expect(buildSiteSelection(state).netbox_id).toBe(9)
    expect(
      validateSiteSelection({ ...state, netbox_id: null }),
    ).toMatch(/Choose an existing/)
    expect(
      validateSiteSelection({
        ...DEFAULT_SITE_SELECTION,
        mode: 'new',
        name: 'Home',
        slug: 'Not A Slug!',
      }),
    ).toMatch(/slug/)
  })

  it('preset site round-trips through scope state', () => {
    const state = siteSelectionFromScope({
      mode: 'existing',
      netbox_id: 5,
      name: 'Home',
      slug: 'home',
      save_as_default: false,
    })
    expect(state.mode).toBe('existing')
    expect(state.netbox_id).toBe(5)
    expect(siteSelectionFromScope(undefined).mode).toBe('auto')
    expect(siteSelectionFromScope({ mode: 'auto' }).mode).toBe('auto')
  })
})

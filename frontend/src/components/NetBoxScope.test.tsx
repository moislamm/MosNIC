/**
 * NetBox scan IP inventory scope (1.35.8): scope building from the
 * form state and preset round-trip.
 */
import { describe, expect, it } from 'vitest'
import { buildScope, DEFAULT_SCOPE, scopeStateFromPreset } from './NetBoxScope'

describe('NetBoxScope (1.35.8)', () => {
  it('defaults to scan IP inventory with devices+IPs+prefixes', () => {
    const scope = buildScope(DEFAULT_SCOPE)
    expect(scope.candidate_source).toBe('scan_inventory')
    expect(scope.object_types).toContain('ip_addresses')
    expect(scope.object_types).toContain('prefixes')
  })

  it('builds include/exclude lists and filters', () => {
    const scope = buildScope({
      ...DEFAULT_SCOPE,
      date_preset: '7d',
      date_field: 'scan_time',
      include: '192.168.1.0/24\n192.168.1.50, 192.168.1.60-192.168.1.80',
      exclude: '192.168.1.1',
      hostname_contains: ' printer ',
      alive_only: true,
      recent_days: '14',
      vendor: 'HP',
    })
    expect(scope.include).toEqual([
      '192.168.1.0/24',
      '192.168.1.50',
      '192.168.1.60-192.168.1.80',
    ])
    expect(scope.exclude).toEqual(['192.168.1.1'])
    expect(scope.hostname_contains).toBe('printer')
    expect(scope.alive_only).toBe(true)
    expect(scope.recent_days).toBe(14)
    expect(scope.vendors).toEqual(['HP'])
  })

  it('preset round-trips through form state', () => {
    const state = scopeStateFromPreset({
      candidate_source: 'all',
      date_preset: 'custom',
      date_field: 'first_seen',
      date_from: '2026-12-01T00:00:00',
      include: ['192.168.1.0/24'],
      exclude: [],
      alive_only: true,
      object_types: ['ip_addresses'],
    })
    expect(state.candidate_source).toBe('all')
    expect(state.include).toBe('192.168.1.0/24')
    expect(state.object_types).toEqual(['ip_addresses'])
    expect(buildScope(state).date_from).toBeTruthy()
  })
})

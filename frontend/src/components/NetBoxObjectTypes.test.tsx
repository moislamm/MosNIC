/**
 * @vitest-environment jsdom
 *
 * NetBox write-back object-type filter (1.35.5): dependency closure,
 * legacy defaults, presets and auto-included locking.
 */
import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import NetBoxObjectTypes, {
  effectiveObjectTypes,
  legacyObjectTypes,
  parseObjectTypes,
} from './NetBoxObjectTypes'

const legacyOff = {
  prefix_bootstrap: false,
  neighbour_creation: false,
  cable_creation: false,
}

describe('NetBoxObjectTypes (1.35.5)', () => {
  it('auto-includes prerequisites', () => {
    expect(effectiveObjectTypes(['ip_addresses'])).toEqual([
      'devices', 'interfaces', 'ip_addresses', 'supporting',
    ])
    expect(effectiveObjectTypes(['cables'])).toEqual([
      'devices', 'interfaces', 'neighbours', 'cables', 'supporting',
    ])
    expect(effectiveObjectTypes([])).toEqual([])
  })

  it('parses stored selections and legacy defaults', () => {
    expect(parseObjectTypes('')).toBeNull()
    expect(parseObjectTypes('["vlans","devices"]')).toEqual([
      'devices', 'vlans',
    ])
    expect(legacyObjectTypes(legacyOff)).not.toContain('cables')
    expect(
      legacyObjectTypes({
        prefix_bootstrap: true,
        neighbour_creation: true,
        cable_creation: true,
      }),
    ).toHaveLength(10)
  })

  it('shows auto-included types locked and saves presets', () => {
    const onChange = vi.fn()
    render(
      <NetBoxObjectTypes
        value={JSON.stringify(['ip_addresses'])}
        legacy={legacyOff}
        onChange={onChange}
      />,
    )
    expect(screen.getByText(/Auto-included prerequisites/)).toBeTruthy()
    const devices = screen.getAllByLabelText(/Devices/)[0] as HTMLInputElement
    expect(devices.checked).toBe(true)
    expect(devices.disabled).toBe(true)
    fireEvent.click(screen.getByText('IPAM only'))
    expect(onChange).toHaveBeenCalledWith(
      JSON.stringify(['prefixes', 'vlans', 'supporting']),
    )
  })

  it('legacy value shows current behaviour uncustomised', () => {
    render(
      <NetBoxObjectTypes value="" legacy={legacyOff} onChange={vi.fn()} />,
    )
    expect(screen.getByText(/Not customised yet/)).toBeTruthy()
    const cables = screen.getAllByLabelText(/Cables/)[0] as HTMLInputElement
    expect(cables.checked).toBe(false)
  })
})

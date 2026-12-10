import { describe, expect, it } from 'vitest'
import {
  TOPOLOGY_DISPLAY_DEFAULTS, applyTopologyPreset,
  parseTopologyDisplayOptions, topologyBadges, topologyEncoding,
  topologyLabel, topologyLegend, topologyNodeMatches,
} from './topologyDisplay'

const node = {
  id: '1', ip: '192.168.1.10', hostname: 'core.local',
  mac_address: '00:11:22:33:44:55', mac_vendor: 'Cisco',
  subnet: '192.168.1.0/24', status: 'active', os_name: 'Linux',
  asset_class: 'Network', site: 'Home', services: ['https'],
  sources: ['snmp'], latest_scan_profile: 'Deep',
  vulnerability_count: 3, vulnerability_worst: 'high',
  kev_count: 1, kev_available: true, cve_ids: ['CVE-2021-1234'],
  ports: [{ port: 443, protocol: 'tcp', service_name: 'https' }],
  vlans: [44], open_ports: 1,
}

describe('topology display options', () => {
  it('preserves the standard default and applies presets', () => {
    expect(parseTopologyDisplayOptions(null)).toEqual(TOPOLOGY_DISPLAY_DEFAULTS)
    const risk = applyTopologyPreset(TOPOLOGY_DISPLAY_DEFAULTS, 'risk')
    expect(risk.colour_by).toBe('vulnerability')
    expect(risk.group_by).toBe('vulnerability')
    expect(risk.badges).toContain('kev')
  })

  it('labels, badges and non-colour encoding are explicit', () => {
    expect(topologyLabel(node, 'hostname_ip')).toBe('core.local · 192.168.1.10')
    expect(topologyBadges(node, ['vulnerability', 'kev', 'ports']))
      .toEqual(['high 3', 'KEV 1', '1 ports'])
    expect(topologyEncoding('Cisco')).toEqual(topologyEncoding('Cisco'))
    expect(topologyEncoding('Cisco').marker).toMatch(/^[A-Z]$/)
    expect(topologyLegend([node], 'vendor')[0])
      .toMatchObject({ value: 'Cisco', count: 1 })
  })

  it('search and filters cover MAC/vendor/site/source/service/CVE', () => {
    const filters = { ...TOPOLOGY_DISPLAY_DEFAULTS.filters }
    expect(topologyNodeMatches(node, { ...filters, search: 'cve-2021' })).toBe(true)
    expect(topologyNodeMatches(node, { ...filters, mac: '33:44' })).toBe(true)
    expect(topologyNodeMatches(node, { ...filters, vendor: 'cisco', site: 'Home' })).toBe(true)
    expect(topologyNodeMatches(node, { ...filters, source: 'snmp', service: 'https', port: '443', vlan: '44' })).toBe(true)
    expect(topologyNodeMatches(node, { ...filters, kev_only: true, min_vulnerabilities: 3 })).toBe(true)
    expect(topologyNodeMatches(node, { ...filters, severity: 'critical' })).toBe(false)
  })
})

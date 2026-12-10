/**
 * CVE lookup sources + menu search helpers (1.35.10).
 */
import { describe, expect, it } from 'vitest'
import { cveLookupSources, normaliseCveId, safeExternalUrl } from './cveSources'
import { navItemMatches, navMatchesQuery } from './Layout'
import type { CveWatchItem } from '../api/cveWatch'

const item: CveWatchItem = {
  cve: 'cve-2026-12345', severity: 'critical', score: 9.8,
  terms: ['Cisco'], published: null, first_seen: null, summary: '',
  nvd_url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-12345', unread: true,
  references: [
    'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x',
    'javascript:alert(1)',
    'http://example.com/insecure',
    'https://user:pass@example.com/creds',
    'data:text/html,hi',
    'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x',
    { url: 'https://example.com/ref', tags: ['reference'] },
  ],
}

describe('cveLookupSources', () => {
  it('builds labelled NVD/CVE.org/KEV-lookup/OSV/GitHub links', () => {
    const links = cveLookupSources(item)
    expect(links.map((l) => l.label)).toEqual([
      'NVD', 'CVE.org', 'CISA KEV lookup', 'OSV', 'GitHub Advisory',
      'Vendor/advisory (sec.cloudapps.cisco.com)', 'Reference (example.com)',
    ])
    expect(links[1].href).toBe('https://www.cve.org/CVERecord?id=CVE-2026-12345')
    expect(links[2].href).toContain('known-exploited-vulnerabilities-catalog')
    expect(links[2].href).toContain('CVE-2026-12345')
    for (const l of links) expect(l.href.startsWith('https://')).toBe(true)
  })

  it('sanitises unsafe/duplicate references and bad CVE ids', () => {
    expect(safeExternalUrl('javascript:alert(1)')).toBeNull()
    expect(safeExternalUrl('https://user:pass@example.com/')).toBeNull()
    expect(normaliseCveId('not-a-cve')).toBeNull()
    expect(cveLookupSources({ ...item, cve: 'bogus' })).toEqual([])
    const evil = cveLookupSources({ ...item, nvd_url: 'https://evil.example/x' })
    expect(evil[0].href).toBe('https://nvd.nist.gov/vuln/detail/CVE-2026-12345')
  })
})

describe('menu search helpers', () => {
  it('all-words match over label/desc/path/group', () => {
    expect(navMatchesQuery('NetBox write-back', 'netbox write')).toBe(true)
    expect(navMatchesQuery('NetBox write-back', 'netbox arp')).toBe(false)
    expect(navItemMatches(
      { label: 'ARP sync', desc: 'Sources', to: '/arp-sync' }, 'arp', 'Discovery',
    )).toBe(true)
    expect(navItemMatches(
      { label: 'ARP sync', to: '/arp-sync' }, 'discovery arp', 'Discovery',
    )).toBe(true)
  })
})

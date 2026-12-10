/**
 * Help guide registry tests (MosNIC 1.30.4, help-guides brief §8.1).
 *
 * - Every guide has exactly the five sections, in order, non-empty.
 * - Engine §1 equals the config `description` verbatim — read from
 *   both sources, so the two cannot drift apart.
 * - Registry completeness: every routed page in App.tsx except Login,
 *   Setup and NotFound resolves to a guide; no entry points at a
 *   missing page.
 * - Footer version lines: engine guides carry the engine versionNote,
 *   other pages carry the app version.
 */
import { describe, expect, it } from 'vitest'
import { ENGINE_CONFIGS } from '../pages/engines/engineConfigs'
import {
  GUIDES,
  GUIDE_GROUPS,
  GUIDE_SECTION_HEADINGS,
  getGuide,
  guideIdForPath,
} from './guides'
// App.tsx as raw text (vite ?raw) — the completeness test parses the
// real route table, so a route added without a guide fails here.
import APP_TSX from '../App.tsx?raw'
import { GUIDE_TITLES } from './guideMeta'

function appRoutes(): Set<string> {
  const out = new Set<string>()
  for (const m of APP_TSX.matchAll(/<Route\s+path="([^"]+)"/g)) out.add(m[1])
  return out
}

describe('guide shape', () => {
  it('has 76 guides: the brief’s 59 plus the Help index itself plus Traffic (1.30.5) plus the two Master Scan guides (1.30.11) plus the six mode guides (1.30.12) plus CVE watch (1.30.13) plus NetExec (1.32.1) plus BloodHound (1.33.0) plus Nuclei Full (1.33.1) plus Traceroute (1.34.0) plus RADIUS server (1.37.0) plus TACACS+ server (1.38.0)', () => {
    expect(GUIDES).toHaveLength(76)
  })

  it('lightweight GUIDE_TITLES metadata matches the full registry (1.35.3 lazy help)', () => {
    expect(GUIDE_TITLES).toEqual(Object.fromEntries(GUIDES.map((g) => [g.id, g.title])))
  })

  it('has no duplicate ids', () => {
    const ids = GUIDES.map((g) => g.id)
    expect(new Set(ids).size).toBe(ids.length)
  })

  it('every guide has exactly the five sections, in order, non-empty', () => {
    for (const g of GUIDES) {
      expect(g.sections.map((s) => s.heading)).toEqual([...GUIDE_SECTION_HEADINGS])
      for (const s of g.sections) {
        expect(s.paragraphs.length).toBeGreaterThan(0)
        for (const p of s.paragraphs) expect(p.trim().length).toBeGreaterThan(0)
      }
      expect(g.title.trim()).not.toBe('')
      expect(g.subtitle.trim()).not.toBe('')
      expect(g.route).toMatch(/^\//)
      expect(GUIDE_GROUPS).toContain(g.group)
      expect(g.versionLine).toMatch(/Updated [0-9]+ December 2026/)
    }
  })

  it('engine §1 equals the config description verbatim', () => {
    for (const [slug, config] of Object.entries(ENGINE_CONFIGS)) {
      const guide = getGuide(slug)
      expect(guide).toBeDefined()
      expect(guide!.sections[0].heading).toBe('What it does')
      expect(guide!.sections[0].paragraphs).toEqual([config.description])
      expect(guide!.versionLine).toContain(config.versionNote)
      expect(guide!.route).toBe(slug === 'firewall' ? '/firewall-engine' : `/${slug}`)
    }
  })

  it('non-engine guides carry the app version line', () => {
    for (const g of GUIDES) {
      if (g.id in ENGINE_CONFIGS) continue
      expect(g.versionLine).toContain('Guide covers MosNIC 1.38.0')
    }
  })
})

describe('registry completeness', () => {
  it('every routed page except Login, Setup and NotFound has a guide', () => {
    const routes = appRoutes()
    const excluded = new Set(['/login', '/setup', '*'])
    for (const route of routes) {
      if (excluded.has(route)) continue
      // A concrete sample path for parameterised routes.
      const sample = route.replace(/:[^/]+/g, '1')
      const id = guideIdForPath(sample)
      expect(id, `route ${route} has no guide`).not.toBeNull()
      expect(getGuide(id!)).toBeDefined()
    }
  })

  it('no guide entry points at a missing page', () => {
    const routes = appRoutes()
    for (const g of GUIDES) {
      expect(routes.has(g.route), `guide ${g.id} points at missing route ${g.route}`).toBe(true)
    }
  })

  it('guideIdForPath resolves the dashboard tabs and detail pages', () => {
    expect(guideIdForPath('/dashboard/snmp')).toBe('dashboard')
    expect(guideIdForPath('/dashboard/deep-discovery')).toBe('dashboard')
    expect(guideIdForPath('/scans/abc123')).toBe('scan-detail')
    expect(guideIdForPath('/devices/42')).toBe('host-detail')
    expect(guideIdForPath('/firewall/7')).toBe('firewall-detail')
    expect(guideIdForPath('/nmap')).toBe('new-scan')
    // 1.30.12 mode routes resolve to their own guides.
    expect(guideIdForPath('/nuclei-safe')).toBe('nuclei-safe')
    expect(guideIdForPath('/zap-active')).toBe('zap-active')
    expect(guideIdForPath('/metasploit-check')).toBe('metasploit-check')
    expect(guideIdForPath('/metasploit-prove')).toBe('metasploit-prove')
    expect(guideIdForPath('/metasploit-full')).toBe('metasploit-full')
    expect(guideIdForPath('/default-creds')).toBe('default-creds')
    expect(guideIdForPath('/cve-watch')).toBe('cve-watch')
    expect(guideIdForPath('/netexec')).toBe('netexec')
    expect(guideIdForPath('/bloodhound')).toBe('bloodhound')
    expect(guideIdForPath('/traceroute')).toBe('traceroute')
    expect(guideIdForPath('/master-scans')).toBe('master-scan')
    expect(guideIdForPath('/master-scans/abc123')).toBe('master-scan-detail')
    expect(guideIdForPath('/firewall')).toBe('firewall-page')
    expect(guideIdForPath('/firewall-engine')).toBe('firewall')
    expect(guideIdForPath('/login')).toBeNull()
    expect(guideIdForPath('/setup')).toBeNull()
    expect(guideIdForPath('/no-such-page')).toBeNull()
  })
})

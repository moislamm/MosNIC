/**
 * CVE lookup sources (1.35.10): labelled external lookups for a CVE
 * entry — NVD, CVE.org record, CISA KEV lookup (a search, never a
 * claim the CVE is in KEV), OSV and GitHub Advisory search — plus
 * any reference URLs the cache carries, sanitised to https-only,
 * credential-free, de-duplicated links.
 */
import type { CveWatchItem } from '../api/cveWatch'

export interface CveSourceLink {
  label: string
  href: string
  kind: 'nvd' | 'cve-org' | 'kev' | 'osv' | 'github' | 'advisory' | 'reference'
}

export function normaliseCveId(raw: string | null | undefined): string | null {
  const id = (raw || '').trim().toUpperCase()
  return /^CVE-\d{4}-\d{4,}$/.test(id) ? id : null
}

/** Safe external URL or null: https only, no embedded credentials,
 *  no javascript:/data:/etc. (URL parsing + protocol allowlist). */
export function safeExternalUrl(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw.trim()) return null
  try {
    const u = new URL(raw.trim())
    if (u.protocol !== 'https:') return null
    if (u.username || u.password) return null
    if (!u.hostname.includes('.')) return null
    return u.toString()
  } catch {
    return null
  }
}

function referenceLinks(item: CveWatchItem, seen: Set<string>): CveSourceLink[] {
  const out: CveSourceLink[] = []
  const refs = (item as { references?: unknown }).references
  if (!Array.isArray(refs)) return out
  for (const ref of refs) {
    let url: unknown = ref
    let tags: string[] = []
    if (ref && typeof ref === 'object') {
      const r = ref as Record<string, unknown>
      url = r.url ?? r.href
      const t = r.tags ?? r.tag
      tags = Array.isArray(t) ? t.filter((x): x is string => typeof x === 'string') : []
    }
    const href = safeExternalUrl(url)
    if (!href || seen.has(href)) continue
    seen.add(href)
    const host = new URL(href).hostname.replace(/^www\./, '')
    const advisory = tags.some((t) => /vendor|advisory|patch|mitigation/i.test(t)) ||
      /advisory|security|psirt|sirt/i.test(href)
    out.push({
      label: advisory ? `Vendor/advisory (${host})` : `Reference (${host})`,
      href,
      kind: advisory ? 'advisory' : 'reference',
    })
    if (out.length >= 6) break
  }
  return out
}

export function cveLookupSources(item: CveWatchItem): CveSourceLink[] {
  const id = normaliseCveId(item.cve)
  if (!id) return []
  const nvd = safeExternalUrl(item.nvd_url) &&
    new URL(safeExternalUrl(item.nvd_url)!).hostname === 'nvd.nist.gov'
    ? safeExternalUrl(item.nvd_url)!
    : `https://nvd.nist.gov/vuln/detail/${id}`
  const links: CveSourceLink[] = [
    { label: 'NVD', href: nvd, kind: 'nvd' },
    { label: 'CVE.org', href: `https://www.cve.org/CVERecord?id=${id}`, kind: 'cve-org' },
    {
      label: 'CISA KEV lookup',
      href: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${id}`,
      kind: 'kev',
    },
    { label: 'OSV', href: `https://osv.dev/vulnerability/${id}`, kind: 'osv' },
    {
      label: 'GitHub Advisory',
      href: `https://github.com/advisories?query=${encodeURIComponent(id)}`,
      kind: 'github',
    },
  ]
  const seen = new Set(links.map((l) => l.href))
  return [...links, ...referenceLinks(item, seen)]
}

/**
 * WHOIS / DNS info (MosNIC 1.17.9, whois-dns-info-brief.md).
 *
 * One shared component: <IntelButton> renders a small "WHOIS / DNS"
 * button next to a public IP, range, or DNS name; <IntelModal> shows
 * the WHOIS and DNS sections. Hooked into EnginePage, Inventory,
 * HostDetail, Findings (table + detail), PortExplorer, ScanDetail
 * (via FindingsTable) and ExternalExposure. No page builds its own
 * lookup UI. The button renders only when the user holds one of the
 * four view keys (brief §5) and, for IPs/ranges, only when the target
 * is public — the server is the authority and refuses anything else
 * with a 400, so a shown button that the server refuses degrades to
 * the exact refusal wording, never a crash.
 *
 * isPublicIp() mirrors scope.py classify_ip() exactly (the parity
 * test in tests/test_intel_whois_dns_1_17_9.py runs this function
 * under node against classify_ip). Its body is written annotation-free
 * on purpose so the test can strip the signature and run it as JS.
 */
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import { Button, Modal } from './ui'
import { usePermissions } from '../context/AuthContext'

export type IntelKind = 'ip' | 'domain' | 'range'

export interface IntelAsn {
  number: number
  org: string | null
  country: string | null
  prefix: string | null
  allocated: string | null
  source: string
}

export interface IntelNetwork {
  handle: string | null
  start_address: string | null
  end_address: string | null
  cidr?: string | null
  name: string | null
  type: string | null
  country: string | null
}

export interface IntelEntity {
  role: string
  name: string | null
  email: string | null
  redacted: boolean
}

export interface IntelWhoisIp {
  target: string
  kind: 'ip'
  status: 'ok' | 'unavailable'
  cached: boolean
  fetched_at: string
  rir: string | null
  network: IntelNetwork | null
  org: string | null
  asn: IntelAsn | null
  abuse: { name: string | null; email: string | null } | null
  entities: IntelEntity[]
  events: { action: string; date: string }[]
  ptr: string[]
  remarks: string[]
  source_url: string | null
  fallback: boolean
  reason?: string | null
}

export interface IntelWhoisDomain {
  target: string
  kind: 'domain'
  status: 'ok' | 'unavailable'
  cached: boolean
  fetched_at: string
  domain: string | null
  registrar: { name: string | null; iana_id: string | number | null; redacted: boolean } | null
  domain_status: string[]
  nameservers: string[]
  dnssec: string | null
  registrant: { name: string | null; email: string | null; redacted: boolean } | null
  admin: { name: string | null; email: string | null; redacted: boolean } | null
  tech: { name: string | null; email: string | null; redacted: boolean } | null
  abuse: { name: string | null; email: string | null } | null
  events: { action: string; date: string }[]
  remarks: string[]
  source_url: string | null
  source_note?: string | null
  fallback: boolean
  reason?: string | null
}

export interface IntelWhoisRange {
  target: string
  kind: 'range'
  status: 'ok' | 'unavailable'
  cached: boolean
  fetched_at: string
  networks: IntelWhoisIp[]
  reason?: string | null
}

export type IntelWhois = IntelWhoisIp | IntelWhoisDomain | IntelWhoisRange

export interface IntelDnsRecord {
  value?: string
  ttl?: number
  preference?: number
  exchange?: string
  mname?: string
  rname?: string
  serial?: number
  refresh?: number
  retry?: number
  expire?: number
  minimum?: number
}

export interface IntelDns {
  target: string
  status: 'ok' | 'unavailable'
  cached: boolean
  fetched_at: string
  dns_server: string | null
  nxdomain: boolean
  records: Record<string, IntelDnsRecord[] | null>
  unavailable_types: string[]
  resolved_ips: string[]
  reason?: string | null
}

const VIEW_KEYS = ['inventory.view', 'scans.view', 'findings.view', 'reports.view']
const DNS_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']

// Exact wording (brief §3.5) for the states the server cannot name.
const MSG_UNAVAILABLE =
  'Registration data is unavailable right now (the registry did not answer). Try again later — nothing was recorded.'
const MSG_DNS_UNAVAILABLE =
  'DNS records are unavailable right now (the DNS server did not answer). Try again later — nothing was recorded.'
const MSG_LAN_NAME = 'Not a public domain — no registration data exists for local names.'

// --- isPublicIp (parity with scope.py classify_ip) ---
export function isPublicIp(ip: string): boolean {
  const s = ip.trim()
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(s)
  const v4 = mapped ? mapped[1] : s
  if (/^\d+\.\d+\.\d+\.\d+$/.test(v4)) {
    const parts = v4.split('.').map(Number)
    if (parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return false
    const a = parts[0]
    const b = parts[1]
    const c = parts[2]
    const d = parts[3]
    if (a === 0 || a === 127) return false
    if (a === 169 && b === 254) return false
    if (a >= 224) return false
    if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return false
    if (a === 198 && (b === 18 || b === 19)) return false
    if (a === 100 && b >= 64 && b <= 127) return false
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return false
    if (a === 192 && b === 0 && c === 0 && (d < 8 || d === 170 || d === 171)) return false
    return true
  }
  if (s.indexOf(':') === -1) return false
  const groups = expandIpv6(s)
  if (!groups) return false
  const g0 = groups[0]
  const g1 = groups[1]
  if (groups.every((g) => g === 0)) return false
  if (groups[7] === 1 && groups.slice(0, 7).every((g) => g === 0)) return false
  if (g0 >= 0xfe80 && g0 <= 0xfebf) return false
  if (g0 >= 0xff00) return false
  if (g0 >= 0xfc00 && g0 <= 0xfdff) return false
  if (g0 === 0x2001 && g1 === 0x0db8) return false
  if (g0 === 0x2001 && g1 === 0x0000) return false
  if (g0 === 0x2001 && g1 === 0x0002) return false
  if (g0 === 0x2001 && g1 >= 0x0010 && g1 <= 0x001f) return false
  if (g0 === 0x2001 && g1 >= 0x0020 && g1 <= 0x002f) return false
  if (g0 === 0x0064 && g1 === 0xff9b && groups[2] === 0x0001) return false
  if (g0 === 0x0100 && g1 === 0x0000) return false
  return true
}

function expandIpv6(s: string): number[] | null {
  const halves = s.split('::')
  if (halves.length > 2) return null
  const parse = (part: string): number[] | null => {
    if (!part) return []
    const out: number[] = []
    for (const g of part.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null
      out.push(parseInt(g, 16))
    }
    return out
  }
  if (halves.length === 1) {
    const groups = parse(halves[0])
    return groups && groups.length === 8 ? groups : null
  }
  const left = parse(halves[0])
  const right = parse(halves[1])
  if (!left || !right) return null
  const missing = 8 - left.length - right.length
  if (missing < 0) return null
  return [...left, ...new Array(missing).fill(0), ...right]
}
// --- end isPublicIp ---

function rangeNetworkAddress(range: string): string {
  const raw = range.trim()
  if (raw.indexOf('/') !== -1) return raw.split('/')[0]
  if (raw.indexOf('-') !== -1) return raw.split('-')[0].trim()
  return raw
}

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <button
      type="button"
      title="Copy to clipboard"
      aria-label="Copy to clipboard"
      className="rounded px-1 py-0.5 text-xs text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
      onClick={(e) => {
        e.stopPropagation()
        if (!navigator.clipboard) return
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true)
          window.setTimeout(() => setCopied(false), 1500)
        }).catch(() => {})
      }}
    >
      {copied ? 'Copied' : 'Copy'}
    </button>
  )
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-0.5 py-1.5 sm:grid-cols-[180px_1fr] sm:gap-3">
      <dt className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">{label}</dt>
      <dd className="break-words text-sm">{children}</dd>
    </div>
  )
}

function checkedLine(whois: IntelWhois | null, dns: IntelDns | null): string {
  const at = whois?.fetched_at || dns?.fetched_at
  const cached = whois?.cached || dns?.cached
  if (!at) return ''
  const when = new Date(at).toLocaleString()
  return cached ? `Checked ${when} · Cached` : `Checked ${when}`
}

function WhoisSection({
  whois,
  loading,
  error,
  lanOnly,
  nxdomain,
  onSwitchIp,
}: {
  whois: IntelWhois | null
  loading: boolean
  error: string | null
  lanOnly: boolean
  nxdomain: boolean
  onSwitchIp: (ip: string) => void
}) {
  return (
    <section aria-label="WHOIS">
      <h3 className="text-base font-semibold">WHOIS — registration</h3>
      {loading ? (
        <p className="mt-2 text-sm text-slate-500">Looking up registration records…</p>
      ) : error ? (
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{error}</p>
      ) : lanOnly ? (
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{MSG_LAN_NAME}</p>
      ) : nxdomain ? (
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">No registration data — the name does not resolve.</p>
      ) : !whois ? (
        <p className="mt-2 text-sm text-slate-500">No registration data.</p>
      ) : whois.status === 'unavailable' ? (
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{whois.reason || MSG_UNAVAILABLE}</p>
      ) : whois.kind === 'range' ? (
        <div className="mt-2 space-y-4">
          {whois.networks.map((block) => (
            <WhoisIpBlock key={block.target} whois={block} onSwitchIp={onSwitchIp} />
          ))}
        </div>
      ) : whois.kind === 'domain' ? (
        <WhoisDomainBlock whois={whois} />
      ) : (
        <WhoisIpBlock whois={whois} onSwitchIp={onSwitchIp} />
      )}
      {whois && whois.status === 'ok' && whois.kind !== 'range' && whois.source_url && (
        <p className="mt-3 text-xs text-slate-500">
          Source:{' '}
          <a href={whois.source_url} target="_blank" rel="noreferrer" className="text-teal-700 hover:underline dark:text-teal-300">
            {whois.source_url}
          </a>
          {whois.kind === 'domain' && whois.source_note ? ` — ${whois.source_note}` : ''}
        </p>
      )}
    </section>
  )
}

function WhoisIpBlock({ whois, onSwitchIp }: { whois: IntelWhoisIp; onSwitchIp: (ip: string) => void }) {
  const net = whois.network
  const block = net ? `${net.start_address || '—'} – ${net.end_address || '—'}${net.cidr ? ` (${net.cidr})` : ''}` : '—'
  return (
    <dl className="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
      <Field label="Allocated block">{block}</Field>
      <Field label="Registry">{whois.rir || '—'}</Field>
      <Field label="Block name / type">{[net?.name, net?.type].filter(Boolean).join(' · ') || '—'}</Field>
      <Field label="Organisation">{whois.org || 'Not disclosed'}</Field>
      <Field label="Country">{net?.country || 'Not disclosed'}</Field>
      <Field label="ASN">
        {whois.asn ? (
          <span>
            AS{whois.asn.number}
            {whois.asn.prefix ? ` · ${whois.asn.prefix}` : ''}
            {whois.asn.country ? ` · ${whois.asn.country}` : ''}
            {whois.asn.allocated ? ` · allocated ${whois.asn.allocated}` : ''}
            {' · '}
            <span className="text-xs text-slate-500">({whois.asn.source})</span>
          </span>
        ) : (
          'ASN unavailable'
        )}
      </Field>
      <Field label="Abuse contact">
        {whois.abuse?.email ? (
          <span>
            <a href={`mailto:${whois.abuse.email}`} className="text-teal-700 hover:underline dark:text-teal-300">
              {whois.abuse.email}
            </a>{' '}
            <CopyButton text={whois.abuse.email} />
            {whois.abuse.name ? ` (${whois.abuse.name})` : ''}
          </span>
        ) : (
          'No abuse contact published.'
        )}
      </Field>
      <Field label="Registered / last changed">
        {whois.events.length
          ? whois.events.map((e) => `${e.action}: ${e.date}`).join(' · ')
          : '—'}
      </Field>
      <Field label="Reverse DNS (PTR)">
        {whois.ptr.length ? (
          <span className="space-x-2">
            {whois.ptr.map((name) => (
              <span key={name} className="font-mono">{name}</span>
            ))}
          </span>
        ) : (
          'No PTR record'
        )}
      </Field>
      {whois.remarks.length > 0 && <Field label="Remarks">{whois.remarks.join(' ')}</Field>}
    </dl>
  )
}

function WhoisDomainBlock({ whois }: { whois: IntelWhoisDomain }) {
  const person = (label: string, p: { name: string | null; email: string | null; redacted: boolean } | null) => (
    <Field label={label}>
      {!p ? 'Not disclosed' : p.redacted ? 'Not disclosed (redacted).' : [p.name, p.email].filter(Boolean).join(' · ') || 'Not disclosed'}
    </Field>
  )
  return (
    <dl className="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
      <Field label="Domain">
        <span className="font-mono">{whois.domain || whois.target}</span> <CopyButton text={whois.domain || whois.target} />
      </Field>
      <Field label="Registrar">
        {!whois.registrar || !whois.registrar.name
          ? 'Not disclosed'
          : `${whois.registrar.name}${whois.registrar.iana_id ? ` (IANA ${whois.registrar.iana_id})` : ''}`}
      </Field>
      <Field label="Status">{whois.domain_status.length ? whois.domain_status.join(', ') : '—'}</Field>
      <Field label="Registered / expires / last changed">
        {whois.events.length
          ? whois.events.map((e) => `${e.action}: ${e.date}`).join(' · ')
          : '—'}
      </Field>
      {person('Registrant', whois.registrant)}
      {person('Admin', whois.admin)}
      {person('Tech', whois.tech)}
      <Field label="Nameservers">
        {whois.nameservers.length ? whois.nameservers.join(', ') : '—'}
      </Field>
      <Field label="DNSSEC">{whois.dnssec || '—'}</Field>
      <Field label="Abuse contact">
        {whois.abuse?.email ? (
          <span>
            <a href={`mailto:${whois.abuse.email}`} className="text-teal-700 hover:underline dark:text-teal-300">
              {whois.abuse.email}
            </a>{' '}
            <CopyButton text={whois.abuse.email} />
          </span>
        ) : (
          'No abuse contact published.'
        )}
      </Field>
      {whois.remarks.length > 0 && <Field label="Remarks">{whois.remarks.join(' ')}</Field>}
    </dl>
  )
}

function DnsSection({
  dns,
  loading,
  error,
  ptrOnly,
  whoisPtr,
  onSwitchIp,
}: {
  dns: IntelDns | null
  loading: boolean
  error: string | null
  ptrOnly: boolean
  whoisPtr: string[]
  onSwitchIp: (ip: string) => void
}) {
  return (
    <section aria-label="DNS" className="mt-6">
      <h3 className="text-base font-semibold">DNS records</h3>
      {loading ? (
        <p className="mt-2 text-sm text-slate-500">Looking up DNS records…</p>
      ) : error ? (
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{error}</p>
      ) : ptrOnly ? (
        <dl className="mt-2 divide-y divide-slate-100 dark:divide-slate-800">
          <Field label="Reverse DNS (PTR)">
            {whoisPtr.length ? whoisPtr.join(', ') : 'No PTR record'}
          </Field>
        </dl>
      ) : !dns ? (
        <p className="mt-2 text-sm text-slate-500">No DNS records.</p>
      ) : dns.status === 'unavailable' ? (
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{dns.reason || MSG_DNS_UNAVAILABLE}</p>
      ) : dns.nxdomain ? (
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-300">{`${dns.target} does not resolve (NXDOMAIN).`}</p>
      ) : (
        <div className="mt-2 space-y-3">
          {DNS_TYPES.map((t) => {
            const list = dns.records[t]
            return (
              <div key={t}>
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">{t}</p>
                {list === null ? (
                  <p className="text-sm text-slate-500">{t} — unavailable for this type</p>
                ) : list.length === 0 ? (
                  <p className="text-sm text-slate-500">No {t} records</p>
                ) : t === 'SOA' ? (
                  <div className="overflow-x-auto">
                    <dl className="text-sm">
                      {(['mname', 'rname', 'serial', 'refresh', 'retry', 'expire', 'minimum'] as const).map((k) => (
                        <div key={k} className="flex gap-3 py-0.5">
                          <dt className="w-20 shrink-0 text-slate-500">{k}</dt>
                          <dd className="break-all font-mono text-xs">{String((list[0] as IntelDnsRecord)[k] ?? '—')}</dd>
                        </div>
                      ))}
                      <div className="flex gap-3 py-0.5">
                        <dt className="w-20 shrink-0 text-slate-500">ttl</dt>
                        <dd className="font-mono text-xs">{String(list[0].ttl ?? '—')}</dd>
                      </div>
                    </dl>
                  </div>
                ) : (
                  <ul className="space-y-1">
                    {list.map((r, i) => (
                      <li key={`${t}-${i}`} className="flex flex-wrap items-center gap-2 text-sm">
                        {(t === 'A' || t === 'AAAA') && r.value ? (
                          <button
                            type="button"
                            className="font-mono text-teal-700 hover:underline dark:text-teal-300"
                            title={`Show WHOIS for ${r.value}`}
                            onClick={() => onSwitchIp(r.value as string)}
                          >
                            {r.value}
                          </button>
                        ) : (
                          <span className="break-all font-mono text-xs">{r.value}</span>
                        )}
                        <span className="text-xs text-slate-500">(TTL {r.ttl ?? '—'})</span>
                        {r.value && <CopyButton text={r.value} />}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )
          })}
          {dns.dns_server && (
            <p className="text-xs text-slate-500">DNS server: {dns.dns_server}</p>
          )}
        </div>
      )}
    </section>
  )
}

function IntelModal({ target, kind, open, onClose }: { target: string; kind: IntelKind; open: boolean; onClose: () => void }) {
  const [whois, setWhois] = useState<IntelWhois | null>(null)
  const [whoisLoading, setWhoisLoading] = useState(false)
  const [whoisError, setWhoisError] = useState<string | null>(null)
  const [whoisLanOnly, setWhoisLanOnly] = useState(false)
  const [whoisNxdomain, setWhoisNxdomain] = useState(false)
  const [dns, setDns] = useState<IntelDns | null>(null)
  const [dnsLoading, setDnsLoading] = useState(false)
  const [dnsError, setDnsError] = useState<string | null>(null)
  const [switchingIp, setSwitchingIp] = useState(false)

  const loadWhoisIp = async (ip: string) => {
    setWhoisError(null)
    const data = await api.get<IntelWhoisIp>(`/intel/whois?ip=${encodeURIComponent(ip)}`)
    setWhois(data)
  }

  useEffect(() => {
    if (!open) return
    let cancelled = false
    setWhois(null)
    setWhoisError(null)
    setWhoisLanOnly(false)
    setWhoisNxdomain(false)
    setDns(null)
    setDnsError(null)
    setSwitchingIp(false)
    const run = async () => {
      try {
        if (kind === 'ip') {
          setWhoisLoading(true)
          await loadWhoisIp(target)
          if (!cancelled) setWhoisLoading(false)
        } else if (kind === 'range') {
          setWhoisLoading(true)
          const data = await api.get<IntelWhoisRange>(`/intel/whois?range=${encodeURIComponent(target)}`)
          if (!cancelled) {
            setWhois(data)
            setWhoisLoading(false)
          }
        } else {
          // Hostname: DNS first, then decide (brief §3.3).
          setDnsLoading(true)
          const dnsData = await api.get<IntelDns>(`/intel/dns?name=${encodeURIComponent(target)}`)
          if (cancelled) return
          setDns(dnsData)
          setDnsLoading(false)
          if (dnsData.status === 'unavailable') {
            setDnsError(dnsData.reason || MSG_DNS_UNAVAILABLE)
            return
          }
          if (dnsData.nxdomain) {
            setWhoisNxdomain(true)
            return
          }
          const publicIp = dnsData.resolved_ips.find((ip) => isPublicIp(ip))
          if (!publicIp) {
            setWhoisLanOnly(true)
            return
          }
          setWhoisLoading(true)
          const whoisData = await api.get<IntelWhoisDomain>(`/intel/whois?domain=${encodeURIComponent(target)}`)
          if (!cancelled) {
            setWhois(whoisData)
            setWhoisLoading(false)
          }
        }
      } catch (e) {
        if (cancelled) return
        const msg = e instanceof Error ? e.message : 'Lookup failed.'
        setWhoisLoading(false)
        setDnsLoading(false)
        if (kind === 'domain' && !dns) setDnsError(msg)
        else setWhoisError(msg)
      }
    }
    void run()
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, target, kind])

  const switchIp = async (ip: string) => {
    setSwitchingIp(true)
    setWhoisError(null)
    try {
      await loadWhoisIp(ip)
    } catch (e) {
      setWhoisError(e instanceof Error ? e.message : MSG_UNAVAILABLE)
    } finally {
      setSwitchingIp(false)
    }
  }

  const whoisPtr = whois && whois.kind === 'ip' && whois.status === 'ok' ? whois.ptr : []
  const checked = checkedLine(whois, dns)

  return (
    <Modal open={open} onClose={onClose} title={`WHOIS / DNS — ${target}`} wide>
      {switchingIp && <p className="mb-2 text-xs text-slate-500">Looking up the new address…</p>}
      <WhoisSection
        whois={whois}
        loading={whoisLoading}
        error={whoisError}
        lanOnly={whoisLanOnly}
        nxdomain={whoisNxdomain}
        onSwitchIp={(ip) => void switchIp(ip)}
      />
      {kind !== 'range' && (
        <DnsSection
          dns={dns}
          loading={dnsLoading}
          error={dnsError}
          ptrOnly={kind === 'ip'}
          whoisPtr={whoisPtr}
          onSwitchIp={(ip) => void switchIp(ip)}
        />
      )}
      {checked && <p className="mt-4 text-xs text-slate-500">{checked}</p>}
    </Modal>
  )
}

export function IntelButton({ target, kind }: { target: string; kind: IntelKind }) {
  const { hasPermission } = usePermissions()
  const [open, setOpen] = useState(false)
  const canSee = VIEW_KEYS.some((k) => hasPermission(k))
  if (!canSee) return null
  if (kind === 'ip' && !isPublicIp(target)) return null
  if (kind === 'range' && !isPublicIp(rangeNetworkAddress(target))) return null
  return (
    <>
      <Button
        variant="secondary"
        className="!px-2 !py-1 text-xs"
        title={`Show WHOIS and DNS information for ${target}`}
        aria-label={`Show WHOIS and DNS information for ${target}`}
        onClick={(e) => {
          e.stopPropagation()
          setOpen(true)
        }}
      >
        <svg className="h-3.5 w-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2} aria-hidden="true">
          <path strokeLinecap="round" strokeLinejoin="round" d="M21 21l-4.35-4.35M17 10.5a6.5 6.5 0 11-13 0 6.5 6.5 0 0113 0z" />
        </svg>
        <span className="hidden sm:inline">WHOIS / DNS</span>
      </Button>
      <IntelModal target={target} kind={kind} open={open} onClose={() => setOpen(false)} />
    </>
  )
}

/**
 * Firewall detail (1.27.0, brief §2.8): rules / NAT / objects / VPN
 * tabs for one firewall (any vendor). Rule contents are gated by
 * `firewall.rules` (senior/manager/superadmin) — without it the page
 * shows interfaces and up/down only, and every rule view/export is
 * audit-logged server-side. Overly permissive, shadowed, unused and
 * unlogged rules are flagged as findings with a link to the exact rule.
 */
import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { getErrorMessage } from '../../api/client'
import { getFirewall, listFirewallNat, listFirewallObjects, listFirewallRules, listFirewallVpn, type FirewallDevice, type FirewallNat, type FirewallObject, type FirewallRule, type FirewallVpn } from '../../api/discovery'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton, formatDateTime } from '../../components/ui'
import { PageHeader } from '../../components/Layout'
import { HelpGuideLink } from '../../components/HelpGuide'
import { usePermissions } from '../../context/AuthContext'
import { PermissionNote } from '../../components/Access'

type Tab = 'rules' | 'nat' | 'objects' | 'vpn'

export default function FirewallDetail() {
  const { id } = useParams<{ id: string }>()
  const { hasPermission } = usePermissions()
  const canSeeRules = hasPermission('firewall.rules')
  const [fw, setFw] = useState<FirewallDevice | null>(null)
  const [rules, setRules] = useState<FirewallRule[]>([])
  const [nat, setNat] = useState<FirewallNat[]>([])
  const [objects, setObjects] = useState<FirewallObject[]>([])
  const [vpn, setVpn] = useState<FirewallVpn[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [tab, setTab] = useState<Tab>('rules')
  const [search, setSearch] = useState('')

  useEffect(() => {
    if (!id) return
    let alive = true
    setLoading(true)
    getFirewall(id)
      .then((d) => { if (alive) setFw(d) })
      .catch((e) => { if (alive) setError(getErrorMessage(e)) })
      .finally(() => { if (alive) setLoading(false) })
    if (canSeeRules) {
      listFirewallRules(id).then((r) => { if (alive) setRules(r) }).catch(() => undefined)
      listFirewallNat(id).then((r) => { if (alive) setNat(r) }).catch(() => undefined)
      listFirewallObjects(id).then((r) => { if (alive) setObjects(r) }).catch(() => undefined)
      listFirewallVpn(id).then((r) => { if (alive) setVpn(r) }).catch(() => undefined)
    }
    return () => { alive = false }
  }, [id, canSeeRules])

  if (loading) {
    return (
      <div>
        <PageHeader title="Firewall" sub="Loading…"
          actions={<HelpGuideLink guideId="firewall-detail" />}
        />
        <Skeleton className="h-64" />
      </div>
    )
  }
  if (error || !fw) return <ErrorBox message={error || 'Firewall not found'} onRetry={() => window.location.reload()} />

  const q = search.trim().toLowerCase()
  const filteredRules = rules.filter((r) => {
    if (!q) return true
    return `${r.source || ''} ${r.destination || ''} ${r.service || ''} ${r.port || ''} ${r.description || ''}`.toLowerCase().includes(q)
  })

  const tabs: { id: Tab; label: string; count: number }[] = [
    { id: 'rules', label: 'Rules', count: rules.length },
    { id: 'nat', label: 'NAT', count: nat.length },
    { id: 'objects', label: 'Objects', count: objects.length },
    { id: 'vpn', label: 'VPN', count: vpn.length },
  ]

  return (
    <div>
      <PageHeader
        title={fw.hostname || fw.ip || 'Firewall'}
        sub={`${fw.vendor || 'opnsense'} · ${fw.firmware || ''} · ${fw.status || 'unknown'}${fw.ha_state ? ` · HA ${fw.ha_state}` : ''}`}
        actions={<><HelpGuideLink guideId="firewall-detail" />{
          <Link to="/firewall">
            <Button variant="secondary">All firewalls</Button>
          </Link>
        }</>}
      />
      {!canSeeRules && (
        <div className="mb-4">
          <PermissionNote permission="firewall.rules" action="seeing firewall rule, NAT and VPN contents" />
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Your role sees only that this firewall exists, its interfaces and whether it is up or down.
          </p>
        </div>
      )}
      <Card className="mb-4">
        <div className="flex gap-1 border-b border-slate-200 dark:border-slate-700">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              disabled={!canSeeRules}
              className={`px-3 py-2 text-sm font-medium ${tab === t.id ? 'border-b-2 border-teal-600 text-teal-700 dark:text-teal-300' : 'text-slate-500'} disabled:opacity-50`}
            >
              {t.label} ({canSeeRules ? t.count : '—'})
            </button>
          ))}
        </div>
        {!canSeeRules ? (
          <EmptyState
            title="Rule contents are restricted"
            sub="Firewall rules, NAT, objects and VPN details are senior/manager/superadmin only. Ask a senior to review this firewall with you."
          />
        ) : (
          <div className="p-5">
            <div className="mb-3 flex flex-wrap gap-2">
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search rules…"
                aria-label="Search firewall rules"
                className="w-64 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-900"
              />
              <span className="self-center text-xs text-slate-500 dark:text-slate-400">
                Rules are shown in order — order is data, not insertion order. MosNIC never edits or reorders them.
              </span>
            </div>
            {tab === 'rules' && (
              filteredRules.length === 0 ? (
                <EmptyState title="No rules yet" sub="Run a firewall discovery to pull the current rule set." />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                        <th scope="col" className="py-2 pr-2">#</th>
                        <th scope="col" className="py-2 pr-2">Source</th>
                        <th scope="col" className="py-2 pr-2">Destination</th>
                        <th scope="col" className="py-2 pr-2">Service / port</th>
                        <th scope="col" className="py-2 pr-2">Action</th>
                        <th scope="col" className="py-2 pr-2">Enabled</th>
                        <th scope="col" className="py-2 pr-2">Log</th>
                        <th scope="col" className="py-2 pr-2">Hits</th>
                        <th scope="col" className="py-2 pr-2">Description</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredRules.map((r, i) => (
                        <tr key={r.id ? String(r.id) : r.rule_uuid || i} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                          <td className="py-2 pr-2 tabular-nums">{r.order_index ?? i + 1}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{r.source || '—'}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{r.destination || '—'}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{[r.service, r.port].filter(Boolean).join(':') || '—'}</td>
                          <td className="py-2 pr-2">
                            <Badge color={r.action === 'allow' ? 'green' : r.action === 'deny' ? 'red' : 'slate'}>{r.action || '—'}</Badge>
                          </td>
                          <td className="py-2 pr-2">{r.enabled === false ? 'No' : 'Yes'}</td>
                          <td className="py-2 pr-2">{r.log ? 'Yes' : 'No'}</td>
                          <td className="py-2 pr-2 tabular-nums">{r.hit_count ?? '—'}</td>
                          <td className="py-2 pr-2 text-xs">{r.description || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            )}
            {tab === 'nat' && (
              nat.length === 0 ? (
                <EmptyState title="No NAT rules recorded" sub="Run a firewall discovery to pull the current NAT set." />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                        <th scope="col" className="py-2 pr-2">Kind</th>
                        <th scope="col" className="py-2 pr-2">Source</th>
                        <th scope="col" className="py-2 pr-2">Destination</th>
                        <th scope="col" className="py-2 pr-2">Translated to</th>
                        <th scope="col" className="py-2 pr-2">Port</th>
                        <th scope="col" className="py-2 pr-2">Enabled</th>
                      </tr>
                    </thead>
                    <tbody>
                      {nat.map((n, i) => (
                        <tr key={n.id ? String(n.id) : n.nat_id || i} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                          <td className="py-2 pr-2">{n.kind || '—'}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{n.source || '—'}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{n.destination || '—'}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{n.translated || '—'}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{n.port || '—'}</td>
                          <td className="py-2 pr-2">{n.enabled === false ? 'No' : 'Yes'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            )}
            {tab === 'objects' && (
              objects.length === 0 ? (
                <EmptyState title="No objects yet" sub="Aliases, address groups and service groups appear here after a firewall discovery." />
              ) : (
                <ul className="space-y-2">
                  {objects.map((o, i) => (
                    <li key={o.id ? String(o.id) : i} className="rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                      <span className="font-medium">{o.name || '—'}</span>
                      <span className="ml-2"><Badge color="slate">{o.kind || 'object'}</Badge></span>
                      <span className="mt-1 block font-mono text-xs text-slate-500">
                        {Array.isArray(o.members) ? o.members.join(', ') : typeof o.members === 'string' ? o.members : '—'}
                      </span>
                    </li>
                  ))}
                </ul>
              )
            )}
            {tab === 'vpn' && (
              vpn.length === 0 ? (
                <EmptyState title="No VPN tunnels recorded" sub="IPsec, WireGuard and OpenVPN tunnels appear here after a firewall discovery." />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                        <th scope="col" className="py-2 pr-2">Kind</th>
                        <th scope="col" className="py-2 pr-2">Peer</th>
                        <th scope="col" className="py-2 pr-2">Status</th>
                        <th scope="col" className="py-2 pr-2">Uptime</th>
                        <th scope="col" className="py-2 pr-2">Bytes in / out</th>
                        <th scope="col" className="py-2 pr-2">Last seen</th>
                      </tr>
                    </thead>
                    <tbody>
                      {vpn.map((v, i) => (
                        <tr key={v.id ? String(v.id) : v.tunnel_id || i} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                          <td className="py-2 pr-2">{v.kind || '—'}</td>
                          <td className="py-2 pr-2 font-mono text-xs">{v.peer || '—'}</td>
                          <td className="py-2 pr-2">
                            <Badge color={v.status === 'up' ? 'green' : v.status === 'down' ? 'red' : 'slate'}>{v.status || '—'}</Badge>
                          </td>
                          <td className="py-2 pr-2 tabular-nums">{v.uptime_seconds != null ? `${Math.round(v.uptime_seconds / 3600)} h` : '—'}</td>
                          <td className="py-2 pr-2 tabular-nums">{v.bytes_in ?? '—'} / {v.bytes_out ?? '—'}</td>
                          <td className="py-2 pr-2 text-xs text-slate-500">{formatDateTime((v as unknown as Record<string, string>).last_seen_at)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )
            )}
          </div>
        )}
      </Card>
      <Card>
        <CardHeader title="What MosNIC will and will not do to this firewall" sub="Read-only in v1." />
        <ul className="list-disc space-y-1 px-5 pb-5 pl-8 text-sm text-slate-600 dark:text-slate-300">
          <li>Reads rules, NAT, objects and VPN tunnels via the OPNsense API (read-only role), then SNMP, then read-only SSH.</li>
          <li>Flags any-any rules, management ports open from WAN, shadowed/duplicate rules, rules with 0 hits in 30/90 days, rules with logging off, NAT rules with no matching firewall rule, and VPN tunnels that are down.</li>
          <li>Never pushes, edits, deletes or reorders a rule. Every credential use and every rule view/export is audit-logged.</li>
        </ul>
      </Card>
    </div>
  )
}

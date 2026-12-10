/**
 * Firewall (1.27.0, brief §2.8; multi-vendor 1.31.0): read-only. Lists the
 * discovered firewalls. Rule/NAT/VPN contents are gated by
 * `firewall.rules` — a junior sees existence, interfaces and up/down
 * only, never rule contents. MosNIC never pushes, edits, deletes or
 * reorders a rule in this release.
 */
import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { getErrorMessage } from '../../api/client'
import { listFirewalls, type FirewallDevice } from '../../api/discovery'
import { Badge, Button, Card, EmptyState, ErrorBox, Skeleton, formatDateTime } from '../../components/ui'
import { PageHeader } from '../../components/Layout'
import { HelpGuideLink } from '../../components/HelpGuide'
import { usePermissions } from '../../context/AuthContext'
import { PermissionNote } from '../../components/Access'

export default function Firewall() {
  const { hasPermission } = usePermissions()
  const canSeeRules = hasPermission('firewall.rules')
  const [rows, setRows] = useState<FirewallDevice[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [vendorFilter, setVendorFilter] = useState('')

  useEffect(() => {
    listFirewalls()
      .then((r) => setRows(r))
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])

  if (loading) {
    return (
      <div>
        <PageHeader title="Firewall" sub="Multi-vendor firewall discovery — read-only"
          actions={<HelpGuideLink guideId="firewall-page" />}
        />
        <Skeleton className="h-64" />
      </div>
    )
  }

  return (
    <div>
      <PageHeader
        title="Firewall"
        sub="Multi-vendor firewall discovery — read-only"
        actions={<><HelpGuideLink guideId="firewall-page" />{
          <Link to="/firewall-engine">
            <Button variant="secondary">Run a firewall discovery</Button>
          </Link>
        }</>}
      />
      {!canSeeRules && (
        <div className="mb-4">
          <PermissionNote permission="firewall.rules" action="seeing firewall rule, NAT and VPN contents" />
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Your role sees only that a firewall exists, its interfaces and whether it is up or down — never rule contents.
          </p>
        </div>
      )}
      {error && <ErrorBox message={error} onRetry={() => window.location.reload()} />}
      {rows.length > 0 && (
        <div className="mb-4 flex flex-wrap gap-2">
          {['', ...Array.from(new Set(rows.map((r) => r.vendor || 'opnsense')))].map((v) => (
            <button key={v || 'all'} type="button" onClick={() => setVendorFilter(v)}
              className={`rounded-full border px-3 py-1 text-sm ${vendorFilter === v ? 'border-teal-600 bg-teal-600 text-white' : 'border-slate-300 dark:border-slate-600'}`}>
              {v || 'All vendors'}
            </button>
          ))}
        </div>
      )}
      {rows.length === 0 ? (
        <Card>
          <EmptyState
            title="No firewalls discovered yet"
            sub="Run a firewall discovery against a firewall you pick the vendor for — it needs a read-only credential from the vault."
            action={
              <Link to="/firewall-engine">
                <Button>Run a firewall discovery</Button>
              </Link>
            }
          />
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {rows.filter((fw) => !vendorFilter || (fw.vendor || 'opnsense') === vendorFilter).map((fw) => (
            <Card key={String(fw.id)} className="p-5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <p className="font-semibold">{fw.hostname || fw.ip || String(fw.id)}</p>
                  <p className="font-mono text-sm text-slate-500 dark:text-slate-400">{fw.ip || ''}</p>
                </div>
                <Badge color={fw.status === 'up' ? 'green' : 'slate'}>{fw.status || 'unknown'}</Badge>
              </div>
              <dl className="mt-3 space-y-1.5 text-sm">
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500 dark:text-slate-400">Vendor</dt>
                  <dd><Badge color="teal">{fw.vendor || 'opnsense'}</Badge></dd>
                </div>
                {fw.model && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Model</dt>
                    <dd className="font-medium">{fw.model}</dd>
                  </div>
                )}
                {fw.firmware && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">Firmware</dt>
                    <dd className="font-medium">{fw.firmware}</dd>
                  </div>
                )}
                {fw.ha_state && (
                  <div className="flex justify-between gap-2">
                    <dt className="text-slate-500 dark:text-slate-400">HA state</dt>
                    <dd className="font-medium">{fw.ha_state}</dd>
                  </div>
                )}
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500 dark:text-slate-400">Last seen</dt>
                  <dd className="font-medium">{formatDateTime(fw.last_seen_at)}</dd>
                </div>
              </dl>
              <div className="mt-4 flex gap-2">
                <Link to={`/firewall/${fw.device_id || fw.id}`}>
                  <Button variant="secondary">{canSeeRules ? 'Rules, NAT, VPN' : 'Interfaces & status'}</Button>
                </Link>
                {fw.device_id && (
                  <Link to={`/devices/${fw.device_id}`}>
                    <Button variant="secondary">Device page</Button>
                  </Link>
                )}
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  )
}

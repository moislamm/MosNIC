import { useCallback, useEffect, useState } from 'react'
import { api, getErrorMessage } from '../api/client'
import type { ExposureCheck } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, inputCls, useToast } from '../components/ui'
import { IntelButton } from '../components/IntelLookup'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

/** External Exposure (WS-D): is anything on this network reachable
 *  from the internet? The check only ever targets your OWN public IP
 *  (looked up live by the backend); the caveat below is shown on
 *  every render, because a port showing closed here can still be open
 *  to the outside — the test runs from inside the network. */
export default function ExternalExposure() {
  const { push } = useToast()
  const [data, setData] = useState<ExposureCheck | null>(null)
  const [loading, setLoading] = useState(true)
  const [checking, setChecking] = useState(false)
  const [error, setError] = useState('')
  const [portsInput, setPortsInput] = useState('')

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    api
      .getExposure()
      .then((d) => setData(d))
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    load()
  }, [load])

  function parsePorts(): number[] | undefined {
    const raw = portsInput.trim()
    if (!raw) return undefined
    const ports = raw
      .split(/[\s,]+/)
      .map((s) => Number(s))
      .filter((n) => Number.isInteger(n))
    return ports
  }

  async function runCheck() {
    const ports = parsePorts()
    if (portsInput.trim() && (!ports || ports.length === 0)) {
      setError('Enter ports as numbers separated by commas, e.g. 22,80,443 — or leave blank to check the ports MosNIC knows are open on the LAN.')
      return
    }
    setChecking(true)
    setError('')
    try {
      const d = await api.runExposureCheck(ports)
      // POST returns the check itself (no has_check flag — that only
      // comes from GET /exposure); the check has just run, so it has.
      setData({ ...d, has_check: true })
      const reachable = d.results.filter((r) => r.reachable).length
      push('success', `Exposure check done: ${reachable} of ${d.results.length} port(s) reachable`)
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setChecking(false)
    }
  }

  const results = data?.results ?? []
  const reachableCount = results.filter((r) => r.reachable).length
  const warnings = data?.warnings ?? []

  return (
    <div>
      <PageHeader title="External Exposure" sub="Is anything on your network reachable from the internet?"
        actions={<HelpGuideLink guideId="external-exposure" />}
      />
      {error && <ErrorBox message={error} onRetry={load} />}
      {loading ? (
        <Skeleton />
      ) : (
        <>
          <Card className="mb-4 p-5">
            <CardHeader
              title="Your public IP"
              sub="The check only ever targets this address — your own public IP, looked up live. No other address can be checked."
            />
            <div className="flex flex-wrap items-center gap-2">
              <p className="font-mono text-lg">{data?.public_ip ?? 'Unknown — the public-IP lookup did not answer'}</p>
              {data?.public_ip && <IntelButton target={data.public_ip} kind="ip" />}
            </div>
            <p className="mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200" role="note">
              {data?.caveat ||
                'Tested from inside your network via your internet connection — a port showing closed here can still be open to the outside; confirm with an external check if unsure.'}
            </p>
          </Card>

          <Card className="mb-4 p-5">
            <CardHeader title="Run a check" sub="Leave the ports blank to check the ports MosNIC already knows are open on your LAN devices." />
            <Field label="Ports to check (optional)" htmlFor="exposure-ports" hint="Comma-separated, e.g. 22,80,443,3389. At most 64 ports per check.">
              <input
                id="exposure-ports"
                className={inputCls}
                value={portsInput}
                onChange={(e) => setPortsInput(e.target.value)}
                placeholder="e.g. 22,80,443"
                inputMode="numeric"
              />
            </Field>
            <Button onClick={runCheck} disabled={checking}>
              {checking ? 'Checking…' : 'Run exposure check'}
            </Button>
          </Card>

          {warnings.length > 0 && (
            <div className="mb-4 rounded-lg border border-red-300 bg-red-50 p-4 dark:border-red-800 dark:bg-red-950" role="alert">
              <p className="font-semibold text-red-800 dark:text-red-200">Exposed services that should not face the internet</p>
              <ul className="mt-2 list-disc pl-5 text-sm text-red-800 dark:text-red-200">
                {warnings.map((w) => (
                  <li key={w}>{w}</li>
                ))}
              </ul>
              <p className="mt-2 text-sm text-red-800 dark:text-red-200">
                Close the port on your router (remove the port-forwarding rule) or put the service behind a VPN. If you do not recognise the service, treat it as urgent.
              </p>
            </div>
          )}

          <Card className="p-5">
            <CardHeader
              title={data?.has_check ? `Latest check — ${data.checked_at ? new Date(data.checked_at).toLocaleString() : ''}` : 'No check has run yet'}
              sub={
                data?.has_check
                  ? `${reachableCount} of ${results.length} checked port(s) reachable from your internet connection.`
                  : 'Run a check above to see which ports answer from outside your network.'
              }
            />
            {!data?.has_check ? (
              <EmptyState title="No exposure check yet" sub="Run a check to see which of your LAN ports answer from the internet." />
            ) : results.length === 0 ? (
              <EmptyState title="No ports to check yet" sub="No open LAN ports are known, so there was nothing to test — run a scan first to discover them." />
            ) : (
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-left text-slate-500 dark:border-slate-700">
                    <th className="py-2 pr-2">Port</th>
                    <th className="py-2 pr-2">Service</th>
                    <th className="py-2 pr-2">Reachable from outside</th>
                    <th className="py-2 pr-2">Open on LAN</th>
                    <th className="py-2">Result</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((r) => (
                    <tr key={r.port} className="border-b border-slate-100 dark:border-slate-800">
                      <td className="py-2 pr-2 font-mono">{r.port}/{r.protocol}</td>
                      <td className="py-2 pr-2">{r.service ?? '—'}</td>
                      <td className="py-2 pr-2">{r.reachable ? <Badge color="red">Reachable</Badge> : <Badge color="green">Closed</Badge>}</td>
                      <td className="py-2 pr-2">{r.known_on_lan ? 'Yes' : 'No'}</td>
                      <td className="py-2">
                        {r.reachable && r.risky ? (
                          <span className="font-medium text-red-700 dark:text-red-300">Risky exposure — close this port</span>
                        ) : r.reachable ? (
                          <span className="text-amber-700 dark:text-amber-300">Exposed — check it is meant to be public</span>
                        ) : (
                          <span className="text-slate-500">LAN-only (as far as this test can tell)</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
        </>
      )}
    </div>
  )
}

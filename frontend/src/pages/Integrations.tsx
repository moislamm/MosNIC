import { Fragment, useCallback, useEffect, useState, type FormEvent } from 'react'
import { api, asArray, getErrorMessage } from '../api/client'
import { ALL_PERMISSIONS } from '../api/permissions'
import type { ApiKey, ApiKeyCreated, Webhook, WebhookDelivery } from '../api/types'
import { WEBHOOK_EVENTS } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { useAuth } from '../context/AuthContext'

/** Integrations (WS-C): API keys + webhooks.
 *
 * API keys are per-user self-service: anyone signed in can create keys
 * for themselves. The full key is shown ONCE after creation, in the
 * amber box below — it can never be fetched again, so copy it now.
 * An empty scopes list means "everything your role can do"; picking
 * scopes narrows the key (a key can never exceed its owner's role).
 *
 * Webhooks need integrations.manage. Each delivery is signed
 * (HMAC-SHA256 of the raw body, X-NNIC-Signature) and retried up to
 * 3 times; every attempt is in the delivery log. The secret is shown
 * once at creation and afterwards only as a masked prefix. */

const EVENT_LABELS: Record<string, string> = {
  scan_completed: 'Scan completed',
  rogue_device: 'Rogue device',
  critical_finding: 'Critical finding',
  pentest_finding: 'Pen-test finding',
}

export default function Integrations() {
  const [keys, setKeys] = useState<ApiKey[]>([])
  const [webhooks, setWebhooks] = useState<Webhook[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [scopeOptions, setScopeOptions] = useState<string[]>(ALL_PERMISSIONS)
  const [keyName, setKeyName] = useState('')
  const [keyScopes, setKeyScopes] = useState<string[]>([])
  const [keyExpires, setKeyExpires] = useState('')
  const [keyBusy, setKeyBusy] = useState(false)
  const [createdKey, setCreatedKey] = useState<ApiKeyCreated | null>(null)
  const [copiedKey, setCopiedKey] = useState(false)
  const [revoking, setRevoking] = useState<ApiKey | null>(null)
  const [hookName, setHookName] = useState('')
  const [hookUrl, setHookUrl] = useState('')
  const [hookEvents, setHookEvents] = useState<string[]>(['scan_completed'])
  const [hookBusy, setHookBusy] = useState(false)
  const [createdHook, setCreatedHook] = useState<Webhook | null>(null)
  const [createdSecret, setCreatedSecret] = useState('')
  const [copiedSecret, setCopiedSecret] = useState(false)
  const [deletingHook, setDeletingHook] = useState<Webhook | null>(null)
  const [testing, setTesting] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<Record<string, string>>({})
  const [expandedHook, setExpandedHook] = useState<string | null>(null)
  const [hookDeliveries, setHookDeliveries] = useState<Record<string, WebhookDelivery[]>>({})
  const { push } = useToast()
  const { hasPermission } = useAuth()
  const canManageWebhooks = hasPermission('integrations.manage')

  const loadKeys = useCallback(() => {
    api
      .get<ApiKey[]>('/api-keys')
      .then((d) => setKeys(asArray<ApiKey>(d)))
      .catch((e) => setError(getErrorMessage(e)))
  }, [])
  const loadWebhooks = useCallback(() => {
    if (!canManageWebhooks) return
    api
      .get<Webhook[]>('/webhooks')
      .then((d) => setWebhooks(asArray<Webhook>(d)))
      .catch((e) => setError(getErrorMessage(e)))
  }, [canManageWebhooks])
  useEffect(() => {
    setLoading(true)
    loadKeys()
    loadWebhooks()
    setLoading(false)
    // The permission catalogue is the source of truth for scope names;
    // fall back to the bundled list when it cannot be fetched.
    api
      .getPermissionCatalogue()
      .then((groups) => {
        const keys = groups.flatMap((g) => g.permissions.map((p) => p.key))
        if (keys.length) setScopeOptions(keys)
      })
      .catch(() => undefined)
  }, [loadKeys, loadWebhooks])

  function toggleScope(scope: string) {
    setKeyScopes((prev) => (prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]))
  }

  function toggleHookEvent(event: string) {
    setHookEvents((prev) => (prev.includes(event) ? prev.filter((e) => e !== event) : [...prev, event]))
  }

  async function createKey(e: FormEvent) {
    e.preventDefault()
    if (!keyName.trim()) {
      push('error', 'Give the API key a name.')
      return
    }
    setKeyBusy(true)
    try {
      const created = await api.createApiKey({
        name: keyName.trim(),
        scopes: keyScopes,
        expires_at: keyExpires ? new Date(keyExpires).toISOString() : null,
      })
      setCreatedKey(created)
      setCopiedKey(false)
      setKeyName('')
      setKeyScopes([])
      setKeyExpires('')
      loadKeys()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setKeyBusy(false)
    }
  }

  async function copyText(text: string, what: string, done: () => void) {
    try {
      await navigator.clipboard.writeText(text)
      push('success', `${what} copied to the clipboard`)
      done()
    } catch {
      push('error', 'Could not copy — select the text and copy it manually.')
    }
  }

  async function revokeKey() {
    if (!revoking) return
    try {
      await api.revokeApiKey(revoking.id)
      push('success', 'API key revoked')
      setRevoking(null)
      loadKeys()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function createWebhook(e: FormEvent) {
    e.preventDefault()
    if (!hookName.trim() || !hookUrl.trim()) {
      push('error', 'Give the webhook a name and a URL.')
      return
    }
    if (hookEvents.length === 0) {
      push('error', 'Pick at least one event for the webhook.')
      return
    }
    setHookBusy(true)
    try {
      const created = await api.createWebhook({ name: hookName.trim(), url: hookUrl.trim(), events: hookEvents })
      setCreatedHook(created)
      setCreatedSecret(created.secret)
      setCopiedSecret(false)
      setHookName('')
      setHookUrl('')
      setHookEvents(['scan_completed'])
      loadWebhooks()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setHookBusy(false)
    }
  }

  async function toggleHookEnabled(w: Webhook) {
    try {
      await api.updateWebhook(w.id, { enabled: !w.enabled })
      push('success', w.enabled ? 'Webhook paused' : 'Webhook resumed')
      loadWebhooks()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function testHook(w: Webhook) {
    setTesting(String(w.id))
    try {
      const res = await api.testWebhook(w.id)
      setTestResults((prev) => ({ ...prev, [String(w.id)]: `sent — HTTP ${res.status_code}` }))
      push('success', `Test event delivered (HTTP ${res.status_code})`)
      void loadHookDeliveries(String(w.id))
    } catch (err) {
      const msg = getErrorMessage(err)
      setTestResults((prev) => ({ ...prev, [String(w.id)]: `failed — ${msg}` }))
      push('error', msg)
    } finally {
      setTesting(null)
    }
  }

  async function loadHookDeliveries(id: string) {
    try {
      const rows = await api.listWebhookDeliveries(id)
      setHookDeliveries((prev) => ({ ...prev, [id]: asArray<WebhookDelivery>(rows) }))
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  function toggleHookExpanded(w: Webhook) {
    const id = String(w.id)
    if (expandedHook === id) {
      setExpandedHook(null)
      return
    }
    setExpandedHook(id)
    if (!hookDeliveries[id]) void loadHookDeliveries(id)
  }

  async function deleteHook() {
    if (!deletingHook) return
    try {
      await api.deleteWebhook(deletingHook.id)
      push('success', 'Webhook deleted')
      setDeletingHook(null)
      loadWebhooks()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="API" sub="API keys and outbound webhooks"
          actions={<HelpGuideLink guideId="integrations" />}
        />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={() => { loadKeys(); loadWebhooks() }} />

  return (
    <div>
      <PageHeader title="API" sub="API keys and outbound webhooks"
        actions={<HelpGuideLink guideId="integrations" />}
      />

      {createdKey && (
        <Card className="mb-4 border-amber-300 bg-amber-50 p-6 dark:border-amber-800 dark:bg-amber-950">
          <h2 className="mb-2 text-base font-semibold">Copy your new API key now — it will never be shown again</h2>
          <p className="mb-3 text-sm text-slate-600 dark:text-slate-300">
            Key “{createdKey.name}” (prefix {createdKey.prefix}). Use it as a Bearer token. Store it somewhere safe; MosNIC only keeps its
            hash, so a lost key cannot be recovered — revoke it and make a new one.
          </p>
          <div className="mb-3 break-all rounded-lg border border-amber-300 bg-white px-3 py-2 font-mono text-sm dark:border-amber-700 dark:bg-slate-900">
            {createdKey.api_key}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => void copyText(createdKey.api_key, 'API key', () => setCopiedKey(true))}>
              {copiedKey ? 'Copied' : 'Copy key'}
            </Button>
            <Button variant="secondary" onClick={() => setCreatedKey(null)}>
              Done
            </Button>
          </div>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="p-6">
          <h2 className="mb-4 text-base font-semibold">New API key</h2>
          <form onSubmit={createKey}>
            <Field label="Name" htmlFor="key-name" hint="What will use this key — e.g. “Grafana script”.">
              <input id="key-name" className={inputCls} value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="My integration" />
            </Field>
            <Field label="Expires" htmlFor="key-expires" hint="Leave blank for a key that never expires.">
              <input id="key-expires" type="date" className={inputCls} value={keyExpires} onChange={(e) => setKeyExpires(e.target.value)} />
            </Field>
            <div className="mb-4">
              <span className="mb-2 block text-sm font-medium text-slate-700 dark:text-slate-300">Scopes (optional)</span>
              <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
                No scopes ticked means “everything your role can do”. Tick scopes to narrow the key — a key can never do more than its
                owner.
              </p>
              <div className="max-h-56 space-y-1 overflow-y-auto rounded-lg border border-slate-200 p-2 dark:border-slate-700">
                {scopeOptions.map((s) => (
                  <label key={s} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={keyScopes.includes(s)} onChange={() => toggleScope(s)} />
                    <span className="font-mono text-xs">{s}</span>
                  </label>
                ))}
              </div>
            </div>
            <Button type="submit" disabled={keyBusy} className="w-full">
              {keyBusy ? 'Creating…' : 'Create API key'}
            </Button>
          </form>
        </Card>

        <div className="lg:col-span-2">
          <Card>
            <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <h3 className="text-base font-semibold">API keys</h3>
              <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
                {`${keys.length} key${keys.length === 1 ? '' : 's'} — only the prefix is shown, never the key itself.`}
              </p>
            </div>
            {keys.length === 0 ? (
              <EmptyState title="No API keys yet" sub="Create one with the form — the full key is shown once, right after creation." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                      <th className="px-4 py-3">Name</th>
                      <th className="px-4 py-3">Prefix</th>
                      <th className="px-4 py-3">Scopes</th>
                      <th className="px-4 py-3">Last used</th>
                      <th className="px-4 py-3">Expires</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {keys.map((k) => (
                      <tr key={String(k.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                        <td className="px-4 py-3 font-medium">{k.name}</td>
                        <td className="px-4 py-3 font-mono text-xs">mosnic_{k.prefix}…</td>
                        <td className="px-4 py-3 text-xs">{k.scopes.length ? k.scopes.join(', ') : 'Full role permissions'}</td>
                        <td className="px-4 py-3 text-xs text-slate-500">{k.last_used_at ? formatDateTime(k.last_used_at) : 'Never'}</td>
                        <td className="px-4 py-3 text-xs text-slate-500">{k.expires_at ? formatDateTime(k.expires_at) : 'Never'}</td>
                        <td className="px-4 py-3">
                          <Badge color={k.revoked ? 'red' : 'green'}>{k.revoked ? 'Revoked' : 'Active'}</Badge>
                        </td>
                        <td className="px-4 py-3">
                          {!k.revoked && (
                            <Button variant="danger" onClick={() => setRevoking(k)}>
                              Revoke
                            </Button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      </div>

      {createdHook && createdSecret && (
        <Card className="mb-4 mt-4 border-amber-300 bg-amber-50 p-6 dark:border-amber-800 dark:bg-amber-950">
          <h2 className="mb-2 text-base font-semibold">Copy your webhook secret now — it will never be shown again</h2>
          <p className="mb-3 text-sm text-slate-600 dark:text-slate-300">
            Webhook “{createdHook.name}”. Deliveries are signed with HMAC-SHA256 of the raw body (header X-NNIC-Signature) using this
            secret — verify it on receipt.
          </p>
          <div className="mb-3 break-all rounded-lg border border-amber-300 bg-white px-3 py-2 font-mono text-sm dark:border-amber-700 dark:bg-slate-900">
            {createdSecret}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" onClick={() => void copyText(createdSecret, 'Webhook secret', () => setCopiedSecret(true))}>
              {copiedSecret ? 'Copied' : 'Copy secret'}
            </Button>
            <Button variant="secondary" onClick={() => { setCreatedHook(null); setCreatedSecret('') }}>
              Done
            </Button>
          </div>
        </Card>
      )}

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card className="p-6">
          <h2 className="mb-4 text-base font-semibold">New webhook</h2>
          {!canManageWebhooks && (
            <p className="mb-4 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
              Managing webhooks needs the “Manage integrations” permission. You can still use API keys above.
            </p>
          )}
          <form onSubmit={createWebhook}>
            <fieldset disabled={!canManageWebhooks} className="border-0 p-0">
              <Field label="Name" htmlFor="hook-name">
                <input id="hook-name" className={inputCls} value={hookName} onChange={(e) => setHookName(e.target.value)} placeholder="Slack relay" />
              </Field>
              <Field label="URL" htmlFor="hook-url" hint="MosNIC POSTs a signed JSON event to this URL.">
                <input id="hook-url" className={inputCls} value={hookUrl} onChange={(e) => setHookUrl(e.target.value)} placeholder="https://example.com/mosnic-events" />
              </Field>
              <div className="mb-4">
                <span className="mb-2 block text-sm font-medium text-slate-700 dark:text-slate-300">Events</span>
                <div className="space-y-1">
                  {WEBHOOK_EVENTS.map((ev) => (
                    <label key={ev} className="flex items-center gap-2 text-sm">
                      <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={hookEvents.includes(ev)} onChange={() => toggleHookEvent(ev)} />
                      {EVENT_LABELS[ev] ?? ev}
                      <span className="font-mono text-xs text-slate-500">{ev}</span>
                    </label>
                  ))}
                </div>
              </div>
              <Button type="submit" disabled={hookBusy} className="w-full">
                {hookBusy ? 'Creating…' : 'Create webhook'}
              </Button>
            </fieldset>
          </form>
        </Card>

        <div className="lg:col-span-2">
          <Card>
            <div className="border-b border-slate-200 px-5 py-4 dark:border-slate-800">
              <h3 className="text-base font-semibold">Webhooks</h3>
              <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
                {canManageWebhooks
                  ? `${webhooks.length} webhook${webhooks.length === 1 ? '' : 's'} — deliveries are signed and retried up to 3 times.`
                  : 'You need the “Manage integrations” permission to view webhooks.'}
              </p>
            </div>
            {!canManageWebhooks ? (
              <EmptyState title="Webhooks need the notifications permission" sub="Ask an admin to grant it, or manage your API keys above." />
            ) : webhooks.length === 0 ? (
              <EmptyState title="No webhooks yet" sub="Create one with the form — it will receive a signed POST for each event it subscribes to." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                      <th className="px-4 py-3">Name</th>
                      <th className="px-4 py-3">URL</th>
                      <th className="px-4 py-3">Events</th>
                      <th className="px-4 py-3">Secret</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {webhooks.map((w) => {
                      const id = String(w.id)
                      const isOpen = expandedHook === id
                      return (
                        <Fragment key={id}>
                          <tr className="border-b border-slate-100 dark:border-slate-800">
                            <td className="px-4 py-3">
                              <button type="button" onClick={() => toggleHookExpanded(w)} className="font-medium text-teal-600 hover:underline" title="Show delivery log">
                                {w.name}
                              </button>
                            </td>
                            <td className="max-w-56 truncate px-4 py-3 text-xs" title={w.url}>{w.url}</td>
                            <td className="px-4 py-3 text-xs">{w.events.map((e) => EVENT_LABELS[e] ?? e).join(', ')}</td>
                            <td className="px-4 py-3 font-mono text-xs">{w.secret_prefix}</td>
                            <td className="px-4 py-3">
                              <Badge color={w.enabled ? 'green' : 'slate'}>{w.enabled ? 'Enabled' : 'Paused'}</Badge>
                              {testResults[id] && <p className="mt-1 text-xs text-slate-500">{testResults[id]}</p>}
                            </td>
                            <td className="px-4 py-3">
                              <div className="flex flex-wrap gap-1">
                                <Button variant="secondary" disabled={testing === id} onClick={() => void testHook(w)}>
                                  {testing === id ? 'Testing…' : 'Test'}
                                </Button>
                                <Button variant="secondary" onClick={() => void toggleHookEnabled(w)}>
                                  {w.enabled ? 'Pause' : 'Resume'}
                                </Button>
                                <Button variant="danger" onClick={() => setDeletingHook(w)}>
                                  Delete
                                </Button>
                              </div>
                            </td>
                          </tr>
                          {isOpen && (
                            <tr className="border-b border-slate-100 bg-slate-50 dark:border-slate-800 dark:bg-slate-800/50">
                              <td colSpan={6} className="px-4 py-3">
                                <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Delivery log</p>
                                {(hookDeliveries[id] ?? []).length === 0 ? (
                                  <p className="text-sm text-slate-500">No deliveries yet — use “Test” or wait for a subscribed event.</p>
                                ) : (
                                  <ul className="space-y-1 text-sm">
                                    {(hookDeliveries[id] ?? []).map((d) => (
                                      <li key={String(d.id)} className="flex flex-wrap items-center gap-2">
                                        <span className="font-mono text-xs">{d.event}</span>
                                        <Badge color={d.status_code !== null && d.status_code !== undefined && d.status_code < 400 ? 'green' : 'red'}>
                                          {d.status_code === null ? 'unreachable' : `HTTP ${d.status_code}`}
                                        </Badge>
                                        <span className="text-xs text-slate-500">
                                          {d.created_at ? formatDateTime(d.created_at) : ''} · attempt {d.attempts}
                                        </span>
                                        {d.response && <span className="max-w-md truncate font-mono text-xs text-slate-500">{d.response}</span>}
                                      </li>
                                    ))}
                                  </ul>
                                )}
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>
      </div>

      <ConfirmDialog
        open={!!revoking}
        onClose={() => setRevoking(null)}
        onConfirm={() => void revokeKey()}
        title="Revoke API key?"
        message={`Revoke the API key “${revoking?.name}” (mosnic_${revoking?.prefix}…)? Anything using it will start getting 401s. This cannot be undone — make a new key instead.`}
      />
      <ConfirmDialog
        open={!!deletingHook}
        onClose={() => setDeletingHook(null)}
        onConfirm={() => void deleteHook()}
        title="Delete webhook?"
        message={`Delete the webhook “${deletingHook?.name}”? Its delivery log goes with it. This is permanent.`}
      />
    </div>
  )
}

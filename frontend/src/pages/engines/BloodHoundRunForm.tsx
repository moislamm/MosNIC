/**
 * BloodHound run form (MosNIC 1.33.0, bloodhound-brief §2.5): three
 * plain steps — pick a domain, pick what you want to find out,
 * supply a login once. No collection-method name, query language or
 * flag field anywhere; MosNIC collects and answers server-side from
 * the picked scope + questions. Advanced (timeout / throttle) is
 * collapsed by default, and a run can be completed without ever
 * opening it.
 */
import { useCallback, useEffect, useState } from 'react'
import {
  createBloodHoundDomain,
  createEngineRun,
  deleteBloodHoundDomain,
  getErrorMessage,
  listBloodHoundDomains,
  listEngineCredentials,
  updateBloodHoundDomain,
  type BloodHoundDomain,
  type EngineCredential,
} from '../../api/client'
import type { EngineRun } from '../../api/types'
import { PermissionNote } from '../../components/Access'
import { Badge, Button, ErrorBox, formatDateTime, useToast } from '../../components/ui'
import { usePermissions } from '../../context/AuthContext'
import {
  BLOODHOUND_QUESTIONS,
  BLOODHOUND_SCOPES,
  allowedScopes,
  buildBloodHoundOptions,
  questionBlockReason,
  validateBloodHoundForm,
  type BloodHoundFormState,
  type BloodHoundScope,
} from './bloodhoundQueries'

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800'

export interface BloodHoundRunFormProps {
  canRun: boolean
  onCreated: (run: EngineRun) => void
}

interface DomainDraft {
  domain: string
  dcHost: string
  dcIp: string
  scopeDefault: string
  schedule: string
  credentialSetId: string
}

const EMPTY_DRAFT: DomainDraft = {
  domain: '',
  dcHost: '',
  dcIp: '',
  scopeDefault: 'dc_only',
  schedule: 'off',
  credentialSetId: '',
}

export default function BloodHoundRunForm({ canRun, onCreated }: BloodHoundRunFormProps) {
  const { hasPermission } = usePermissions()
  const { push } = useToast()

  const scopes = allowedScopes(hasPermission)

  const [domains, setDomains] = useState<BloodHoundDomain[]>([])
  const [domainsError, setDomainsError] = useState('')
  const [domainId, setDomainId] = useState('')
  const [scope, setScope] = useState<BloodHoundScope>('dc_only')
  const [picked, setPicked] = useState<string[]>([])
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [credentialSetId, setCredentialSetId] = useState('')
  const [credentials, setCredentials] = useState<EngineCredential[]>([])
  const [credentialDomain, setCredentialDomain] = useState('')
  const [localAuth, setLocalAuth] = useState(false)
  const [confirmed, setConfirmed] = useState(false)
  const [confirmDomain, setConfirmDomain] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [timeoutSeconds, setTimeoutSeconds] = useState('')
  const [collectThrottleMs, setCollectThrottleMs] = useState('')
  const [formError, setFormError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  // Add / edit a domain (step 1).
  const [draftOpen, setDraftOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | number | null>(null)
  const [draft, setDraft] = useState<DomainDraft>(EMPTY_DRAFT)
  const [draftBusy, setDraftBusy] = useState(false)
  const [deleteArmed, setDeleteArmed] = useState(false)

  const selectedDomain = domains.find((d) => String(d.id) === domainId)

  const loadDomains = useCallback(async () => {
    try {
      const rows = await listBloodHoundDomains()
      setDomains(Array.isArray(rows) ? rows : [])
      setDomainsError('')
      return Array.isArray(rows) ? rows : []
    } catch (err) {
      setDomains([])
      setDomainsError(getErrorMessage(err))
      return []
    }
  }, [])

  useEffect(() => {
    let alive = true
    void loadDomains()
    listEngineCredentials()
      .then((rows) => {
        if (alive) setCredentials(rows.filter((c) => (c.kind as string) === 'bloodhound'))
      })
      .catch(() => {
        if (alive) setCredentials([])
      })
    return () => {
      alive = false
    }
  }, [loadDomains])

  // Keep the picked scope inside what this user may run.
  useEffect(() => {
    if (scopes.length > 0 && !scopes.includes(scope)) setScope(scopes[0])
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scopes.join(',')])

  const state: BloodHoundFormState = {
    domainId,
    domain: selectedDomain?.domain ?? '',
    domainCollectedBefore: Boolean(selectedDomain?.last_collect_at),
    scope,
    questions: picked,
    credentialSetId,
    username,
    password,
    credentialDomain,
    localAuth,
    confirmed,
    confirmDomain,
    timeoutSeconds,
    collectThrottleMs,
  }

  function pickDomain(row: BloodHoundDomain) {
    setDomainId(String(row.id))
    setCredentialDomain(row.domain)
    setConfirmed(false)
    setConfirmDomain('')
    setDeleteArmed(false)
    const preferred = row.scope_default as BloodHoundScope | null
    if (preferred && scopes.includes(preferred)) setScope(preferred)
    if (row.credential_set_id) setCredentialSetId(row.credential_set_id)
  }

  function pickScope(next: BloodHoundScope) {
    setScope(next)
    setConfirmed(false)
    setConfirmDomain('')
    // Drop questions the new scope cannot answer.
    setPicked((prev) =>
      prev.filter((id) => {
        const q = BLOODHOUND_QUESTIONS.find((x) => x.id === id)
        return q ? questionBlockReason(q, { ...state, scope: next }, hasPermission) === null : false
      }),
    )
  }

  function toggleQuestion(id: string, on: boolean) {
    setPicked((prev) => (on ? [...prev, id] : prev.filter((p) => p !== id)))
  }

  function openAddDomain() {
    setEditingId(null)
    setDraft(EMPTY_DRAFT)
    setDraftOpen(true)
  }

  function openEditDomain() {
    if (!selectedDomain) return
    setEditingId(selectedDomain.id)
    setDraft({
      domain: selectedDomain.domain,
      dcHost: selectedDomain.dc_host ?? '',
      dcIp: selectedDomain.dc_ip ?? '',
      scopeDefault: selectedDomain.scope_default ?? 'dc_only',
      schedule: selectedDomain.schedule ?? 'off',
      credentialSetId: selectedDomain.credential_set_id ?? '',
    })
    setDraftOpen(true)
  }

  async function saveDomain() {
    const domain = draft.domain.trim()
    if (!domain) {
      setFormError('Type the domain name (for example corp.example.com).')
      return
    }
    if (!draft.dcHost.trim() && !draft.dcIp.trim()) {
      setFormError('Add a domain controller — its hostname or IP address. MosNIC never guesses it.')
      return
    }
    setFormError('')
    setDraftBusy(true)
    const body = {
      domain,
      dc_host: draft.dcHost.trim() || null,
      dc_ip: draft.dcIp.trim() || null,
      scope_default: draft.scopeDefault,
      schedule: draft.schedule,
      credential_set_id: draft.credentialSetId || null,
    }
    try {
      const saved =
        editingId === null
          ? await createBloodHoundDomain(body)
          : await updateBloodHoundDomain(editingId, body)
      const rows = await loadDomains()
      const row = rows.find((d) => String(d.id) === String(saved.id)) ?? saved
      pickDomain(row)
      setDraftOpen(false)
      push('success', editingId === null ? 'Domain added' : 'Domain updated')
    } catch (err) {
      setFormError(getErrorMessage(err))
    } finally {
      setDraftBusy(false)
    }
  }

  async function removeDomain() {
    if (!selectedDomain) return
    if (!deleteArmed) {
      setDeleteArmed(true)
      return
    }
    setDraftBusy(true)
    try {
      await deleteBloodHoundDomain(selectedDomain.id)
      setDomainId('')
      setDeleteArmed(false)
      await loadDomains()
      push('success', 'Domain removed')
    } catch (err) {
      setFormError(getErrorMessage(err))
    } finally {
      setDraftBusy(false)
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    const problem = validateBloodHoundForm(state, hasPermission)
    if (problem) {
      setFormError(problem)
      return
    }
    if (!selectedDomain) return
    setFormError('')
    setSubmitting(true)
    try {
      const run = await createEngineRun('bloodhound', {
        target: selectedDomain.domain,
        options: buildBloodHoundOptions(state, selectedDomain.id),
      })
      push('success', 'BloodHound collect started')
      onCreated(run)
    } catch (err) {
      setFormError(getErrorMessage(err))
    } finally {
      // The typed password is for this run only — clear it on every
      // submit attempt, success or failure.
      setPassword('')
      setConfirmed(false)
      setConfirmDomain('')
      setSubmitting(false)
    }
  }

  return (
    <form onSubmit={submit} className="mt-4 space-y-6">
      {/* Step 1 — pick a domain */}
      <fieldset>
        <legend className="text-sm font-semibold">1. Pick a domain</legend>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Your own Active Directory domain only. MosNIC collects who can do what to whom in the
          domain, then answers the questions below in plain words.
        </p>
        {domainsError && <ErrorBox message={domainsError} />}
        {domains.length === 0 && !domainsError && (
          <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
            No domains yet — add your domain and one domain controller to get started.
          </p>
        )}
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          {domains.map((d) => (
            <label
              key={String(d.id)}
              className={`cursor-pointer rounded-lg border px-3 py-2 text-sm ${
                domainId === String(d.id)
                  ? 'border-teal-600 bg-teal-600/10'
                  : 'border-slate-300 dark:border-slate-600'
              }`}
            >
              <span className="flex items-start gap-2">
                <input
                  type="radio"
                  name="bloodhound-domain"
                  value={String(d.id)}
                  checked={domainId === String(d.id)}
                  onChange={() => pickDomain(d)}
                  className="mt-1"
                />
                <span>
                  <span className="font-medium">{d.domain}</span>
                  <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                    Domain controller: {[d.dc_host, d.dc_ip].filter(Boolean).join(' · ') || 'not recorded'}
                  </span>
                  <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                    {d.last_collect_at
                      ? `Last collected ${formatDateTime(d.last_collect_at)}${
                          d.last_object_count !== null && d.last_object_count !== undefined
                            ? ` · ${d.last_object_count.toLocaleString('en-GB')} objects`
                            : ''
                        }`
                      : 'Not collected yet'}
                  </span>
                </span>
              </span>
            </label>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          <Button type="button" variant="secondary" onClick={openAddDomain}>
            Add a domain
          </Button>
          {selectedDomain && (
            <>
              <Button type="button" variant="secondary" onClick={openEditDomain}>
                Edit domain
              </Button>
              <Button
                type="button"
                variant={deleteArmed ? 'danger' : 'secondary'}
                disabled={draftBusy}
                onClick={() => void removeDomain()}
              >
                {deleteArmed ? `Delete ${selectedDomain.domain}? Click again to confirm` : 'Delete domain'}
              </Button>
            </>
          )}
        </div>
        {draftOpen && (
          <div className="mt-3 rounded-lg border border-slate-300 px-4 py-3 dark:border-slate-600">
            <p className="text-sm font-medium">{editingId === null ? 'Add a domain' : 'Edit domain'}</p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="bloodhound-new-domain" className="mb-1 block text-sm font-medium">
                  Domain name
                </label>
                <input
                  id="bloodhound-new-domain"
                  value={draft.domain}
                  onChange={(e) => setDraft({ ...draft, domain: e.target.value })}
                  autoComplete="off"
                  placeholder="corp.example.com"
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="bloodhound-dc-host" className="mb-1 block text-sm font-medium">
                  Domain controller hostname
                </label>
                <input
                  id="bloodhound-dc-host"
                  value={draft.dcHost}
                  onChange={(e) => setDraft({ ...draft, dcHost: e.target.value })}
                  autoComplete="off"
                  placeholder="dc01.corp.example.com"
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="bloodhound-dc-ip" className="mb-1 block text-sm font-medium">
                  Domain controller IP (optional)
                </label>
                <input
                  id="bloodhound-dc-ip"
                  value={draft.dcIp}
                  onChange={(e) => setDraft({ ...draft, dcIp: e.target.value })}
                  autoComplete="off"
                  placeholder="192.168.1.10"
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="bloodhound-domain-scope" className="mb-1 block text-sm font-medium">
                  Default collect scope
                </label>
                <select
                  id="bloodhound-domain-scope"
                  value={draft.scopeDefault}
                  onChange={(e) => setDraft({ ...draft, scopeDefault: e.target.value })}
                  className={inputCls}
                >
                  <option value="dc_only">Domain controllers only</option>
                  <option value="standard">Standard</option>
                  <option value="deep">Deep</option>
                </select>
              </div>
              <div>
                <label htmlFor="bloodhound-domain-schedule" className="mb-1 block text-sm font-medium">
                  Scheduled re-collect
                </label>
                <select
                  id="bloodhound-domain-schedule"
                  value={draft.schedule}
                  onChange={(e) => setDraft({ ...draft, schedule: e.target.value })}
                  className={inputCls}
                >
                  <option value="off">Off</option>
                  <option value="nightly">Nightly</option>
                  <option value="weekly">Weekly</option>
                </select>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  A scheduled re-collect needs a saved login for this domain.
                </p>
              </div>
              {credentials.length > 0 && (
                <div>
                  <label htmlFor="bloodhound-domain-credential" className="mb-1 block text-sm font-medium">
                    Saved login for this domain (optional)
                  </label>
                  <select
                    id="bloodhound-domain-credential"
                    value={draft.credentialSetId}
                    onChange={(e) => setDraft({ ...draft, credentialSetId: e.target.value })}
                    className={inputCls}
                  >
                    <option value="">— None —</option>
                    {credentials.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} ({c.provider})
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button type="button" variant="primary" disabled={draftBusy} onClick={() => void saveDomain()}>
                {draftBusy ? 'Saving…' : editingId === null ? 'Add domain' : 'Save domain'}
              </Button>
              <Button type="button" variant="secondary" onClick={() => setDraftOpen(false)}>
                Cancel
              </Button>
            </div>
          </div>
        )}
      </fieldset>

      {/* Step 2 — scope + questions */}
      <fieldset>
        <legend className="text-sm font-semibold">2. Pick what you want to find out</legend>
        {scopes.length === 0 ? (
          <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
            Your role can view BloodHound answers, but cannot start a collect — ask a senior to run
            one.
          </p>
        ) : (
          <>
            <p className="mt-2 text-sm font-medium">How much of the domain?</p>
            <div className="mt-2 flex flex-wrap gap-2" role="radiogroup" aria-label="Collect scope">
              {BLOODHOUND_SCOPES.filter((s) => scopes.includes(s.scope)).map((s) => (
                <label
                  key={s.scope}
                  className={`cursor-pointer rounded-lg border px-3 py-2 text-sm ${
                    scope === s.scope
                      ? 'border-teal-600 bg-teal-600/10 text-teal-700 dark:text-teal-300'
                      : 'border-slate-300 text-slate-600 dark:border-slate-600 dark:text-slate-300'
                  }`}
                >
                  <input
                    type="radio"
                    name="bloodhound-scope"
                    value={s.scope}
                    checked={scope === s.scope}
                    onChange={() => pickScope(s.scope)}
                    className="mr-2"
                  />
                  <span className="font-medium">{s.label}</span>
                  <span className="block max-w-xs text-xs">{s.blurb}</span>
                </label>
              ))}
            </div>
          </>
        )}
        <div className="mt-3 grid gap-3 sm:grid-cols-2">
          {BLOODHOUND_QUESTIONS.map((q) => {
                const blocked = questionBlockReason(q, state, hasPermission)
                const on = picked.includes(q.id)
                return (
                  <label
                    key={q.id}
                    className={`rounded-lg border px-3 py-2 text-sm ${
                      blocked && !on ? 'opacity-60' : 'cursor-pointer'
                    } ${on ? 'border-teal-600 bg-teal-600/10' : 'border-slate-300 dark:border-slate-600'}`}
                  >
                    <span className="flex items-start gap-2">
                      <input
                        type="checkbox"
                        checked={on}
                        disabled={Boolean(blocked) && !on}
                        onChange={(e) => toggleQuestion(q.id, e.target.checked)}
                        className="mt-1"
                      />
                      <span>
                        <span className="font-medium">{q.question}</span>{' '}
                        <Badge color={q.sensitive ? 'amber' : 'green'}>
                          {q.sensitive ? 'Shows an attack path — sensitive' : 'Lists facts'}
                        </Badge>
                        <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                          {q.what}
                        </span>
                        {blocked && (
                          <span className="mt-1 block text-xs font-medium">{blocked}</span>
                        )}
                      </span>
                    </span>
                  </label>
            )
          })}
        </div>
      </fieldset>

      {/* Step 3 — one login, supplied once */}
      <fieldset>
        <legend className="text-sm font-semibold">3. Supply a login once</legend>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          A plain domain user is enough — no admin rights are needed to read the directory, and a
          Domain Admin login must never be used for collection. A typed login is used for this run
          only: it is never stored, logged, shown back, or put in a report or export.
        </p>
        <div className="mt-3 grid gap-4 sm:grid-cols-2">
          {credentials.length > 0 && (
            <div className="sm:col-span-2">
              <label htmlFor="bloodhound-credential-set" className="mb-1 block text-sm font-medium">
                Saved login (optional)
              </label>
              <select
                id="bloodhound-credential-set"
                value={credentialSetId}
                onChange={(e) => setCredentialSetId(e.target.value)}
                className={inputCls}
              >
                <option value="">— Type a login instead —</option>
                {credentials.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.provider})
                  </option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label htmlFor="bloodhound-username" className="mb-1 block text-sm font-medium">
              Username
            </label>
            <input
              id="bloodhound-username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={credentialSetId !== ''}
              autoComplete="off"
              placeholder="readonly-user"
              className={inputCls}
            />
          </div>
          <div>
            <label htmlFor="bloodhound-password" className="mb-1 block text-sm font-medium">
              Password
            </label>
            <input
              id="bloodhound-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={credentialSetId !== ''}
              autoComplete="new-password"
              className={inputCls}
            />
          </div>
          <div>
            <label htmlFor="bloodhound-credential-domain" className="mb-1 block text-sm font-medium">
              Domain
            </label>
            <input
              id="bloodhound-credential-domain"
              value={credentialDomain}
              onChange={(e) => setCredentialDomain(e.target.value)}
              disabled={localAuth || credentialSetId !== ''}
              autoComplete="off"
              placeholder="The picked domain"
              className={inputCls}
            />
          </div>
          <div>
            <span className="mb-1 block text-sm font-medium">Account type</span>
            <label className="mr-4 text-sm">
              <input
                type="radio"
                name="bloodhound-account-type"
                checked={!localAuth}
                onChange={() => setLocalAuth(false)}
                className="mr-1"
              />
              Domain account
            </label>
            <label className="text-sm">
              <input
                type="radio"
                name="bloodhound-account-type"
                checked={localAuth}
                onChange={() => setLocalAuth(true)}
                className="mr-1"
              />
              Local account
            </label>
          </div>
        </div>
      </fieldset>

      {/* Confirmation gate for deep collects */}
      {scope === 'deep' && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
          <p className="font-medium">Before you run this</p>
          <p className="mt-1">
            A deep collect contacts every computer in the domain — it is noisy, it will appear in
            the domain’s logs, and on a monitored domain it may trigger alerts. Only the named
            domain will be collected.
          </p>
          <label className="mt-3 flex items-start gap-2">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="mt-1"
            />
            <span>I understand — this is my domain and my read-only account.</span>
          </label>
          <label htmlFor="bloodhound-confirm-domain" className="mt-3 mb-1 block font-medium">
            Type the domain exactly, to confirm
          </label>
          <input
            id="bloodhound-confirm-domain"
            value={confirmDomain}
            onChange={(e) => setConfirmDomain(e.target.value)}
            autoComplete="off"
            placeholder="Type the domain exactly"
            className={inputCls}
          />
        </div>
      )}

      {/* Advanced — collapsed by default */}
      <div className="rounded-lg border border-slate-300 px-4 py-3 dark:border-slate-600">
        <button
          type="button"
          aria-expanded={advancedOpen}
          onClick={() => setAdvancedOpen((o) => !o)}
          className="text-sm font-medium"
        >
          {advancedOpen ? '▾' : '▸'} Advanced — for experienced users
        </button>
        {advancedOpen && (
          <div className="mt-3 space-y-3">
            <p className="text-xs text-slate-500 dark:text-slate-400">
              MosNIC chooses how to collect and how to answer each question on the server — there
              is nothing to type here but timing. Anything that writes to the domain is refused, in
              every scope.
            </p>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="bloodhound-timeout" className="mb-1 block text-sm font-medium">
                  Timeout in seconds (optional, 0 = no limit)
                </label>
                <input
                  id="bloodhound-timeout"
                  type="number"
                  min={0}
                  value={timeoutSeconds}
                  onChange={(e) => setTimeoutSeconds(e.target.value)}
                  placeholder="Settings default"
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="bloodhound-throttle" className="mb-1 block text-sm font-medium">
                  Collect throttle in milliseconds (optional)
                </label>
                <input
                  id="bloodhound-throttle"
                  type="number"
                  min={0}
                  value={collectThrottleMs}
                  onChange={(e) => setCollectThrottleMs(e.target.value)}
                  placeholder="Tool default"
                  className={inputCls}
                />
              </div>
            </div>
          </div>
        )}
      </div>

      <p className="text-sm text-slate-600 dark:text-slate-300">
        {!selectedDomain
          ? 'Pick a domain to see the estimate.'
          : selectedDomain.last_object_count !== null &&
              selectedDomain.last_object_count !== undefined
            ? `The last collect of ${selectedDomain.domain} found ${selectedDomain.last_object_count.toLocaleString('en-GB')} objects. A collect takes one of the shared scan slots while it runs.`
            : `${selectedDomain.domain} has not been collected yet, so there is no size estimate. A collect takes one of the shared scan slots while it runs.`}
      </p>

      {formError && <ErrorBox message={formError} />}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant="primary" disabled={!canRun || submitting || scopes.length === 0}>
          {submitting ? 'Starting…' : 'Run BloodHound'}
        </Button>
        {!canRun && <PermissionNote permission="bloodhound.run" action="running BloodHound" />}
      </div>
    </form>
  )
}

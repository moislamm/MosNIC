/**
 * NetExec run form (MosNIC 1.32.0, netexec-brief §2.5): three plain
 * steps — pick computers, pick what to find out, supply a login once
 * if a check needs one. No protocol, module or flag field anywhere;
 * MosNIC builds the command server-side from the picked presets.
 * Advanced (threads / timeout / spray limits) is collapsed by
 * default, and a run can be completed without ever opening it.
 */
import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  api,
  createEngineRun,
  getErrorMessage,
  listEngineCredentials,
  type EngineCredential,
} from '../../api/client'
import type { Device, EngineRun } from '../../api/types'
import { PermissionNote } from '../../components/Access'
import { TargetListInput } from '../../components/TargetListInput'
import { Badge, Button, ErrorBox, useToast } from '../../components/ui'
import { usePermissions } from '../../context/AuthContext'
import {
  NETEXEC_TIERS,
  TIER_RANK,
  allowedTiers,
  buildNetExecOptions,
  confirmationWording,
  estimateAttempts,
  parseList,
  presetBlockReason,
  tierForPresets,
  validateNetExecForm,
  visiblePresets,
  type NetExecFormState,
  type NetExecTier,
} from './netexecPresets'

const inputCls =
  'w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800'

export interface NetExecRunFormProps {
  canRun: boolean
  onCreated: (run: EngineRun) => void
}

export default function NetExecRunForm({ canRun, onCreated }: NetExecRunFormProps) {
  const { hasPermission } = usePermissions()
  const { push } = useToast()
  const [searchParams] = useSearchParams()

  const tiers = allowedTiers(hasPermission)
  const presets = visiblePresets(hasPermission)

  // Master Scan links here with the hosts pre-filled (brief R19).
  const [targetText, setTargetText] = useState(
    () => searchParams.get('targets') || searchParams.get('hosts') || '',
  )
  const [picked, setPicked] = useState<string[]>(['P1'])
  const [tier, setTier] = useState<NetExecTier>('check')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [credentialSetId, setCredentialSetId] = useState('')
  const [credentials, setCredentials] = useState<EngineCredential[]>([])
  const [domain, setDomain] = useState('')
  const [localAuth, setLocalAuth] = useState(false)
  const [userListText, setUserListText] = useState('')
  const [sprayText, setSprayText] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [confirmTarget, setConfirmTarget] = useState('')
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [threads, setThreads] = useState('')
  const [timeoutSeconds, setTimeoutSeconds] = useState('')
  const [gfailLimit, setGfailLimit] = useState('3')
  const [ufailLimit, setUfailLimit] = useState('3')
  const [failLimit, setFailLimit] = useState('10')
  const [continueOnSuccess, setContinueOnSuccess] = useState(false)
  const [formError, setFormError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  // Inventory picker (step 1): known computers, one click to add.
  const [devices, setDevices] = useState<Device[]>([])
  const [devicePick, setDevicePick] = useState('')
  useEffect(() => {
    let alive = true
    api
      .get<Device[]>('/devices?skip=0&limit=500')
      .then((rows) => {
        if (alive) setDevices(Array.isArray(rows) ? rows : [])
      })
      .catch(() => {
        if (alive) setDevices([])
      })
    listEngineCredentials()
      .then((rows) => {
        if (alive) {
          // Saved Windows logins: a NetExec set, or the existing WMI
          // Windows-login kind. Secrets are never returned.
          setCredentials(rows.filter((c) => (c.kind as string) === 'netexec' || c.kind === 'wmi'))
        }
      })
      .catch(() => {
        if (alive) setCredentials([])
      })
    return () => {
      alive = false
    }
  }, [])

  const targets = useMemo(() => parseList(targetText), [targetText])
  const state: NetExecFormState = {
    targets,
    presets: picked,
    tier,
    confirmed,
    confirmTarget,
    username,
    password,
    credentialSetId,
    domain,
    localAuth,
    userList: parseList(userListText),
    sprayPasswords: parseList(sprayText),
    threads,
    timeoutSeconds,
    gfailLimit,
    ufailLimit,
    failLimit,
    continueOnSuccess,
  }
  const attempts = estimateAttempts(state)
  const wording = confirmationWording(tier)

  function addTargets(lines: string[]) {
    const existing = parseList(targetText)
    const fresh = lines.filter((t) => !existing.includes(t))
    if (fresh.length) setTargetText([...existing, ...fresh].join(', '))
  }

  function pickTier(next: NetExecTier) {
    setTier(next)
    // Dropping a tier drops the checks it cannot cover, and any
    // confirmation given for the old tier.
    setPicked((prev) => prev.filter((id) => TIER_RANK[tierForPresets([id])] <= TIER_RANK[next]))
    setConfirmed(false)
    setConfirmTarget('')
  }

  function togglePreset(id: string, on: boolean) {
    const next = on ? [...picked, id] : picked.filter((p) => p !== id)
    setPicked(next)
    // Picking a higher-tier check raises the tier to cover it (the
    // card is only offered when the user holds that tier's key).
    const needed = tierForPresets(next)
    if (TIER_RANK[needed] > TIER_RANK[tier]) {
      setTier(needed)
      setConfirmed(false)
      setConfirmTarget('')
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    const problem = validateNetExecForm(state)
    if (problem) {
      setFormError(problem)
      return
    }
    setFormError('')
    setSubmitting(true)
    try {
      const run = await createEngineRun('netexec', {
        target: targets.join(','),
        options: buildNetExecOptions(state),
      })
      push('success', 'NetExec run started')
      // The typed secrets are for this run only — clear them now.
      setPassword('')
      setSprayText('')
      setConfirmed(false)
      setConfirmTarget('')
      onCreated(run)
    } catch (err) {
      setFormError(getErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <form onSubmit={submit} className="mt-4 space-y-6">
      {/* Step 1 — pick computers */}
      <fieldset>
        <legend className="text-sm font-semibold">1. Pick a computer (or computers)</legend>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          Your own network only. Type hostnames or IP addresses, pick from the inventory, or add
          computers from the shared scan list / watchlist. MosNIC works out which services each
          computer offers — you never pick that yourself.
        </p>
        <label htmlFor="netexec-targets" className="mt-3 mb-1 block text-sm font-medium">
          Computers
        </label>
        <textarea
          id="netexec-targets"
          value={targetText}
          onChange={(e) => setTargetText(e.target.value)}
          rows={2}
          placeholder="192.168.1.45, DESKTOP-PC"
          className={inputCls}
        />
        {devices.length > 0 && (
          <div className="mt-2 flex flex-wrap items-end gap-2">
            <div className="min-w-56 flex-1">
              <label htmlFor="netexec-device-pick" className="mb-1 block text-sm font-medium">
                Add from inventory
              </label>
              <select
                id="netexec-device-pick"
                value={devicePick}
                onChange={(e) => setDevicePick(e.target.value)}
                className={inputCls}
              >
                <option value="">— Pick a known computer —</option>
                {devices.map((d) => (
                  <option key={String(d.id)} value={d.ip}>
                    {d.hostname ? `${d.hostname} (${d.ip})` : d.ip}
                    {d.os_name ? ` — ${d.os_name}` : ''}
                  </option>
                ))}
              </select>
            </div>
            <Button
              type="button"
              variant="secondary"
              disabled={!devicePick}
              onClick={() => addTargets([devicePick])}
            >
              Add computer
            </Button>
          </div>
        )}
        <div className="mt-2">
          <TargetListInput
            slug="netexec"
            engineLabel="NetExec"
            mode="single"
            fieldAcceptsMany
            onAddToTarget={addTargets}
            canRun={canRun}
          />
        </div>
      </fieldset>

      {/* Step 2 — pick what to find out */}
      <fieldset>
        <legend className="text-sm font-semibold">2. Pick what you want to find out</legend>
        {tiers.length === 0 ? (
          <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
            Your role has no NetExec tier permission, so no checks can be run.
          </p>
        ) : (
          <>
            <div className="mt-3 flex flex-wrap gap-2" role="radiogroup" aria-label="Tier">
              {NETEXEC_TIERS.filter((t) => tiers.includes(t.tier)).map((t) => (
                <label
                  key={t.tier}
                  className={`cursor-pointer rounded-lg border px-3 py-2 text-sm ${
                    tier === t.tier
                      ? 'border-teal-600 bg-teal-600/10 text-teal-700 dark:text-teal-300'
                      : 'border-slate-300 text-slate-600 dark:border-slate-600 dark:text-slate-300'
                  }`}
                >
                  <input
                    type="radio"
                    name="netexec-tier"
                    value={t.tier}
                    checked={tier === t.tier}
                    onChange={() => pickTier(t.tier)}
                    className="mr-2"
                  />
                  <span className="font-medium">{t.label}</span>
                  <span className="block text-xs">{t.blurb}</span>
                </label>
              ))}
            </div>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              {presets.map((p) => {
                const blocked = presetBlockReason(p, state)
                const on = picked.includes(p.id)
                return (
                  <label
                    key={p.id}
                    className={`rounded-lg border px-3 py-2 text-sm ${
                      blocked && !on ? 'opacity-60' : 'cursor-pointer'
                    } ${
                      on
                        ? 'border-teal-600 bg-teal-600/10'
                        : 'border-slate-300 dark:border-slate-600'
                    }`}
                  >
                    <span className="flex items-start gap-2">
                      <input
                        type="checkbox"
                        checked={on}
                        disabled={Boolean(blocked) && !on}
                        onChange={(e) => togglePreset(p.id, e.target.checked)}
                        className="mt-1"
                      />
                      <span>
                        <span className="font-medium">{p.name}</span>{' '}
                        <Badge color={p.tier === 'full' ? 'red' : p.tier === 'prove' ? 'amber' : 'green'}>
                          {p.risk}
                        </Badge>
                        <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">
                          {p.what}
                        </span>
                        {p.needsLogin && (
                          <span className="mt-1 block text-xs font-medium">
                            {blocked ?? 'Needs a login — supplied once in step 3'}
                          </span>
                        )}
                        {p.id === 'P6' && blocked && (
                          <span className="mt-1 block text-xs font-medium">{blocked}</span>
                        )}
                      </span>
                    </span>
                  </label>
                )
              })}
            </div>
          </>
        )}
      </fieldset>

      {/* Step 3 — one login, supplied once */}
      <fieldset>
        <legend className="text-sm font-semibold">3. If a check needs a login, supply it once</legend>
        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
          A typed login is used for this run only — it is never stored, logged, shown back, or put
          in a report or export. Use a test account, not a real admin login.
        </p>
        <div className="mt-3 grid gap-4 sm:grid-cols-2">
          {credentials.length > 0 && (
            <div className="sm:col-span-2">
              <label htmlFor="netexec-credential-set" className="mb-1 block text-sm font-medium">
                Saved login (optional)
              </label>
              <select
                id="netexec-credential-set"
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
            <label htmlFor="netexec-username" className="mb-1 block text-sm font-medium">
              Username
            </label>
            <input
              id="netexec-username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={credentialSetId !== ''}
              autoComplete="off"
              placeholder="testuser"
              className={inputCls}
            />
          </div>
          <div>
            <label htmlFor="netexec-password" className="mb-1 block text-sm font-medium">
              Password
            </label>
            <input
              id="netexec-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={credentialSetId !== ''}
              autoComplete="new-password"
              className={inputCls}
            />
          </div>
          <div>
            <label htmlFor="netexec-domain" className="mb-1 block text-sm font-medium">
              Domain (optional)
            </label>
            <input
              id="netexec-domain"
              value={domain}
              onChange={(e) => setDomain(e.target.value)}
              disabled={localAuth}
              autoComplete="off"
              placeholder="Leave blank to use each computer’s own"
              className={inputCls}
            />
          </div>
          <div>
            <span className="mb-1 block text-sm font-medium">Account type</span>
            <label className="mr-4 text-sm">
              <input
                type="radio"
                name="netexec-account-type"
                checked={!localAuth}
                onChange={() => setLocalAuth(false)}
                className="mr-1"
              />
              Domain account
            </label>
            <label className="text-sm">
              <input
                type="radio"
                name="netexec-account-type"
                checked={localAuth}
                onChange={() => setLocalAuth(true)}
                className="mr-1"
              />
              Local account (on that computer)
            </label>
          </div>
        </div>

        {/* Spray inputs: Full tier only. */}
        {tier === 'full' && (
          <div className="mt-4 grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="netexec-user-list" className="mb-1 block text-sm font-medium">
                Accounts to check (one per line)
              </label>
              <textarea
                id="netexec-user-list"
                value={userListText}
                onChange={(e) => setUserListText(e.target.value)}
                rows={3}
                autoComplete="off"
                placeholder={'testuser\nanotheruser'}
                className={inputCls}
              />
            </div>
            <div>
              <label htmlFor="netexec-spray-passwords" className="mb-1 block text-sm font-medium">
                Weak password(s) to try (one per line)
              </label>
              <textarea
                id="netexec-spray-passwords"
                value={sprayText}
                onChange={(e) => setSprayText(e.target.value)}
                rows={3}
                autoComplete="off"
                placeholder="One common password per line — never stored"
                className={inputCls}
              />
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Tried slowly, with the safety limits in Advanced. Too many wrong guesses can lock
                an account.
              </p>
            </div>
          </div>
        )}
      </fieldset>

      {/* Confirmation gate for Prove / Full */}
      {wording && (
        <div className="rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
          <p className="font-medium">Before you run this</p>
          <p className="mt-1">{wording}</p>
          <label className="mt-3 flex items-start gap-2">
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              className="mt-1"
            />
            <span>I understand — these are my computers and my test accounts.</span>
          </label>
          <label htmlFor="netexec-confirm-target" className="mt-3 mb-1 block font-medium">
            Type one of the picked computers exactly, to confirm
          </label>
          <input
            id="netexec-confirm-target"
            value={confirmTarget}
            onChange={(e) => setConfirmTarget(e.target.value)}
            list="netexec-confirm-targets"
            autoComplete="off"
            placeholder={targets[0] ?? ''}
            className={inputCls}
          />
          <datalist id="netexec-confirm-targets">
            {targets.map((t) => (
              <option key={t} value={t} />
            ))}
          </datalist>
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
              MosNIC builds the exact command on the server from the checks you picked — the preview
              is read-only and the command itself is not editable here. Anything that dumps
              credentials, runs code, or forces a computer to give up a login is refused, in every
              tier.
            </p>
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="netexec-threads" className="mb-1 block text-sm font-medium">
                  Threads (optional)
                </label>
                <input
                  id="netexec-threads"
                  type="number"
                  min={1}
                  value={threads}
                  onChange={(e) => setThreads(e.target.value)}
                  placeholder="Tool default"
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="netexec-timeout" className="mb-1 block text-sm font-medium">
                  Timeout in seconds (optional, 0 = no limit)
                </label>
                <input
                  id="netexec-timeout"
                  type="number"
                  min={0}
                  value={timeoutSeconds}
                  onChange={(e) => setTimeoutSeconds(e.target.value)}
                  placeholder="Settings default"
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="netexec-gfail" className="mb-1 block text-sm font-medium">
                  Stop after failed logins (overall)
                </label>
                <input
                  id="netexec-gfail"
                  type="number"
                  min={0}
                  value={gfailLimit}
                  onChange={(e) => setGfailLimit(e.target.value)}
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="netexec-ufail" className="mb-1 block text-sm font-medium">
                  Stop after failed logins (per account)
                </label>
                <input
                  id="netexec-ufail"
                  type="number"
                  min={0}
                  value={ufailLimit}
                  onChange={(e) => setUfailLimit(e.target.value)}
                  className={inputCls}
                />
              </div>
              <div>
                <label htmlFor="netexec-fail" className="mb-1 block text-sm font-medium">
                  Stop after failed logins (whole run)
                </label>
                <input
                  id="netexec-fail"
                  type="number"
                  min={0}
                  value={failLimit}
                  onChange={(e) => setFailLimit(e.target.value)}
                  className={inputCls}
                />
              </div>
              <label className="flex items-start gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={continueOnSuccess}
                  onChange={(e) => setContinueOnSuccess(e.target.checked)}
                  className="mt-1"
                />
                <span>
                  Keep trying an account after a password works
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    Off by default — the first success stops further guesses for that account.
                  </span>
                </span>
              </label>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              The limits above are safety defaults, not caps — raising them raises the chance of
              locking an account.
            </p>
          </div>
        )}
      </div>

      <p className="text-sm text-slate-600 dark:text-slate-300">
        {targets.length === 0
          ? 'Pick a computer to see the estimate.'
          : `≈ ${attempts.toLocaleString('en-GB')} login attempt${attempts === 1 ? '' : 's'} across ${targets.length} computer${targets.length === 1 ? '' : 's'} at the safety limits above. A run also takes one of the shared scan slots while it runs.`}
      </p>

      {formError && <ErrorBox message={formError} />}
      <div className="flex flex-wrap items-center gap-2">
        <Button type="submit" variant="primary" disabled={!canRun || submitting || tiers.length === 0}>
          {submitting ? 'Starting…' : 'Run NetExec'}
        </Button>
        {!canRun && <PermissionNote permission="netexec.run" action="running NetExec" />}
      </div>
    </form>
  )
}

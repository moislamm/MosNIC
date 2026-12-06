import { useEffect, useState, type FormEvent } from 'react'
import { api, getErrorMessage } from '../api/client'
import { Badge, Button, Card, Field, inputCls, useToast } from '../components/ui'

/**
 * Two-factor authentication (TOTP) — shown on the Settings page.
 *
 * States (all driven by GET /auth/totp/status):
 *  - Not enabled: says so plainly, offers setup (QR code + manual key
 *    + verify field). Backup codes are shown ONCE after verify and
 *    never again — the backend only stores their SHA-256 hashes.
 *  - Enabled: shows the enabled date, backup codes remaining, and the
 *    disable flow (current password + a valid code).
 *  - Required: when the user's role is in the totp_required_roles
 *    setting, a banner says TOTP is required for the role.
 *
 * RADIUS users skip TOTP: a sign-in accepted by the RADIUS server
 * never asks for a code (the RADIUS server owns that second factor).
 * TOTP only applies to local database sign-ins.
 *
 * Recovery: if you lose your authenticator and have no backup codes
 * left, a superadmin resets your two-factor authentication from User
 * Management ("Reset 2FA") — you can then sign in with just your
 * password and set it up again.
 *
 * When `totpToken` is passed (the setup-required login flow: the
 * user's role requires TOTP but it is not enabled yet), setup and
 * verify run with that token instead of a JWT, and after a successful
 * verify the user is told to sign in again (password + code).
 */
interface TotpStatus {
  totp_enabled: boolean
  totp_enabled_at?: string | null
  backup_codes_remaining: number
  totp_required: boolean
}

interface TotpSetup {
  secret: string
  otpauth_uri: string
  qr_code: string
}

export default function TotpSection({
  totpToken,
  onDone,
  bare,
}: {
  totpToken?: string | null
  onDone?: () => void
  /** 1.25.0: render the setup flow without the outer card or title
   *  — the merged "Two-factor authentication" card on the Settings
   *  page supplies both. Defaults to the standalone card. */
  bare?: boolean
}) {
  const { push } = useToast()
  const [status, setStatus] = useState<TotpStatus | null>(null)
  const [loading, setLoading] = useState(!totpToken)
  const [setup, setSetup] = useState<TotpSetup | null>(null)
  const [verifyCode, setVerifyCode] = useState('')
  const [backupCodes, setBackupCodes] = useState<string[] | null>(null)
  const [savedCodes, setSavedCodes] = useState(false)
  const [disablePassword, setDisablePassword] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [showDisable, setShowDisable] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  function load() {
    if (totpToken) return
    setLoading(true)
    api
      .get<TotpStatus>('/auth/totp/status')
      .then(setStatus)
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }
  useEffect(load, [totpToken])

  async function startSetup() {
    setError('')
    setBusy(true)
    try {
      const body = totpToken ? { totp_token: totpToken } : {}
      const res = await api.post<TotpSetup>('/auth/totp/setup', body)
      setSetup(res)
      setVerifyCode('')
      setBackupCodes(null)
      setSavedCodes(false)
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  async function verifySetup(e: FormEvent) {
    e.preventDefault()
    if (!setup) return
    setError('')
    setBusy(true)
    try {
      const res = await api.post<{ totp_enabled: boolean; backup_codes: string[] }>(
        '/auth/totp/verify-setup',
        totpToken ? { code: verifyCode.trim(), totp_token: totpToken } : { code: verifyCode.trim() },
      )
      setBackupCodes(res.backup_codes)
      setSetup(null)
      push('success', 'Two-factor authentication enabled')
      if (!totpToken) load()
    } catch (err) {
      setVerifyCode('')
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  async function disable(e: FormEvent) {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      await api.post('/auth/totp/disable', {
        password: disablePassword,
        code: disableCode.trim(),
      })
      push('success', 'Two-factor authentication disabled')
      setShowDisable(false)
      setDisablePassword('')
      setDisableCode('')
      load()
    } catch (err) {
      setDisableCode('')
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  function finishBackupCodes() {
    setBackupCodes(null)
    setSavedCodes(false)
    if (totpToken) {
      onDone?.()
    } else {
      load()
    }
  }

  if (loading) {
    if (bare) {
      return <p className="text-sm text-slate-500 dark:text-slate-400">Loading…</p>
    }
    return (
      <Card className="p-6">
        <h2 className="mb-2 text-base font-semibold">Two-factor authentication</h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading…</p>
      </Card>
    )
  }

  const body = (
    <>
      <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
        Adds a 6-digit code from an authenticator app (Google Authenticator, Authy, 1Password…)
        to your sign-in. It applies to local sign-ins only — users signed in via RADIUS skip
        this step, because the RADIUS server owns their second factor.
      </p>

      {status?.totp_required && !status.totp_enabled && (
        <p className="mb-4 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200">
          Two-factor authentication is required for your role. Set it up below to finish signing in.
        </p>
      )}

      {error && (
        <p className="mb-4 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
          {error}
        </p>
      )}

      {backupCodes && (
        <div>
          <p className="mb-2 text-sm font-medium text-slate-700 dark:text-slate-200">
            {totpToken ? 'Two-factor authentication is set up.' : 'Two-factor authentication is enabled.'}{' '}
            Save these backup codes somewhere safe — each works once, and they are never shown again.
          </p>
          <ul className="mb-3 grid grid-cols-2 gap-2 font-mono text-sm">
            {backupCodes.map((c) => (
              <li key={c} className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 dark:border-slate-700 dark:bg-slate-800">{c}</li>
            ))}
          </ul>
          <label className="mb-3 flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={savedCodes} onChange={(e) => setSavedCodes(e.target.checked)} />
            I have saved my backup codes
          </label>
          <div>
            <Button onClick={finishBackupCodes} disabled={!savedCodes}>
              {totpToken ? 'Done — sign in again' : 'Done'}
            </Button>
          </div>
        </div>
      )}

      {!backupCodes && setup && (
        <form onSubmit={verifySetup}>
          <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
            Scan this QR code with your authenticator app, or enter the key manually.
          </p>
          <div className="mb-3 flex flex-wrap items-start gap-4">
            <img src={setup.qr_code} alt="QR code for your authenticator app" className="h-44 w-44 rounded-lg border border-slate-200 bg-white p-2 dark:border-slate-700" />
            <div className="min-w-48 flex-1">
              <Field label="Manual key" htmlFor="totp-secret">
                <input id="totp-secret" className={`${inputCls} font-mono`} value={setup.secret} readOnly onFocus={(e) => e.target.select()} />
              </Field>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Account: MosNIC. If your app asks, the code refreshes every 30 seconds.
              </p>
            </div>
          </div>
          <Field label="6-digit code from your authenticator app" htmlFor="totp-verify">
            <input
              id="totp-verify"
              className={`${inputCls} tracking-widest`}
              value={verifyCode}
              onChange={(e) => { setVerifyCode(e.target.value); setError('') }}
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              required
              autoFocus
            />
          </Field>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" disabled={busy}>{busy ? 'Verifying…' : 'Verify and enable'}</Button>
            <Button type="button" variant="secondary" onClick={() => setSetup(null)}>Cancel</Button>
          </div>
        </form>
      )}

      {!backupCodes && !setup && !totpToken && status && (
        <div>
          {status.totp_enabled ? (
            <div>
              <p className="mb-2 flex flex-wrap items-center gap-2 text-sm">
                <Badge color="green">Enabled</Badge>
                <span className="text-slate-500 dark:text-slate-400">
                  {status.totp_enabled_at
                    ? `Enabled ${new Date(status.totp_enabled_at).toLocaleString()}`
                    : 'Enabled'}
                  {' · '}
                  {status.backup_codes_remaining} backup {status.backup_codes_remaining === 1 ? 'code' : 'codes'} left
                </span>
              </p>
              <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                Lost your authenticator and out of backup codes? A superadmin can reset your
                two-factor authentication from User Management — you can then sign in with just
                your password and set it up again.
              </p>
              {!showDisable ? (
                <Button variant="danger" onClick={() => setShowDisable(true)}>Disable two-factor authentication</Button>
              ) : (
                <form onSubmit={disable} className="mt-2 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                  <Field label="Current password" htmlFor="totp-disable-pass">
                    <input id="totp-disable-pass" type="password" className={inputCls} value={disablePassword} onChange={(e) => setDisablePassword(e.target.value)} autoComplete="current-password" required />
                  </Field>
                  <Field label="Authenticator code (or a backup code)" htmlFor="totp-disable-code">
                    <input id="totp-disable-code" className={`${inputCls} tracking-widest`} value={disableCode} onChange={(e) => { setDisableCode(e.target.value); setError('') }} inputMode="numeric" autoComplete="one-time-code" placeholder="123456" required />
                  </Field>
                  <div className="flex flex-wrap gap-2">
                    <Button type="submit" variant="danger" disabled={busy}>{busy ? 'Disabling…' : 'Disable'}</Button>
                    <Button type="button" variant="secondary" onClick={() => setShowDisable(false)}>Cancel</Button>
                  </div>
                </form>
              )}
            </div>
          ) : (
            <div>
              <p className="mb-3 flex flex-wrap items-center gap-2 text-sm">
                <Badge color="slate">Not enabled</Badge>
                <span className="text-slate-500 dark:text-slate-400">
                  Two-factor authentication is not enabled for your account. Your sign-in is password-only.
                </span>
              </p>
              <Button onClick={startSetup} disabled={busy}>{busy ? 'Starting…' : 'Set up two-factor authentication'}</Button>
            </div>
          )}
        </div>
      )}

      {!backupCodes && !setup && totpToken && (
        <div>
          <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
            Two-factor authentication is required for your role. Set it up now to finish signing in.
          </p>
          <Button onClick={startSetup} disabled={busy}>{busy ? 'Starting…' : 'Set up two-factor authentication'}</Button>
        </div>
      )}
    </>
  )

  if (bare) return body
  return (
    <Card className="p-6">
      <h2 className="mb-2 text-base font-semibold">Two-factor authentication</h2>
      {body}
    </Card>
  )
}

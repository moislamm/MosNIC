import { useEffect, useState, type FormEvent } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { api, getErrorMessage } from '../api/client'
import { takeLoginNotice } from '../api/dashboard'
import { Button, Field, inputCls, useToast } from '../components/ui'
import TotpSection from '../components/TotpSection'

export default function Login() {
  const { login, completeTotpLogin, completeSsoLogin } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const { push } = useToast()
  // 1.13.0 (D6): after a username/password change the user lands here
  // with a notice ("Your username changed — sign in again with your
  // new one") instead of a bare 401 error. The notice is stored in
  // sessionStorage by the Profile page before logout, so it survives
  // the api client's 401 redirect (which uses window.location.href).
  const [notice, setNotice] = useState<string | null>(null)
  useEffect(() => {
    const fromState = (location.state as { notice?: string } | null)?.notice
    setNotice(fromState ?? takeLoginNotice())
  }, [location.state])
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [radiusEnabled, setRadiusEnabled] = useState(false)
  const [tacacsEnabled, setTacacsEnabled] = useState(false)
  const [ssoEnabled, setSsoEnabled] = useState(false)
  // TOTP second step: set once the password is accepted for a
  // TOTP-enabled user. totpToken is the short-lived single-use token
  // from /auth/login (5 minutes, 5 attempts); no JWT is stored yet.
  const [totpToken, setTotpToken] = useState<string | null>(null)
  const [totpSetupRequired, setTotpSetupRequired] = useState(false)
  const [code, setCode] = useState('')
  const [useBackupCode, setUseBackupCode] = useState(false)

  useEffect(() => {
    api
      .get<{ radius_enabled?: boolean; tacacs_enabled?: boolean; sso_enabled?: boolean }>('/auth/config')
      .then((cfg) => {
        setRadiusEnabled(cfg.radius_enabled === true)
        setTacacsEnabled(cfg.tacacs_enabled === true)
        setSsoEnabled(cfg.sso_enabled === true)
      })
      .catch(() => { setRadiusEnabled(false); setTacacsEnabled(false); setSsoEnabled(false) })
  }, [])

  // Entra SSO handoff: /login?sso_token=<single-use> from the
  // callback. Exchange it for the MosNIC JWT, then strip it from
  // the address bar (history replace) so it never lingers.
  useEffect(() => {
    const params = new URLSearchParams(location.search)
    const ssoToken = params.get('sso_token')
    if (!ssoToken) return
    window.history.replaceState(null, '', '/login')
    completeSsoLogin(ssoToken)
      .then(() => {
        push('success', 'Signed in successfully')
        navigate('/', { replace: true })
      })
      .catch((err) => setError(getErrorMessage(err)))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError('')
    setBusy(true)
    try {
      const res = await login(username.trim(), password)
      if (res.totpRequired && res.totpToken) {
        // Password correct — now the second factor. RADIUS logins
        // never reach this step (they skip TOTP server-side).
        setTotpToken(res.totpToken)
        setTotpSetupRequired(res.totpSetupRequired === true)
        setCode('')
        setUseBackupCode(false)
        return
      }
      push('success', 'Signed in successfully')
      navigate('/', { replace: true })
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  async function onTotpSubmit(e: FormEvent) {
    e.preventDefault()
    if (!totpToken) return
    setError('')
    setBusy(true)
    try {
      await completeTotpLogin(totpToken, code)
      push('success', 'Signed in successfully')
      navigate('/', { replace: true })
    } catch (err) {
      // Wrong/expired code: clear the code field so the user retypes
      // it, and show the error. The token survives 5 failed attempts.
      setCode('')
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  function backToPassword() {
    setTotpToken(null)
    setTotpSetupRequired(false)
    setCode('')
    setError('')
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-100 px-4 dark:bg-slate-950">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 shadow-lg dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-6 text-center">
          <img src="/mo-icon.png" alt="Mo" className="mx-auto mb-3 h-12 w-12 rounded-full object-cover ring-1 ring-slate-200 dark:ring-slate-700" />
          <h1 className="text-2xl font-bold">MosNIC</h1>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">Mo's Network Intelligence Centre</p>
          {radiusEnabled && (
            <p className="mx-auto mt-3 inline-block rounded-full border border-teal-300 bg-teal-50 px-3 py-1 text-xs font-medium text-teal-800 dark:border-teal-800 dark:bg-teal-950 dark:text-teal-200">
              RADIUS authentication enabled — sign in with your network credentials
            </p>
          )}
          {tacacsEnabled && (
            <p className="mx-auto mt-3 inline-block rounded-full border border-teal-300 bg-teal-50 px-3 py-1 text-xs font-medium text-teal-800 dark:border-teal-800 dark:bg-teal-950 dark:text-teal-200">
              TACACS+ authentication enabled — sign in with your network credentials
            </p>
          )}
        </div>
        {totpToken ? (
          totpSetupRequired ? (
            <TotpSection totpToken={totpToken} onDone={backToPassword} />
          ) : (
          <form onSubmit={onTotpSubmit}>
            <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
              Two-factor authentication is enabled for <span className="font-medium text-slate-700 dark:text-slate-200">{username.trim()}</span>.
              Enter the 6-digit code from your authenticator app.
            </p>
            <Field label={useBackupCode ? 'Backup code' : 'Authenticator code'} htmlFor="totp-code">
              <input
                id="totp-code"
                className={`${inputCls} tracking-widest`}
                value={code}
                onChange={(e) => { setCode(e.target.value); setError('') }}
                autoComplete="one-time-code"
                inputMode="numeric"
                placeholder={useBackupCode ? 'XXXX-XXXX' : '123456'}
                required
                autoFocus
              />
            </Field>
            {error && (
              <p className="mb-4 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
                {error}
              </p>
            )}
            <Button type="submit" className="w-full" disabled={busy}>
              {busy ? 'Verifying…' : 'Verify and sign in'}
            </Button>
            <p className="mt-3 text-center text-sm">
              {useBackupCode ? (
                <button type="button" className="font-medium text-teal-600 hover:underline" onClick={() => { setUseBackupCode(false); setCode(''); setError('') }}>
                  Use an authenticator code instead
                </button>
              ) : (
                <button type="button" className="font-medium text-teal-600 hover:underline" onClick={() => { setUseBackupCode(true); setCode(''); setError('') }}>
                  Use a backup code instead
                </button>
              )}
            </p>
            <p className="mt-2 text-center text-sm text-slate-500 dark:text-slate-400">
              Lost your authenticator and out of backup codes?{' '}
              <button type="button" className="font-medium text-teal-600 hover:underline" onClick={backToPassword}>
                Back to sign-in
              </button>{' '}
              and ask a superadmin to reset your two-factor authentication.
            </p>
          </form>
          )
        ) : (
        <form onSubmit={onSubmit}>
          {notice && (
            <p className="mb-4 rounded-lg border border-teal-300 bg-teal-50 px-3 py-2 text-sm text-teal-800 dark:border-teal-800 dark:bg-teal-950 dark:text-teal-200" role="status">
              {notice}
            </p>
          )}
          <Field label="Username" htmlFor="username">
            <input id="username" className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required autoFocus />
          </Field>
          <Field label="Password" htmlFor="password">
            <input id="password" type="password" className={inputCls} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
          </Field>
          {error && (
            <p className="mb-4 rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-800 dark:border-red-800 dark:bg-red-950 dark:text-red-200" role="alert">
              {error}
            </p>
          )}
          <Button type="submit" className="w-full" disabled={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
          </Button>
          {ssoEnabled && (
            <>
              <div className="my-4 flex items-center gap-3 text-xs text-slate-400">
                <span className="h-px flex-1 bg-slate-200 dark:bg-slate-700" />or
                <span className="h-px flex-1 bg-slate-200 dark:bg-slate-700" />
              </div>
              <Button type="button" variant="secondary" className="w-full"
                onClick={() => { window.location.href = '/api/v1/auth/entra/login' }}>
                Sign in with Microsoft
              </Button>
              <p className="mt-2 text-center text-xs text-slate-500 dark:text-slate-400">
                Signing out of MosNIC does not sign you out of Microsoft.
              </p>
            </>
          )}
        </form>
        )}
        <p className="mt-4 text-center text-sm text-slate-500 dark:text-slate-400">
          First time here? <Link className="font-medium text-teal-600 hover:underline" to="/setup">Run first-time setup</Link>
        </p>
      </div>
    </div>
  )
}

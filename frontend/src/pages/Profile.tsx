import { useEffect, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, getErrorMessage } from '../api/client'
import { bustAvatarCache, fetchMyAvatarUrl, profileIsRadius, setLoginNotice, type MyProfile } from '../api/dashboard'
import { Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, inputCls, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { useAuth } from '../context/AuthContext'

/**
 * Profile page (brief §5): /profile, guarded by dashboard.view.
 * Sections: Profile (display name, username, email), Photo (avatar
 * upload PNG/JPG 1 MB + Remove), Role (display-only), Password
 * (form around the existing POST /auth/change-password).
 *
 * Username change: the response's username_changed flag logs the user
 * out and redirects to login with the notice (D6 — the JWT subject IS
 * the username, so old tokens 401 after a rename). A 401 anywhere
 * after that becomes the same login redirect with the notice, via the
 * stored session notice the Login page reads.
 */

const MAX_AVATAR_BYTES = 1_000_000

export default function Profile() {
  const { push } = useToast()
  const { user, roleName, refreshMe, logout } = useAuth()
  const navigate = useNavigate()
  const [profile, setProfile] = useState<MyProfile | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [avatarUrl, setAvatarUrl] = useState<string | null>(null)

  // Profile form
  const [displayName, setDisplayName] = useState('')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [currentPassword, setCurrentPassword] = useState('')
  const [savingProfile, setSavingProfile] = useState(false)
  const [profileMsg, setProfileMsg] = useState('')

  // Photo
  const [avatarBusy, setAvatarBusy] = useState(false)
  const [avatarMsg, setAvatarMsg] = useState('')

  // Password
  const [pwCurrent, setPwCurrent] = useState('')
  const [pwNew, setPwNew] = useState('')
  const [pwConfirm, setPwConfirm] = useState('')
  const [savingPw, setSavingPw] = useState(false)
  const [pwMsg, setPwMsg] = useState('')

  useEffect(() => {
    api
      .get<MyProfile>('/my-profile')
      .then((p) => {
        setProfile(p)
        setDisplayName(p.display_name ?? '')
        setUsername(p.username ?? user?.username ?? '')
        setEmail(p.email ?? user?.email ?? '')
      })
      .catch((e) => {
        // Pre-1.13.0 backend: fall back to /auth/me values.
        if (user) {
          setProfile({ username: user.username, email: user.email ?? null, display_name: user.display_name ?? null, role: roleName })
          setUsername(user.username)
          setEmail(user.email ?? '')
          setDisplayName(user.display_name ?? '')
        } else {
          setError(getErrorMessage(e))
        }
      })
      .finally(() => setLoading(false))
    fetchMyAvatarUrl().then(setAvatarUrl).catch(() => undefined)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const isRadius = profileIsRadius(profile)
  const usernameChanged = username.trim() !== (profile?.username ?? '')

  async function saveProfile(e: FormEvent) {
    e.preventDefault()
    setProfileMsg('')
    const nextUsername = username.trim()
    if (nextUsername.length < 3 || nextUsername.length > 100) {
      setProfileMsg('Username must be 3–100 characters.')
      return
    }
    if (usernameChanged && !currentPassword) {
      setProfileMsg('Changing your username needs your current password — enter it below.')
      return
    }
    if (email.trim() && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setProfileMsg('That email address does not look valid.')
      return
    }
    setSavingProfile(true)
    try {
      const body: Record<string, unknown> = {
        display_name: displayName.trim() || null,
        username: nextUsername,
        email: email.trim(),
      }
      if (usernameChanged) body.current_password = currentPassword
      const res = await api.put<MyProfile & { username_changed?: boolean }>('/my-profile', body)
      if (res.username_changed === true) {
        // D6: the rename kills every existing token by construction.
        setLoginNotice('Your username changed — sign in again with your new one')
        logout()
        navigate('/login')
        return
      }
      setProfile(res)
      setCurrentPassword('')
      setProfileMsg('Profile saved.')
      push('success', 'Profile saved')
      await refreshMe()
    } catch (err) {
      const msg = getErrorMessage(err)
      setProfileMsg(msg)
      push('error', msg)
    } finally {
      setSavingProfile(false)
    }
  }

  async function uploadAvatar(file: File | undefined) {
    if (!file) return
    setAvatarMsg('')
    if (!['image/png', 'image/jpeg'].includes(file.type) && !/\.png$/i.test(file.name) && !/\.jpe?g$/i.test(file.name)) {
      setAvatarMsg('The photo must be a PNG or JPG file.')
      return
    }
    if (file.size > MAX_AVATAR_BYTES) {
      setAvatarMsg('The photo must be 1 MB or smaller.')
      return
    }
    setAvatarBusy(true)
    try {
      const form = new FormData()
      form.append('file', file)
      const apiBase = import.meta.env.VITE_API_URL ? `${import.meta.env.VITE_API_URL}/api/v1` : '/api/v1'
      const res = await fetch(`${apiBase}/my-profile/avatar`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${localStorage.getItem('mosnic_token') ?? ''}` },
        body: form,
      })
      if (!res.ok) {
        const text = await res.text()
        let message = `Upload failed (${res.status})`
        try {
          const parsed = JSON.parse(text) as { detail?: unknown }
          if (typeof parsed.detail === 'string' && parsed.detail) message = parsed.detail
        } catch {
          if (text) message = text
        }
        throw new Error(message)
      }
      bustAvatarCache()
      const url = await fetchMyAvatarUrl()
      setAvatarUrl(url)
      setAvatarMsg('Photo updated.')
      push('success', 'Photo updated')
      await refreshMe()
    } catch (err) {
      setAvatarMsg(getErrorMessage(err))
    } finally {
      setAvatarBusy(false)
    }
  }

  async function removeAvatar() {
    setAvatarBusy(true)
    try {
      await api.del('/my-profile/avatar')
      bustAvatarCache()
      setAvatarUrl(null)
      setAvatarMsg('Photo removed.')
      await refreshMe()
    } catch (err) {
      setAvatarMsg(getErrorMessage(err))
    } finally {
      setAvatarBusy(false)
    }
  }

  async function changePassword(e: FormEvent) {
    e.preventDefault()
    setPwMsg('')
    if (pwNew.length < 8 || pwNew.length > 128) {
      setPwMsg('The new password must be 8–128 characters.')
      return
    }
    if (pwNew !== pwConfirm) {
      setPwMsg('The new passwords do not match.')
      return
    }
    setSavingPw(true)
    try {
      await api.post('/auth/change-password', { current_password: pwCurrent, new_password: pwNew })
      setLoginNotice('Password changed — sign in again with your new password')
      logout()
      navigate('/login')
    } catch (err) {
      const msg = getErrorMessage(err)
      setPwMsg(msg)
      push('error', msg)
    } finally {
      setSavingPw(false)
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Profile" sub="Your name, photo and password"
          actions={<HelpGuideLink guideId="profile" />}
        />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error && !profile) return <ErrorBox message={error} onRetry={() => window.location.reload()} />

  const roleLabel = typeof profile?.role === 'object' && profile.role ? profile.role.name ?? roleName : profile?.role ?? roleName

  return (
    <div>
      <PageHeader title="Profile" sub="Your name, photo, role and password — these are yours only."
        actions={<HelpGuideLink guideId="profile" />}
      />

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Profile */}
        <Card className="p-5">
          <CardHeader title="Profile" sub="Display name is shown in the header when set. Your username is how you sign in." />
          <form onSubmit={saveProfile} className="space-y-4 p-5">
            <Field label="Display name" htmlFor="pf-display" hint="Optional, up to 100 characters. Shown in the header instead of your username when set.">
              <input id="pf-display" className={inputCls} value={displayName} maxLength={100} onChange={(e) => setDisplayName(e.target.value)} placeholder={user?.username ?? ''} />
            </Field>
            <Field label="Username" htmlFor="pf-username" hint="3–100 characters. Must be unique — changing it signs you out on all devices, and you sign in again with the new one.">
              <input
                id="pf-username"
                className={inputCls}
                value={username}
                maxLength={100}
                disabled={isRadius}
                onChange={(e) => setUsername(e.target.value)}
              />
            </Field>
            {isRadius && (
              <p className="text-sm text-amber-700 dark:text-amber-300">
                Your account is provided by RADIUS — changing the username here will be overwritten at your next sign-in.
              </p>
            )}
            <Field label="Email" htmlFor="pf-email" hint="Must be unique. Changing your email does not need your password — the email is not your sign-in identity.">
              <input id="pf-email" type="email" className={inputCls} value={email} onChange={(e) => setEmail(e.target.value)} />
            </Field>
            {usernameChanged && (
              <Field label="Current password" htmlFor="pf-current-password" hint="Required to change your username — it proves the request is really from you.">
                <input id="pf-current-password" type="password" className={inputCls} value={currentPassword} onChange={(e) => setCurrentPassword(e.target.value)} autoComplete="current-password" />
              </Field>
            )}
            {profileMsg && <p className="text-sm text-slate-600 dark:text-slate-300">{profileMsg}</p>}
            <Button type="submit" disabled={savingProfile}>
              {savingProfile ? 'Saving…' : 'Save profile'}
            </Button>
          </form>
        </Card>

        {/* Photo */}
        <Card className="p-5">
          <CardHeader title="Photo" sub="Square photos look best. PNG or JPG, 1 MB or smaller." />
          <div className="space-y-4 p-5">
            <div className="flex items-center gap-4">
              {avatarUrl ? (
                <img src={avatarUrl} alt="Your profile photo" className="h-20 w-20 rounded-full object-cover ring-1 ring-slate-200 dark:ring-slate-700" />
              ) : (
                <span className="flex h-20 w-20 items-center justify-center rounded-full bg-teal-600 text-2xl font-bold text-white">
                  {(profile?.username || 'U').slice(0, 1).toUpperCase()}
                </span>
              )}
              <div>
                <p className="text-sm font-medium">{profile?.display_name || profile?.username || 'You'}</p>
                <p className="text-xs text-slate-500 dark:text-slate-400">{avatarUrl ? 'Your photo is shown in the header.' : 'No photo yet — your initials are shown instead.'}</p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <label className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-lg bg-teal-600 px-4 py-2 text-sm font-medium text-white hover:bg-teal-700">
                Upload photo
                <input
                  type="file"
                  accept="image/png,image/jpeg,.png,.jpg,.jpeg"
                  className="hidden"
                  onChange={(e) => void uploadAvatar(e.target.files?.[0])}
                />
              </label>
              {avatarUrl && (
                <Button variant="secondary" disabled={avatarBusy} onClick={() => void removeAvatar()}>
                  Remove photo
                </Button>
              )}
            </div>
            {avatarBusy && <p className="text-sm text-slate-500">Working…</p>}
            {avatarMsg && <p className="text-sm text-slate-600 dark:text-slate-300">{avatarMsg}</p>}
          </div>
        </Card>

        {/* Role */}
        <Card className="p-5">
          <CardHeader title="Role" sub="What you are allowed to do in MosNIC." />
          <div className="space-y-2 p-5">
            <p className="text-sm">
              <span className="font-medium capitalize">{roleLabel || 'user'}</span>
              {typeof profile?.role === 'object' && profile.role?.description && (
                <span className="block text-slate-500 dark:text-slate-400">{profile.role.description}</span>
              )}
            </p>
            <p className="text-sm text-slate-500 dark:text-slate-400">Roles are assigned by an admin — ask one to change yours.</p>
            <p className="text-sm">
              Two-factor authentication is managed in{' '}
              <Link to="/my-settings" className="font-medium text-teal-600 hover:underline">
                My settings
              </Link>
              {profile?.totp_enabled !== undefined && (profile.totp_enabled ? ' (currently on).' : ' (currently off).')}
            </p>
          </div>
        </Card>

        {/* Password */}
        <Card className="p-5">
          <CardHeader title="Password" sub="Changing your password signs you out — sign in again with the new one." />
          <form onSubmit={changePassword} className="space-y-4 p-5">
            <Field label="Current password" htmlFor="pf-pw-current">
              <input id="pf-pw-current" type="password" className={inputCls} value={pwCurrent} onChange={(e) => setPwCurrent(e.target.value)} autoComplete="current-password" required />
            </Field>
            <Field label="New password" htmlFor="pf-pw-new" hint="8–128 characters.">
              <input id="pf-pw-new" type="password" className={inputCls} value={pwNew} onChange={(e) => setPwNew(e.target.value)} autoComplete="new-password" required />
            </Field>
            <Field label="Confirm new password" htmlFor="pf-pw-confirm">
              <input id="pf-pw-confirm" type="password" className={inputCls} value={pwConfirm} onChange={(e) => setPwConfirm(e.target.value)} autoComplete="new-password" required />
            </Field>
            {pwMsg && <p className="text-sm text-slate-600 dark:text-slate-300">{pwMsg}</p>}
            <Button type="submit" disabled={savingPw}>
              {savingPw ? 'Changing…' : 'Change password'}
            </Button>
          </form>
        </Card>
      </div>

      {profile === null && (
        <div className="mt-4">
          <EmptyState title="Profile details unavailable" sub="The profile service has not been deployed yet — your account details from sign-in are shown above instead." />
        </div>
      )}
    </div>
  )
}

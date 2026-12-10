import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { api, ApiError, setToken as storeToken, getToken } from '../api/client'
import type { Role } from '../api/types'
import { displayRoleName, permissionsForRoleName } from '../api/permissions'
import { applyIconSet, applyTheme, normaliseIconSet, normaliseTheme } from '../theme'

/**
 * /auth/me shape (RBAC contract): the logged-in user including
 * `role: {id, name, description, is_builtin}` and `permissions: string[]`.
 * Older backends return `role` as a plain string and no permissions list;
 * those are normalised here so the UI keeps working either way.
 */
export interface Me {
  username: string
  email?: string | null
  /** Display name (1.13.0, GET /my-profile): shown in the header in
   *  place of the username when set. Merged into /auth/me here when
   *  the backend provides it (see refreshMe). */
  display_name?: string | null
  /** Avatar URL from GET /my-profile (a path such as
   *  /api/v1/my-profile/avatar?v=...); the image itself is fetched
   *  with auth as a blob URL — see api/dashboard fetchMyAvatarUrl. */
  avatar_url?: string | null
  role: string | Role | null
  role_id?: string | number | null
  permissions?: string[]
}

interface AuthState {
  token: string | null
  user: Me | null
  isAuthenticated: boolean
  /** True while /auth/me has not resolved yet (or the user is logged out).
   *  Route guards wait for this before deciding access, so a slow /me
   *  never flashes a "no access" panel. */
  meLoaded: boolean
  /** True when /auth/me failed transiently (502/network while the
   *  backend restarts). Guards show loading/retry, never denied. */
  meError: boolean
  /** The user's role object (null when /me has not loaded or the backend
   *  only sent a role name). */
  role: Role | null
  /** Display name of the role (legacy names mapped: admin -> superadmin,
   *  network_admin -> senior, readonly -> junior). */
  roleName: string
  /** Permission keys from /auth/me — the single source of truth for
   *  gating. Falls back to the role's default set when the backend
   *  returns no permissions list (old backend). */
  permissions: string[]
  hasPermission: (key: string) => boolean
  /** Back-compat: true for superadmin (and the legacy 'admin' name).
   *  New code should use hasPermission() instead. */
  isAdmin: boolean
  login: (username: string, password: string) => Promise<LoginResult>
  /** Second login step: exchange a totp_token + 6-digit code (or a
   *  backup code) for a JWT. Used by the Login page after login()
   *  reports totpRequired. */
  completeTotpLogin: (totpToken: string, code: string) => Promise<void>
  /** Entra SSO: exchange the single-use handoff token for a JWT. */
  completeSsoLogin: (ssoToken: string) => Promise<void>
  logout: () => void
  refreshMe: () => Promise<void>
}

/** What login() returns. A plain login resolves with
 *  {totpRequired: false} and stores the JWT. A TOTP user resolves
 *  with {totpRequired: true, totpToken} and NO stored token — the
 *  caller must show the code step and call completeTotpLogin().
 *  totpSetupRequired means the user's role requires TOTP but it is
 *  not enabled yet: the token authorises setup instead of login. */
export interface LoginResult {
  totpRequired: boolean
  totpSetupRequired?: boolean
  totpToken?: string
}

const AuthContext = createContext<AuthState | null>(null)

function roleNameOf(me: Me | null): string {
  if (!me) return ''
  if (me.role && typeof me.role === 'object') return me.role.name || ''
  if (typeof me.role === 'string') return displayRoleName(me.role)
  return ''
}

function permissionsOf(me: Me | null): string[] {
  if (!me) return []
  if (Array.isArray(me.permissions) && me.permissions.length > 0) return me.permissions
  if (me.role && typeof me.role === 'object' && Array.isArray(me.role.permissions) && me.role.permissions.length > 0) {
    return me.role.permissions
  }
  const name = typeof me.role === 'string' ? me.role : me.role?.name
  return permissionsForRoleName(name)
}

function roleObjectOf(me: Me | null): Role | null {
  if (!me || !me.role || typeof me.role !== 'object') return null
  const r = me.role
  return {
    id: r.id,
    name: r.name,
    description: r.description ?? null,
    is_builtin: r.is_builtin ?? false,
    permissions: Array.isArray(r.permissions) ? r.permissions : [],
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [token, setTokenState] = useState<string | null>(() => getToken())
  const [user, setUser] = useState<Me | null>(null)
  const [meLoaded, setMeLoaded] = useState(false)
  const [meError, setMeError] = useState(false)

  const refreshMe = useCallback(async () => {
    if (!getToken()) {
      setUser(null)
      setMeError(false)
      setMeLoaded(true)
      return
    }
    // 1.35.1: a 502/network failure while the backend restarts is
    // NOT a permission decision. Retry with backoff; only a real
    // 401/403 clears the user. The old catch-all set user=null and
    // meLoaded=true, so every guard flashed "You don't have access"
    // (e.g. system.view on /health) after a backend restart.
    const delays = [1000, 2000, 4000, 8000, 15000]
    for (let attempt = 0; ; attempt++) {
    try {
      // 1.35.3: bootstrap in parallel — /auth/me, /my-profile and
      // /my-settings are independent; only /auth/me decides the
      // retry/401 path below, the other two stay best-effort.
      // (/my-settings is TTL-cached/deduped in the API client, so
      // Layout/Dashboard asking again in the same tick is free.)
      const [meRes, profileRes, settingsRes] = await Promise.allSettled([
        api.get<Me>('/auth/me'),
        api.get<{ display_name?: string | null; avatar_url?: string | null }>('/my-profile'),
        api.get<Record<string, string>>('/my-settings'),
      ])
      if (meRes.status === 'rejected') throw meRes.reason
      const me = meRes.value
      // 1.13.0: /auth/me may not carry display_name / avatar_url yet —
      // merge them from GET /my-profile when the backend provides them.
      // A 404 here (pre-1.13.0 backend) is fine: /auth/me stands alone.
      if (profileRes.status === 'fulfilled') {
        const profile = profileRes.value
        if (profile.display_name !== undefined) me.display_name = profile.display_name
        if (profile.avatar_url !== undefined) me.avatar_url = profile.avatar_url
      }
      // 1.35.2: server per-user appearance is authoritative on
      // login/session restore, applied before guards/pages settle.
      if (settingsRes.status === 'fulfilled') {
        const settings = settingsRes.value
        if (settings.theme) applyTheme(normaliseTheme(settings.theme))
        if (settings.topology_icon_set) applyIconSet(normaliseIconSet(settings.topology_icon_set))
      }
      setUser(me)
      setMeError(false)
      setMeLoaded(true)
      return
    } catch (e) {
      const status = e instanceof ApiError ? e.status : 0
      if (status === 401 || status === 403) {
        setUser(null)
        setMeError(false)
        setMeLoaded(true)
        return
      }
      if (attempt < delays.length && getToken()) {
        await new Promise((r) => setTimeout(r, delays[attempt]))
        continue
      }
      // Still unreachable: keep any known user/permissions, stay in
      // the loading state and let guards offer a retry.
      setMeError(true)
      setMeLoaded(false)
      return
    }
    }
  }, [])

  useEffect(() => {
    if (token) {
      setMeLoaded(false)
      refreshMe()
    } else {
      setUser(null)
      setMeError(false)
      setMeLoaded(true)
    }
  }, [token, refreshMe])

  async function login(username: string, password: string): Promise<LoginResult> {
    const form = new URLSearchParams()
    form.append('username', username)
    form.append('password', password)
    const res = await api.postForm<{
      access_token?: string
      totp_required?: boolean
      totp_setup_required?: boolean
      totp_token?: string
    }>('/auth/login', form)
    if (res.totp_required) {
      // Password was correct, but the second factor is still needed
      // (or, when totp_setup_required, TOTP setup is). No JWT stored.
      return {
        totpRequired: true,
        totpSetupRequired: res.totp_setup_required === true,
        totpToken: res.totp_token,
      }
    }
    if (!res.access_token) throw new Error('Sign-in failed: no token returned')
    storeToken(res.access_token)
    setTokenState(res.access_token)
    return { totpRequired: false }
  }

  async function completeTotpLogin(totpToken: string, code: string) {
    const res = await api.post<{ access_token: string }>('/auth/login/totp', {
      totp_token: totpToken,
      code: code.trim(),
    })
    storeToken(res.access_token)
    setTokenState(res.access_token)
  }

  async function completeSsoLogin(ssoToken: string) {
    const res = await api.post<{ access_token: string }>('/auth/sso/complete', {
      sso_token: ssoToken,
    })
    storeToken(res.access_token)
    setTokenState(res.access_token)
  }

  function logout() {
    storeToken(null)
    setTokenState(null)
    setUser(null)
    setMeError(false)
    setMeLoaded(true)
  }

  const role = useMemo(() => roleObjectOf(user), [user])
  const roleName = useMemo(() => roleNameOf(user), [user])
  const permissions = useMemo(() => permissionsOf(user), [user])
  const hasPermission = useCallback((key: string) => permissions.includes(key), [permissions])

  return (
    <AuthContext.Provider
      value={{
        token,
        user,
        isAuthenticated: !!token,
        meLoaded,
        meError,
        role,
        roleName,
        permissions,
        hasPermission,
        isAdmin: roleName === 'superadmin',
        login,
        completeTotpLogin,
        completeSsoLogin,
        logout,
        refreshMe,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}

/** Permissions anywhere in the app: `const { hasPermission } = usePermissions()`. */
export function usePermissions(): Pick<AuthState, 'permissions' | 'hasPermission' | 'role' | 'roleName' | 'meLoaded' | 'meError'> {
  const { permissions, hasPermission, role, roleName, meLoaded, meError } = useAuth()
  return { permissions, hasPermission, role, roleName, meLoaded, meError }
}

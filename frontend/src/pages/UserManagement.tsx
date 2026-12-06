import { useEffect, useState } from 'react'
import { api, asArray, getErrorMessage } from '../api/client'
import type { AppUser, Role } from '../api/types'
import { displayRoleName } from '../api/permissions'
import { Badge, Button, Card, ConfirmDialog, EmptyState, ErrorBox, Field, Modal, Skeleton, inputCls, useToast } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { useAuth } from '../context/AuthContext'

/** A user's role name, however the backend sent it: the role object,
 *  a role_id matched against the roles list, or a plain role string
 *  (legacy names mapped for display). */
function userRoleName(u: AppUser, roles: Role[]): string {
  if (u.role_obj?.name) return u.role_obj.name
  if (u.role_id !== undefined && u.role_id !== null) {
    const r = roles.find((x) => String(x.id) === String(u.role_id))
    if (r) return r.name
  }
  return displayRoleName(typeof u.role === 'string' ? u.role : '')
}

function userRoleId(u: AppUser, roles: Role[]): string {
  if (u.role_obj?.id !== undefined && u.role_obj?.id !== null) return String(u.role_obj.id)
  if (u.role_id !== undefined && u.role_id !== null) return String(u.role_id)
  const byName = roles.find((r) => r.name === displayRoleName(typeof u.role === 'string' ? u.role : ''))
  return byName ? String(byName.id) : ''
}

export default function UserManagement() {
  const { hasPermission, isAdmin } = useAuth()
  const canManage = hasPermission('users.manage')
  const [users, setUsers] = useState<AppUser[]>([])
  const [roles, setRoles] = useState<Role[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<AppUser | null>(null)
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [roleId, setRoleId] = useState('')
  const [deleting, setDeleting] = useState<AppUser | null>(null)
  // Superadmin-only TOTP reset target (POST /auth/totp/reset/{id}).
  const [resetting2fa, setResetting2fa] = useState<AppUser | null>(null)
  const { push } = useToast()

  function load() {
    setLoading(true)
    api
      .get('/users')
      .then((d) => setUsers(asArray<AppUser>(d)))
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    api
      .get('/roles')
      .then((d) => setRoles(asArray<Role>(d)))
      .catch(() => setRoles([]))
  }
  useEffect(load, [])

  function defaultRoleId(): string {
    const junior = roles.find((r) => r.name === 'junior')
    if (junior) return String(junior.id)
    return roles.length ? String(roles[0].id) : ''
  }

  function openNew() {
    setEditing(null)
    setUsername('')
    setEmail('')
    setPassword('')
    setRoleId(defaultRoleId())
    setModalOpen(true)
  }
  function openEdit(u: AppUser) {
    setEditing(u)
    setUsername(u.username)
    setEmail(u.email || '')
    setPassword('')
    setRoleId(userRoleId(u, roles))
    setModalOpen(true)
  }

  async function save() {
    const body: Record<string, unknown> = { username, email }
    if (roleId) body.role_id = roleId
    if (password) body.password = password
    try {
      if (editing) await api.put(`/users/${editing.id}`, body)
      else await api.post('/users', { ...body, password })
      push('success', editing ? 'User updated' : 'User created')
      setModalOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function remove() {
    if (!deleting) return
    try {
      await api.del(`/users/${deleting.id}`)
      push('success', 'User deleted')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  /** Superadmin recovery: clears the user's TOTP (secret + backup
   *  codes + enabled flag) so they can sign in with just their
   *  password and set it up again. Audit-logged server-side. This is
   *  the route when a user loses their authenticator and has no
   *  backup codes left. */
  async function reset2fa() {
    if (!resetting2fa) return
    try {
      await api.post(`/auth/totp/reset/${resetting2fa.id}`)
      push('success', `Two-factor authentication reset for ${resetting2fa.username}`)
      setResetting2fa(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  return (
    <div>
      <PageHeader
        title="User Management"
        sub="Accounts and roles"
        actions={<><HelpGuideLink guideId="user-management" />{canManage ? <Button onClick={openNew}>New user</Button> : undefined}</>}
      />
      {!canManage && (
        <p className="mb-4 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300">
          You can see the user list, but your role doesn&apos;t include managing users — it needs the &ldquo;Manage users&rdquo; permission (<span className="font-mono text-xs">users.manage</span>). Ask a superadmin to create users or change roles.
        </p>
      )}
      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : users.length === 0 ? (
        <Card>
          <EmptyState
            title="No users found"
            sub="Create the first additional user."
            action={canManage ? <Button onClick={openNew}>New user</Button> : undefined}
          />
        </Card>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  <th className="px-4 py-3">Username</th>
                  <th className="px-4 py-3">Email</th>
                  <th className="px-4 py-3">Role</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">2FA</th>
                  <th className="px-4 py-3">Created</th>
                  <th className="px-4 py-3">Last login</th>
                  {canManage && <th className="px-4 py-3">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const rn = userRoleName(u, roles)
                  return (
                    <tr key={String(u.id)} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                      <td className="px-4 py-3 font-medium">{u.username}</td>
                      <td className="px-4 py-3">{u.email || '—'}</td>
                      <td className="px-4 py-3 capitalize">
                        <Badge color={rn === 'superadmin' ? 'purple' : rn === 'manager' ? 'blue' : rn === 'senior' ? 'teal' : 'slate'}>{rn}</Badge>
                      </td>
                      <td className="px-4 py-3">{u.is_active === false ? <Badge color="slate">Inactive</Badge> : <Badge color="green">Active</Badge>}</td>
                      <td className="px-4 py-3">{u.totp_enabled ? <Badge color="green">On</Badge> : <Badge color="slate">Off</Badge>}</td>
                      <td className="px-4 py-3 text-xs text-slate-500">{u.created_at ? new Date(u.created_at).toLocaleDateString() : '—'}</td>
                      <td className="px-4 py-3 text-xs text-slate-500">{u.last_login_at ? new Date(u.last_login_at).toLocaleDateString() : 'Never'}</td>
                      {canManage && (
                        <td className="px-4 py-3">
                          <div className="flex gap-1">
                            <Button variant="secondary" onClick={() => openEdit(u)}>Edit</Button>
                            {isAdmin && u.totp_enabled && (
                              <Button variant="secondary" onClick={() => setResetting2fa(u)}>Reset 2FA</Button>
                            )}
                            <Button variant="danger" onClick={() => setDeleting(u)}>Delete</Button>
                          </div>
                        </td>
                      )}
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title={editing ? 'Edit user' : 'New user'}>
        <Field label="Username" htmlFor="usr-name">
          <input id="usr-name" className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} required />
        </Field>
        <Field label="Email" htmlFor="usr-email">
          <input id="usr-email" type="email" className={inputCls} value={email} onChange={(e) => setEmail(e.target.value)} />
        </Field>
        <Field label={editing ? 'New password (leave blank to keep)' : 'Password'} htmlFor="usr-pass">
          <input id="usr-pass" type="password" className={inputCls} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required={!editing} />
        </Field>
        <Field label="Role" htmlFor="usr-role" hint="The role decides what this user can do. Change roles on the Roles page.">
          {roles.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">Roles couldn&apos;t be loaded — the user will keep their current role.</p>
          ) : (
            <select id="usr-role" className={inputCls} value={roleId} onChange={(e) => setRoleId(e.target.value)}>
              {roles.map((r) => (
                <option key={String(r.id)} value={String(r.id)}>
                  {r.name}
                  {r.description ? ` — ${r.description}` : ''}
                  {r.is_builtin ? ' (built-in)' : ''}
                </option>
              ))}
            </select>
          )}
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={() => setModalOpen(false)}>Cancel</Button>
          <Button onClick={save} disabled={!username || (!editing && !password)}>Save</Button>
        </div>
      </Modal>

      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={remove}
        title="Delete user"
        message={`Delete user “${deleting?.username}”? This cannot be undone.`}
      />
      <ConfirmDialog
        open={!!resetting2fa}
        onClose={() => setResetting2fa(null)}
        onConfirm={reset2fa}
        title="Reset two-factor authentication"
        confirmLabel="Reset 2FA"
        message={`Reset two-factor authentication for “${resetting2fa?.username}”? Their authenticator secret and backup codes are cleared, so they can sign in with just their password and set it up again. This is audit-logged.`}
      />
    </div>
  )
}

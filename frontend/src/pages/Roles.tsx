import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, asArray, getErrorMessage } from '../api/client'
import type { PermissionCatalogueGroup, Role } from '../api/types'
import {
  BASE_ROLES,
  FALLBACK_CATALOGUE,
  PERMISSION_GROUP_ORDER,
  ROLE_SUMMARIES,
  permissionDescription,
  permissionLabel,
} from '../api/permissions'
import { Badge, Button, Card, CollapseToggle, ConfirmDialog, EmptyState, ErrorBox, Field, Modal, Skeleton, inputCls, useToast } from '../components/ui'
import { useCollapseAll } from '../components/useCollapseAll'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

/** Collapse state key (1.25.0, settings-ux-brief.md §3 D2c): one key
 *  per page, same pattern as `mosnic.settingsCollapsed`. */
const ROLES_COLLAPSED_KEY = 'mosnic.rolesCollapsed'

/** Order the catalogue groups the way the contract lists them; any
 *  group the server adds that we don't know about goes last. */
function sortGroups(groups: PermissionCatalogueGroup[]): PermissionCatalogueGroup[] {
  const order = new Map(PERMISSION_GROUP_ORDER.map((g, i) => [g, i]))
  return [...groups].sort((a, b) => (order.get(a.group) ?? 99) - (order.get(b.group) ?? 99))
}

/** A role's permissions, grouped for display. Unknown keys (a custom
 *  role holding a permission the catalogue doesn't list) go under
 *  "Other" so they are never silently hidden. */
function groupPermissions(role: Role, groups: PermissionCatalogueGroup[]): { group: string; keys: string[] }[] {
  const known = new Set(groups.flatMap((g) => g.permissions.map((p) => p.key)))
  const out: { group: string; keys: string[] }[] = []
  for (const g of groups) {
    const keys = (role.permissions || []).filter((k) => g.permissions.some((p) => p.key === k))
    if (keys.length) out.push({ group: g.group, keys })
  }
  const other = (role.permissions || []).filter((k) => !known.has(k))
  if (other.length) out.push({ group: 'Other', keys: other })
  return out
}

export default function Roles() {
  const [roles, setRoles] = useState<Role[]>([])
  const [catalogue, setCatalogue] = useState<PermissionCatalogueGroup[]>(FALLBACK_CATALOGUE)
  const [catalogueLive, setCatalogueLive] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  // 1.25.0 collapse (settings-ux-brief.md §3, D2c): every role card
  // collapses like System Settings, remembered per browser in
  // `mosnic.rolesCollapsed`. Default expanded — a role's permissions
  // are the point of the card, and hiding them by default would make
  // the page look empty.
  const {
    isCollapsed: isRoleCollapsed,
    toggle: toggleRole,
    collapseAll: collapseAllRoles,
    expandAll: expandAllRoles,
  } = useCollapseAll(ROLES_COLLAPSED_KEY)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<Role | null>(null)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [selected, setSelected] = useState<string[]>([])
  const [cloneFrom, setCloneFrom] = useState('')
  const [saving, setSaving] = useState(false)
  const [deleting, setDeleting] = useState<Role | null>(null)
  const { push } = useToast()

  const load = useCallback(() => {
    setLoading(true)
    setError('')
    api
      .get('/roles')
      .then((d) => setRoles(asArray<Role>(d)))
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    api
      .get<{ groups: PermissionCatalogueGroup[]; all_permissions?: string[] }>('/roles/permissions')
      .then((d) => {
        // 1.10.6: the endpoint returns {groups, all_permissions} — NOT
        // a bare array. Reading it through asArray() (which only
        // unwraps {items}/{results}/{data}) returned [] on success, so
        // a successful fetch overwrote the fallback catalogue with
        // nothing and the New Role modal showed no permissions at all
        // (found live 2026-11-29: "Blank — no permissions" → empty
        // list). Read d.groups when present; asArray is only a
        // safety net for an unexpected shape. Do NOT "fix" this by
        // teaching asArray about {groups} — it is generic and other
        // endpoints may return {groups} meaning something else.
        const raw = (d as unknown as { groups?: unknown }).groups
        const list = Array.isArray(raw)
          ? (raw as PermissionCatalogueGroup[])
          : asArray<PermissionCatalogueGroup>(d)
        setCatalogue(sortGroups(list))
        setCatalogueLive(true)
      })
      .catch(() => {
        setCatalogue(FALLBACK_CATALOGUE)
        setCatalogueLive(false)
      })
  }, [])
  useEffect(load, [])

  const orderedRoles = useMemo(() => {
    const baseOrder = new Map<string, number>(BASE_ROLES.map((n, i) => [n, i]))
    return [...roles].sort((a, b) => {
      const ai = baseOrder.get(a.name)
      const bi = baseOrder.get(b.name)
      if (ai !== undefined && bi !== undefined) return ai - bi
      if (ai !== undefined) return -1
      if (bi !== undefined) return 1
      if (a.is_builtin !== b.is_builtin) return a.is_builtin ? -1 : 1
      return a.name.localeCompare(b.name)
    })
  }, [roles])

  function openNew(clone?: Role) {
    setEditing(null)
    setName(clone ? `Copy of ${clone.name}` : '')
    setDescription(clone ? clone.description || '' : '')
    setSelected(clone ? [...(clone.permissions || [])] : [])
    setCloneFrom(clone ? String(clone.id) : '')
    setModalOpen(true)
  }

  function openEdit(r: Role) {
    setEditing(r)
    setName(r.name)
    setDescription(r.description || '')
    setSelected([...(r.permissions || [])])
    setCloneFrom('')
    setModalOpen(true)
  }

  function applyClone(id: string) {
    setCloneFrom(id)
    const src = roles.find((r) => String(r.id) === id)
    if (src) setSelected([...(src.permissions || [])])
    else setSelected([])
  }

  function togglePermission(key: string) {
    setSelected((prev) => (prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]))
  }

  function toggleGroup(keys: string[]) {
    setSelected((prev) => {
      const allOn = keys.every((k) => prev.includes(k))
      if (allOn) return prev.filter((k) => !keys.includes(k))
      return [...new Set([...prev, ...keys])]
    })
  }

  async function save() {
    if (!name.trim()) {
      push('error', 'Give the role a name.')
      return
    }
    setSaving(true)
    try {
      if (editing) {
        const body: Record<string, unknown> = { permissions: selected }
        if (!editing.is_builtin) {
          body.name = name.trim()
          body.description = description.trim()
        }
        await api.updateRole(editing.id, body)
        push('success', `Role “${editing.name}” updated`)
      } else {
        const body: { name: string; description: string; permissions: string[]; clone_from?: string | number } = {
          name: name.trim(),
          description: description.trim(),
          permissions: selected,
        }
        if (cloneFrom) body.clone_from = cloneFrom
        await api.createRole(body)
        push('success', `Role “${name.trim()}” created`)
      }
      setModalOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setSaving(false)
    }
  }

  async function remove() {
    if (!deleting) return
    try {
      await api.del(`/roles/${deleting.id}`)
      push('success', `Role “${deleting.name}” deleted`)
      setDeleting(null)
      load()
    } catch (e) {
      // 409 when users are still assigned — the backend names the
      // problem in `detail`; show it plainly instead of a bare error.
      push('error', getErrorMessage(e))
    }
  }

  const isBuiltinEditing = !!editing?.is_builtin

  return (
    <div>
      <PageHeader
        title="Roles"
        sub="Who can do what — roles and their permissions"
        actions={<><HelpGuideLink guideId="roles" />{<Button onClick={() => openNew()}>New role</Button>}</>}
      />
      {/* 1.25.0 collapse-all (settings-ux-brief.md §3, D2c): same
          wording as System Settings. Edit / Clone / Delete stay in
          each card's header and stay clickable whether the card is
          collapsed or not. */}
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <Button type="button" variant="secondary" onClick={() => collapseAllRoles(roles.map((r) => `role-${r.id}`))}>
          Collapse all
        </Button>
        <Button type="button" variant="secondary" onClick={() => expandAllRoles(roles.map((r) => `role-${r.id}`))}>
          Expand all
        </Button>
      </div>
      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : roles.length === 0 ? (
        <Card>
          <EmptyState title="No roles found" sub="Create the first role." action={<Button onClick={() => openNew()}>New role</Button>} />
        </Card>
      ) : (
        <div className="grid gap-4">
          {orderedRoles.map((r) => {
            const grouped = groupPermissions(r, catalogue)
            const summary = (BASE_ROLES as string[]).includes(r.name)
              ? ROLE_SUMMARIES[r.name as keyof typeof ROLE_SUMMARIES]
              : null
            return (
              <Card key={String(r.id)} className="p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <CollapseToggle collapsed={isRoleCollapsed(`role-${r.id}`)} onToggle={() => toggleRole(`role-${r.id}`)} label={r.name} />
                      <h2 className="text-base font-semibold">{r.name}</h2>
                      {r.is_builtin ? <Badge color="purple">Built-in</Badge> : <Badge color="teal">Custom</Badge>}
                      <span className="text-xs text-slate-500 dark:text-slate-400">
                        {r.user_count ?? 0} user{(r.user_count ?? 0) === 1 ? '' : 's'} · {(r.permissions || []).length} permission{(r.permissions || []).length === 1 ? '' : 's'}
                      </span>
                    </div>
                    {r.description && <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{r.description}</p>}
                    {summary && <p className="mt-1 text-sm italic text-slate-600 dark:text-slate-300">{summary}</p>}
                  </div>
                  <div className="flex gap-2">
                    <Button variant="secondary" onClick={() => openEdit(r)}>Edit</Button>
                    <Button variant="secondary" onClick={() => openNew(r)}>Clone</Button>
                    {!r.is_builtin && (
                      <Button variant="danger" onClick={() => setDeleting(r)}>Delete</Button>
                    )}
                  </div>
                </div>
                {/* 1.25.0: the permission grid is body content and
                    hides with the card; the header (name, badges,
                    Edit / Clone / Delete) stays visible. */}
                {!isRoleCollapsed(`role-${r.id}`) && (grouped.length === 0 ? (
                  <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">This role has no permissions yet.</p>
                ) : (
                  <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {grouped.map((g) => (
                      <div key={g.group}>
                        <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">{g.group}</p>
                        <ul className="mt-1 space-y-0.5 text-sm">
                          {g.keys.map((k) => (
                            <li key={k}>
                              {permissionLabel(k)}
                              <span className="ml-1 font-mono text-xs text-slate-400">{k}</span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    ))}
                  </div>
                ))}
              </Card>
            )
          })}
        </div>
      )}

      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title={editing ? `Edit role — ${editing.name}` : 'New role'} wide>
        <Field label="Role name" htmlFor="role-name" hint={isBuiltinEditing ? 'Built-in roles can’t be renamed — only their permissions can change.' : undefined}>
          <input
            id="role-name"
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            disabled={isBuiltinEditing}
            placeholder="e.g. Night shift operator"
          />
        </Field>
        <Field label="Description" htmlFor="role-desc" hint="A sentence saying who this role is for.">
          <input
            id="role-desc"
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            disabled={isBuiltinEditing}
            placeholder="e.g. Can run scans and view findings, but not delete anything"
          />
        </Field>
        {!editing && (
          <Field label="Start from" htmlFor="role-clone" hint="Copy the permissions of an existing role, or start blank.">
            <select id="role-clone" className={inputCls} value={cloneFrom} onChange={(e) => applyClone(e.target.value)}>
              <option value="">Blank — no permissions</option>
              {orderedRoles.map((r) => (
                <option key={String(r.id)} value={String(r.id)}>
                  Clone “{r.name}” ({(r.permissions || []).length} permissions)
                </option>
              ))}
            </select>
          </Field>
        )}
        <div className="mb-2 flex items-center justify-between">
          <span className="text-sm font-medium text-slate-700 dark:text-slate-300">
            Permissions ({selected.length} selected)
          </span>
          {!catalogueLive && (
            <span className="text-xs text-slate-500 dark:text-slate-400">
              Server catalogue unavailable — showing the built-in list.
            </span>
          )}
        </div>
        <div className="max-h-[55vh] space-y-4 overflow-y-auto rounded-lg border border-slate-200 p-4 dark:border-slate-700">
          {catalogue.map((g) => {
            const keys = g.permissions.map((p) => p.key)
            const allOn = keys.length > 0 && keys.every((k) => selected.includes(k))
            const someOn = keys.some((k) => selected.includes(k))
            return (
              <div key={g.group}>
                <div className="mb-1 flex items-center gap-2">
                  <input
                    type="checkbox"
                    className="h-4 w-4 accent-teal-600"
                    checked={allOn}
                    ref={(el) => {
                      if (el) el.indeterminate = !allOn && someOn
                    }}
                    onChange={() => toggleGroup(keys)}
                    aria-label={`Select all permissions in ${g.group}`}
                  />
                  <span className="text-sm font-semibold">{g.group}</span>
                </div>
                <div className="grid gap-1 sm:grid-cols-2">
                  {g.permissions.map((p) => (
                    <label key={p.key} className="flex cursor-pointer items-start gap-2 rounded-lg px-2 py-1 text-sm hover:bg-slate-50 dark:hover:bg-slate-800">
                      <input
                        type="checkbox"
                        className="mt-0.5 h-4 w-4 accent-teal-600"
                        checked={selected.includes(p.key)}
                        onChange={() => togglePermission(p.key)}
                      />
                      <span>
                        {p.label || permissionLabel(p.key)}
                        <span className="block font-mono text-xs text-slate-400">{p.key}</span>
                        {(p.description || permissionDescription(p.key)) && (
                          <span className="block text-xs text-slate-500 dark:text-slate-400">{p.description || permissionDescription(p.key)}</span>
                        )}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
            )
          })}
        </div>
        <div className="mt-4 flex justify-end gap-2">
          <Button variant="secondary" onClick={() => setModalOpen(false)}>Cancel</Button>
          <Button onClick={save} disabled={saving || !name.trim()}>
            {saving ? 'Saving…' : 'Save role'}
          </Button>
        </div>
      </Modal>

      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={remove}
        title="Delete role"
        message={
          deleting
            ? `Delete role “${deleting.name}”?${deleting.user_count ? ` ${deleting.user_count} user${deleting.user_count === 1 ? ' is' : 's are'} still assigned to it — move them to another role first, or the delete will be refused.` : ''} This cannot be undone.`
            : ''
        }
      />
    </div>
  )
}

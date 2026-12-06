import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, getErrorMessage } from '../api/client'
import type { AssetClass, TagInfo } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Field, Skeleton, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PermissionNote } from '../components/Access'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePermissions } from '../context/AuthContext'

/** A10: tag + asset-class manager.
 *
 * Tags: free-form, created by typing a name; each row shows how many
 * devices carry it, with rename / merge-into-another-tag / delete
 * (deleting a tag unlinks it from every device). Classes: the 8
 * seeded built-ins plus custom classes — managing classes is
 * superadmin-only; built-ins can be renamed but not deleted.
 * "View devices" links land pre-filtered on the Inventory page.
 */
export default function Tags() {
  const { hasPermission, roleName } = usePermissions()
  const canEdit = hasPermission('inventory.edit')
  const isSuperadmin = roleName === 'superadmin'
  const { push } = useToast()
  const [tags, setTags] = useState<TagInfo[]>([])
  const [classes, setClasses] = useState<AssetClass[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  const [newTag, setNewTag] = useState('')
  const [newClass, setNewClass] = useState('')
  const [newClassDesc, setNewClassDesc] = useState('')
  const [renamingTag, setRenamingTag] = useState<TagInfo | null>(null)
  const [renameTagName, setRenameTagName] = useState('')
  const [mergingTag, setMergingTag] = useState<TagInfo | null>(null)
  const [mergeInto, setMergeInto] = useState('')
  const [deletingTag, setDeletingTag] = useState<TagInfo | null>(null)
  const [renamingClass, setRenamingClass] = useState<AssetClass | null>(null)
  const [renameClassName, setRenameClassName] = useState('')
  const [deletingClass, setDeletingClass] = useState<AssetClass | null>(null)

  function load() {
    setLoading(true)
    Promise.all([api.getTags(), api.getAssetClasses()])
      .then(([t, c]) => {
        setTags(t)
        setClasses(c)
        setError('')
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }

  useEffect(load, []) // eslint-disable-line react-hooks/exhaustive-deps

  async function createTag() {
    const name = newTag.trim()
    if (!name) return
    try {
      await api.createTag(name)
      setNewTag('')
      push('success', `Tag “${name}” created`)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function saveTagRename() {
    if (!renamingTag) return
    try {
      await api.renameTag(renamingTag.id, renameTagName.trim())
      push('success', `Tag renamed to “${renameTagName.trim()}”`)
      setRenamingTag(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function doMerge() {
    if (!mergingTag || !mergeInto) return
    try {
      await api.mergeTag(mergingTag.id, mergeInto)
      push('success', `Tag “${mergingTag.name}” merged`)
      setMergingTag(null)
      setMergeInto('')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function doDeleteTag() {
    if (!deletingTag) return
    try {
      await api.deleteTag(deletingTag.id)
      push('success', `Tag “${deletingTag.name}” deleted`)
      setDeletingTag(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function createClass() {
    const name = newClass.trim().toLowerCase()
    if (!name) return
    try {
      await api.createAssetClass(name, newClassDesc.trim() || undefined)
      setNewClass('')
      setNewClassDesc('')
      push('success', `Asset class “${name}” created`)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function saveClassRename() {
    if (!renamingClass) return
    try {
      await api.updateAssetClass(renamingClass.id, { name: renameClassName.trim().toLowerCase() })
      push('success', `Asset class renamed to “${renameClassName.trim()}”`)
      setRenamingClass(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function doDeleteClass() {
    if (!deletingClass) return
    try {
      await api.deleteAssetClass(deletingClass.id)
      push('success', `Asset class “${deletingClass.name}” deleted — its devices are now Unclassified`)
      setDeletingClass(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="Tags & classes" sub="Asset classification and tagging"
          actions={<HelpGuideLink guideId="tags" />}
        />
        <Skeleton className="h-64" />
      </div>
    )
  }

  return (
    <div>
      <PageHeader
        title="Tags & classes"
        sub="Asset classification and tagging"
        actions={<HelpGuideLink guideId="tags" />}
      />
      {!canEdit && <PermissionNote permission="inventory.edit" action="managing tags" />}
      {!isSuperadmin && <PermissionNote permission="inventory.edit" action="managing asset classes (superadmin only)" />}
      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader title="Tags" sub={`${tags.length} tag${tags.length === 1 ? '' : 's'} — a device can carry many`} />
            <div className="p-5">
              {canEdit && (
                <div className="mb-4 flex gap-2">
                  <input
                    aria-label="New tag name"
                    className={inputCls}
                    placeholder="New tag name…"
                    value={newTag}
                    onChange={(e) => setNewTag(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') createTag() }}
                  />
                  <Button onClick={createTag} disabled={!newTag.trim()}>Add tag</Button>
                </div>
              )}
              {tags.length === 0 ? (
                <EmptyState title="No tags yet" sub="Tags are created from the Inventory edit form or here — e.g. dmz, critical, lab." />
              ) : (
                <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                  {tags.map((t) => (
                    <li key={t.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                      <span className="flex items-center gap-2">
                        <Badge color="teal">{t.name}</Badge>
                        <span className="text-sm text-slate-500">{t.device_count} device{t.device_count === 1 ? '' : 's'}</span>
                      </span>
                      <span className="flex flex-wrap gap-1">
                        <Link to={`/inventory?tag=${encodeURIComponent(t.name)}`} className="text-sm font-medium text-teal-600 hover:underline">
                          View devices
                        </Link>
                        {canEdit && (
                          <>
                            <Button variant="secondary" onClick={() => { setRenamingTag(t); setRenameTagName(t.name) }}>Rename</Button>
                            <Button variant="secondary" onClick={() => { setMergingTag(t); setMergeInto('') }}>Merge…</Button>
                            <Button variant="danger" onClick={() => setDeletingTag(t)}>Delete</Button>
                          </>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
              {renamingTag && (
                <div className="mt-4 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                  <Field label={`Rename tag “${renamingTag.name}”`} htmlFor="rename-tag">
                    <input id="rename-tag" className={inputCls} value={renameTagName} onChange={(e) => setRenameTagName(e.target.value)} />
                  </Field>
                  <div className="mt-2 flex gap-2">
                    <Button onClick={saveTagRename} disabled={!renameTagName.trim()}>Save</Button>
                    <Button variant="secondary" onClick={() => setRenamingTag(null)}>Cancel</Button>
                  </div>
                </div>
              )}
              {mergingTag && (
                <div className="mt-4 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                  <Field label={`Merge tag “${mergingTag.name}” into…`} htmlFor="merge-into" hint="Every device carrying this tag gets the target tag instead; this tag is then deleted.">
                    <select id="merge-into" className={inputCls} value={mergeInto} onChange={(e) => setMergeInto(e.target.value)}>
                      <option value="">Choose a tag…</option>
                      {tags.filter((t) => t.id !== mergingTag.id).map((t) => (
                        <option key={t.id} value={t.id}>{t.name} ({t.device_count})</option>
                      ))}
                    </select>
                  </Field>
                  <div className="mt-2 flex gap-2">
                    <Button onClick={doMerge} disabled={!mergeInto}>Merge</Button>
                    <Button variant="secondary" onClick={() => setMergingTag(null)}>Cancel</Button>
                  </div>
                </div>
              )}
            </div>
          </Card>

          <Card>
            <CardHeader title="Asset classes" sub={`${classes.length} classes — a device has at most one; superadmin only`} />
            <div className="p-5">
              {isSuperadmin && (
                <div className="mb-4 flex flex-wrap gap-2">
                  <input
                    aria-label="New asset class name"
                    className={inputCls}
                    placeholder="New class, e.g. firewall…"
                    value={newClass}
                    onChange={(e) => setNewClass(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') createClass() }}
                  />
                  <input
                    aria-label="New asset class description"
                    className={inputCls}
                    placeholder="Description (optional)"
                    value={newClassDesc}
                    onChange={(e) => setNewClassDesc(e.target.value)}
                  />
                  <Button onClick={createClass} disabled={!newClass.trim()}>Add class</Button>
                </div>
              )}
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {classes.map((c) => (
                  <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                    <span>
                      <span className="font-medium">{c.name}</span>
                      {c.is_builtin && <span className="ml-2"><Badge color="slate">built-in</Badge></span>}
                      <span className="ml-2 text-sm text-slate-500">{c.device_count ?? 0} device{(c.device_count ?? 0) === 1 ? '' : 's'}</span>
                      {c.description && <span className="block text-xs text-slate-500">{c.description}</span>}
                    </span>
                    <span className="flex flex-wrap gap-1">
                      <Link to={`/inventory?asset_class=${encodeURIComponent(c.name)}`} className="text-sm font-medium text-teal-600 hover:underline">
                        View devices
                      </Link>
                      {isSuperadmin && (
                        <>
                          <Button variant="secondary" onClick={() => { setRenamingClass(c); setRenameClassName(c.name) }}>Rename</Button>
                          {!c.is_builtin && <Button variant="danger" onClick={() => setDeletingClass(c)}>Delete</Button>}
                        </>
                      )}
                    </span>
                  </li>
                ))}
              </ul>
              {renamingClass && (
                <div className="mt-4 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                  <Field label={`Rename asset class “${renamingClass.name}”`} htmlFor="rename-class" hint="Lowercase letters, digits, '-' or '_', starting with a letter.">
                    <input id="rename-class" className={inputCls} value={renameClassName} onChange={(e) => setRenameClassName(e.target.value)} />
                  </Field>
                  <div className="mt-2 flex gap-2">
                    <Button onClick={saveClassRename} disabled={!renameClassName.trim()}>Save</Button>
                    <Button variant="secondary" onClick={() => setRenamingClass(null)}>Cancel</Button>
                  </div>
                </div>
              )}
            </div>
          </Card>
        </div>
      )}

      <ConfirmDialog
        open={!!deletingTag}
        onClose={() => setDeletingTag(null)}
        onConfirm={doDeleteTag}
        title="Delete tag?"
        message={`Delete tag “${deletingTag?.name}”? It will be removed from ${deletingTag?.device_count ?? 0} device${(deletingTag?.device_count ?? 0) === 1 ? '' : 's'}.`}
      />
      <ConfirmDialog
        open={!!deletingClass}
        onClose={() => setDeletingClass(null)}
        onConfirm={doDeleteClass}
        title="Delete asset class?"
        message={`Delete asset class “${deletingClass?.name}”? Its ${deletingClass?.device_count ?? 0} device${(deletingClass?.device_count ?? 0) === 1 ? '' : 's'} will become Unclassified.`}
      />
    </div>
  )
}

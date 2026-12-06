import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import {
  createBrandingTemplate,
  deleteBrandingTemplate,
  deleteTemplateLogo,
  duplicateBrandingTemplate,
  getErrorMessage,
  getTemplateLogoUrl,
  listBrandingTemplates,
  reassignBrandingTemplate,
  updateBrandingTemplate,
  uploadTemplateLogo,
} from '../api/client'
import type { ReportBrandingTemplate } from '../api/types'
import { Badge, Button, Card, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PermissionNote } from '../components/Access'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePermissions } from '../context/AuthContext'
import { SECTIONS_BY_TYPE } from './ReportBranding'

/**
 * Report branding templates (1.26.0, report-branding-templates-
 * brief.md §2.4): the manager page under Reports. Lists the
 * templates — name, accent swatch, org name, logo, "used by N
 * reports", created/updated — with Edit, Duplicate ("Save as copy")
 * and Delete (guarded) per row, and "New template" starting from a
 * copy of the Default. The edit form is the same six fields as the
 * Report Branding page plus the name. Three templates is the v1
 * limit (Default + two), enforced by the backend.
 *
 * A report keeps the look it was generated with: editing a template
 * changes future reports and regenerations, never a PDF already on
 * disk. A template with reports cannot be deleted until its reports
 * are moved to another template (the reassign step below); the
 * Default cannot be deleted at all.
 */

const ALL_SECTION_KEYS = [...new Set(SECTIONS_BY_TYPE.flatMap((t) => t.sections.map((s) => s.key)))]

export function ReportBrandingTemplates() {
  const { hasPermission } = usePermissions()
  const { push } = useToast()
  const canEdit = hasPermission('settings.edit')
  const [templates, setTemplates] = useState<ReportBrandingTemplate[] | null>(null)
  const [error, setError] = useState('')
  const [logoUrls, setLogoUrls] = useState<Record<string, string>>({})
  // Editing: 'new' (a fresh template from the Default) or a template
  // row being edited. Null means the list only.
  const [editing, setEditing] = useState<ReportBrandingTemplate | 'new' | null>(null)
  const [name, setName] = useState('')
  const [orgName, setOrgName] = useState('')
  const [headerText, setHeaderText] = useState('')
  const [footerText, setFooterText] = useState('')
  const [accent, setAccent] = useState('#1f2937')
  const [sections, setSections] = useState<Record<string, string[]>>({})
  const [saving, setSaving] = useState(false)
  const [logoFile, setLogoFile] = useState<File | null>(null)
  const [logoPreview, setLogoPreview] = useState<string | null>(null)
  const [logoUrl, setLogoUrl] = useState<string | null>(null)
  const [uploading, setUploading] = useState(false)
  const fileRef = useRef<HTMLInputElement | null>(null)
  // Delete: the row awaiting confirmation, and — when it has reports
  // — the template its reports move to first.
  const [deleting, setDeleting] = useState<ReportBrandingTemplate | null>(null)
  const [reassignTarget, setReassignTarget] = useState('')
  const [deletingBusy, setDeletingBusy] = useState(false)

  function load() {
    listBrandingTemplates()
      .then((t) => {
        setTemplates(t)
        setError('')
      })
      .catch((e) => setError(getErrorMessage(e)))
  }

  useEffect(() => {
    load()
  }, [])

  // Logo thumbnails for the list (blob URLs — the endpoints need auth).
  useEffect(() => {
    if (!templates) return
    let cancelled = false
    for (const t of templates) {
      if (!t.logo_url || logoUrls[t.id]) continue
      void getTemplateLogoUrl(t.id).then((url) => {
        if (!cancelled && url) setLogoUrls((prev) => ({ ...prev, [t.id]: url }))
      })
    }
    return () => {
      cancelled = true
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [templates])

  function startCreate() {
    const def = templates?.find((t) => t.is_default)
    setEditing('new')
    setName('')
    setOrgName(def?.org_name ?? 'MosNIC')
    setHeaderText(def?.header_text ?? '')
    setFooterText(def?.footer_text ?? 'MosNIC network report')
    setAccent(def?.accent_color ?? '#1f2937')
    setSections(def?.sections ?? {})
    setLogoFile(null)
    setLogoPreview(null)
    setLogoUrl(null)
  }

  function startEdit(t: ReportBrandingTemplate) {
    setEditing(t)
    setName(t.name)
    setOrgName(t.org_name)
    setHeaderText(t.header_text)
    setFooterText(t.footer_text)
    setAccent(t.accent_color)
    setSections(t.sections ?? {})
    setLogoFile(null)
    setLogoPreview(null)
    setLogoUrl(null)
    if (t.logo_url) {
      void getTemplateLogoUrl(t.id).then((url) => {
        if (url) setLogoUrl(url)
      })
    }
  }

  function toggleSection(type: string, key: string) {
    setSections((prev) => {
      const cur = prev[type] ?? []
      const next = cur.includes(key) ? cur.filter((k) => k !== key) : [...cur, key]
      return { ...prev, [type]: next }
    })
  }

  function pickFile(file: File | null) {
    setLogoFile(file)
    if (file) {
      const reader = new FileReader()
      reader.onload = () => setLogoPreview(String(reader.result))
      reader.readAsDataURL(file)
    } else {
      setLogoPreview(null)
    }
  }

  async function save(e: FormEvent) {
    e.preventDefault()
    const cleanSections: Record<string, string[]> = {}
    for (const [type, keys] of Object.entries(sections)) {
      const valid = keys.filter((k) => ALL_SECTION_KEYS.includes(k))
      if (valid.length > 0) cleanSections[type] = valid
    }
    const body = {
      name: name.trim(),
      org_name: orgName.trim(),
      header_text: headerText.trim(),
      footer_text: footerText.trim(),
      accent_color: accent.trim(),
      sections: cleanSections,
    }
    setSaving(true)
    try {
      const saved =
        editing === 'new'
          ? await createBrandingTemplate(body)
          : await updateBrandingTemplate((editing as ReportBrandingTemplate).id, body)
      if (logoFile) {
        await uploadTemplateLogo(saved.id, logoFile)
      }
      push('success', editing === 'new' ? `Template ${saved.name} created` : `Template ${saved.name} saved`)
      setEditing(null)
      setLogoFile(null)
      setLogoPreview(null)
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setSaving(false)
    }
  }

  async function doUpload() {
    if (editing === null || editing === 'new' || !logoFile) return
    setUploading(true)
    try {
      const saved = await uploadTemplateLogo(editing.id, logoFile)
      push('success', 'Logo uploaded')
      setLogoFile(null)
      setLogoPreview(null)
      setLogoUrl(saved.logo_url ? await getTemplateLogoUrl(saved.id) : null)
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setUploading(false)
    }
  }

  async function removeLogo() {
    if (editing === null || editing === 'new') return
    setUploading(true)
    try {
      await deleteTemplateLogo(editing.id)
      push('success', 'Logo removed')
      setLogoUrl(null)
      setLogoPreview(null)
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setUploading(false)
    }
  }

  async function doDuplicate(t: ReportBrandingTemplate) {
    try {
      const copy = await duplicateBrandingTemplate(t.id)
      push('success', `Template ${copy.name} created`)
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function doDelete() {
    if (!deleting || deletingBusy) return
    setDeletingBusy(true)
    try {
      if (deleting.report_count > 0) {
        if (!reassignTarget) {
          push('error', 'Pick the template these reports move to first.')
          setDeletingBusy(false)
          return
        }
        const moved = await reassignBrandingTemplate(deleting.id, reassignTarget)
        push('success', `Moved ${moved.reassigned} report(s) to the new template`)
      }
      await deleteBrandingTemplate(deleting.id)
      push('success', `Template ${deleting.name} deleted`)
      setDeleting(null)
      setReassignTarget('')
      load()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setDeletingBusy(false)
    }
  }

  if (!templates) {
    return (
      <div>
        <PageHeader title="Report branding templates" sub="Different looks for different reports"
          actions={<HelpGuideLink guideId="report-branding-templates" />}
        />
        {error ? <ErrorBox message={error} /> : <Skeleton />}
      </div>
    )
  }

  const others = templates.filter((t) => !t.is_default)

  return (
    <div>
      <PageHeader
        title="Report branding templates"
        sub="Different looks for different reports"
        actions={<><HelpGuideLink guideId="report-branding-templates" />{
          canEdit && templates.length < 3 ? (
            <Button onClick={startCreate}>New template</Button>
          ) : undefined
        }</>}
      />
      {!canEdit && <PermissionNote permission="settings.edit" action="creating or changing templates" />}
      {error && <ErrorBox message={error} />}
      <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
        The <strong>Default</strong> template is today&apos;s branding. A report keeps the look it was generated with —
        editing a template changes future reports and regenerations, never a PDF already saved. A template that has
        reports cannot be deleted until its reports are moved to another template.
      </p>

      {others.length === 0 && (
        <Card className="mb-4 p-4">
          <p className="text-sm text-slate-600 dark:text-slate-300">
            No other templates yet. Create one to give reports a different look.
          </p>
        </Card>
      )}

      <div className="space-y-3">
        {templates.map((t) => (
          <Card key={t.id} className="p-4">
            <div className="flex flex-wrap items-start gap-3">
              <span
                className="mt-1 h-5 w-5 shrink-0 rounded-full border border-slate-300 dark:border-slate-600"
                style={{ backgroundColor: t.accent_color }}
                title={`Accent colour ${t.accent_color}`}
              />
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap items-center gap-2 font-semibold">
                  {t.name}
                  {t.is_default && <Badge>Default</Badge>}
                </p>
                <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">
                  {t.org_name}
                  {t.header_text ? ` · ${t.header_text}` : ''}
                </p>
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  Used by {t.report_count} report{t.report_count === 1 ? '' : 's'}
                  {t.created_at ? ` · created ${formatDateTime(t.created_at)}` : ''}
                  {t.updated_at && t.updated_at !== t.created_at ? ` · updated ${formatDateTime(t.updated_at)}` : ''}
                </p>
              </div>
              {logoUrls[t.id] && (
                <img src={logoUrls[t.id]} alt={`${t.name} logo`} className="max-h-10 max-w-[120px] rounded bg-white p-0.5" />
              )}
              {canEdit && (
                <div className="flex shrink-0 flex-wrap gap-2">
                  <Button variant="secondary" onClick={() => startEdit(t)}>
                    Edit
                  </Button>
                  <Button variant="secondary" disabled={templates.length >= 3} onClick={() => void doDuplicate(t)}>
                    Save as copy
                  </Button>
                  <Button
                    variant="secondary"
                    disabled={t.is_default}
                    title={t.is_default ? 'The Default template cannot be deleted' : undefined}
                    onClick={() => {
                      setDeleting(t)
                      setReassignTarget('')
                    }}
                  >
                    Delete
                  </Button>
                </div>
              )}
            </div>
          </Card>
        ))}
      </div>

      {editing && (
        <Card className="mt-6 p-6">
          <h2 className="text-lg font-semibold">{editing === 'new' ? 'New template' : `Edit ${name}`}</h2>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            {editing === 'new'
              ? 'Starts as a copy of the Default — change what should look different.'
              : 'Reports already generated keep the look they had when they were generated. Regenerating a report uses the template as it is now.'}
          </p>
          <form onSubmit={save} className="mt-4 space-y-4">
            <div className="grid gap-4 md:grid-cols-2">
              <Field label="Template name" hint="Shown on the report form. Max 100 characters.">
                <input className={inputCls} value={name} maxLength={100} onChange={(e) => setName(e.target.value)} />
              </Field>
              <Field label="Organisation name" hint="Shown in PDF headers and CSVs. Max 100 characters.">
                <input className={inputCls} value={orgName} maxLength={100} onChange={(e) => setOrgName(e.target.value)} />
              </Field>
              <Field label="Accent colour" hint="Table headers in PDFs. Hex colour, e.g. #1f2937.">
                <div className="flex items-center gap-2">
                  <input
                    type="color"
                    value={/^#[0-9a-fA-F]{6}$/.test(accent) ? accent : '#1f2937'}
                    onChange={(e) => setAccent(e.target.value)}
                    className="h-10 w-12 cursor-pointer rounded border border-slate-300 bg-white dark:border-slate-600"
                  />
                  <input className={inputCls} value={accent} maxLength={7} onChange={(e) => setAccent(e.target.value)} />
                </div>
              </Field>
              <Field label="Header text" hint="Optional line under the organisation name in PDFs. Max 500 characters.">
                <input className={inputCls} value={headerText} maxLength={500} onChange={(e) => setHeaderText(e.target.value)} placeholder="e.g. Internal use only" />
              </Field>
              <Field label="Footer text" hint="Printed at the foot of every PDF page. Max 500 characters.">
                <input className={inputCls} value={footerText} maxLength={500} onChange={(e) => setFooterText(e.target.value)} />
              </Field>
            </div>

            <div>
              <h3 className="font-medium">Logo</h3>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                PNG or JPG, up to 1 MB and 4000 px on either side. SVG is accepted and shows on screen, but cannot be
                embedded in PDFs — the organisation name still appears there.
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-4">
                {(logoPreview || logoUrl) && (
                  <img src={logoPreview ?? logoUrl ?? undefined} alt="Template logo preview" className="max-h-16 max-w-[240px] rounded border border-slate-200 bg-white p-1 dark:border-slate-700" />
                )}
                {editing !== 'new' && (editing as ReportBrandingTemplate).logo && <Badge>{(editing as ReportBrandingTemplate).logo}</Badge>}
                {editing === 'new' && !logoPreview && (
                  <span className="text-sm text-slate-500 dark:text-slate-400">No logo yet — the template uses the organisation name only.</span>
                )}
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <input
                  ref={fileRef}
                  type="file"
                  accept=".png,.jpg,.jpeg,.svg,image/png,image/jpeg,image/svg+xml"
                  onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
                  className="text-sm text-slate-600 dark:text-slate-300"
                />
                {editing !== 'new' && (
                  <Button type="button" variant="secondary" disabled={!logoFile || uploading} onClick={doUpload}>
                    {uploading ? 'Uploading…' : 'Upload logo'}
                  </Button>
                )}
                {editing !== 'new' && (editing as ReportBrandingTemplate).logo && (
                  <Button type="button" variant="secondary" disabled={uploading} onClick={removeLogo}>
                    Remove logo
                  </Button>
                )}
              </div>
              {editing === 'new' && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">The logo uploads with the template when you save it.</p>}
            </div>

            <div>
              <h3 className="font-medium">Sections by report type</h3>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Tick the sections a report type shows by default. Unticking everything for a type keeps the built-in
                defaults for it. Choosing sections when generating a single report still overrides these.
              </p>
              <div className="mt-2 grid gap-4 md:grid-cols-2">
                {SECTIONS_BY_TYPE.map((t) => (
                  <div key={t.value} className="rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                    <h4 className="font-medium">{t.label}</h4>
                    <div className="mt-2 flex flex-wrap gap-2">
                      {t.sections.map((s) => {
                        const checked = (sections[t.value] ?? []).includes(s.key)
                        return (
                          <label key={s.key} className="flex cursor-pointer items-center gap-1 rounded-full border border-slate-300 px-2 py-1 text-xs dark:border-slate-600">
                            <input type="checkbox" checked={checked} onChange={() => toggleSection(t.value, s.key)} />
                            {s.label}
                          </label>
                        )
                      })}
                    </div>
                    {!sections[t.value] && <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">Using the built-in defaults.</p>}
                  </div>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={saving || !name.trim()}>
                {saving ? 'Saving…' : editing === 'new' ? 'Create template' : 'Save template'}
              </Button>
              <Button
                type="button"
                variant="secondary"
                onClick={() => {
                  setEditing(null)
                  setLogoFile(null)
                  setLogoPreview(null)
                }}
              >
                Cancel
              </Button>
            </div>
          </form>
        </Card>
      )}

      <ConfirmDialog
        open={deleting !== null}
        title={`Delete template ${deleting?.name ?? ''}?`}
        message={
          deleting?.report_count && deleting.report_count > 0
            ? `This template is used by ${deleting.report_count} report${deleting.report_count === 1 ? '' : 's'}. Pick the template those reports move to first — the reports keep their data, only their look changes.`
            : 'This cannot be undone. Reports are not affected — this template has no reports.'
        }
        confirmLabel={deleting?.report_count && deleting.report_count > 0 ? 'Move reports and delete' : 'Delete template'}
        onClose={() => {
          setDeleting(null)
          setReassignTarget('')
        }}
        onConfirm={() => void doDelete()}
      >
        {deleting?.report_count && deleting.report_count > 0 && (
          <Field label="Move reports to" htmlFor="reassign-target">
            <select id="reassign-target" className={inputCls} value={reassignTarget} onChange={(e) => setReassignTarget(e.target.value)}>
              <option value="">Choose a template…</option>
              {templates
                .filter((t) => t.id !== deleting.id)
                .map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
            </select>
          </Field>
        )}
      </ConfirmDialog>

      <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
        <Link to="/reports/branding" className="font-medium text-teal-600 hover:underline">
          ← Back to report branding
        </Link>
      </p>
    </div>
  )
}

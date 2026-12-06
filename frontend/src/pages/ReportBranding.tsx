import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import {
  deleteBrandingLogo,
  getBranding,
  getBrandingLogoUrl,
  getErrorMessage,
  resetBranding,
  updateBranding,
  uploadBrandingLogo,
} from '../api/client'
import type { ReportBranding } from '../api/types'
import { Badge, Button, Card, ErrorBox, Field, Skeleton, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PermissionNote } from '../components/Access'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePermissions } from '../context/AuthContext'

/** Which sections can be switched on by default for each report type.
 *  Exported for the Templates manager page (1.26.0), which offers the
 *  same per-type sections editor per template.
 *  These mirror the backend's per-type section sets
 *  (services/reports.py _TYPE_SECTIONS); the executive tier still drops
 *  raw-detail sections whatever is ticked here. An empty set for a type
 *  means "use the built-in defaults for that type". */
export const SECTIONS_BY_TYPE: { value: string; label: string; sections: { key: string; label: string }[] }[] = [
  {
    value: 'inventory', label: 'Inventory',
    sections: [
      { key: 'summary', label: 'Summary' },
      { key: 'devices', label: 'Devices' },
      { key: 'ports', label: 'Ports' },
      { key: 'services', label: 'Services' },
      { key: 'recommendations', label: 'Recommendations' },
      { key: 'trends', label: 'Trends' },
    ],
  },
  {
    value: 'scan', label: 'Scan results',
    sections: [
      { key: 'summary', label: 'Summary' },
      { key: 'devices', label: 'Devices' },
      { key: 'ports', label: 'Ports' },
      { key: 'services', label: 'Services' },
      { key: 'vulnerabilities', label: 'Vulnerabilities' },
      { key: 'port_changes', label: 'Port changes' },
      { key: 'recommendations', label: 'Recommendations' },
      { key: 'trends', label: 'Trends' },
    ],
  },
  {
    value: 'vulnerability', label: 'Vulnerability report',
    sections: [
      { key: 'summary', label: 'Summary' },
      { key: 'vulnerabilities', label: 'Vulnerabilities' },
      { key: 'recommendations', label: 'Recommendations' },
    ],
  },
  {
    value: 'executive', label: 'Executive summary',
    sections: [
      { key: 'summary', label: 'Summary' },
      { key: 'risks', label: 'Top risks' },
      { key: 'changes', label: 'What changed' },
      { key: 'recommendations', label: 'Recommendations' },
    ],
  },
  {
    value: 'ports', label: 'Ports',
    sections: [
      { key: 'summary', label: 'Summary' },
      { key: 'ports', label: 'Ports' },
      { key: 'services', label: 'Services' },
      { key: 'recommendations', label: 'Recommendations' },
    ],
  },
  {
    value: 'port-changes', label: 'Port changes',
    sections: [
      { key: 'summary', label: 'Summary' },
      { key: 'port_changes', label: 'Port changes' },
      { key: 'recommendations', label: 'Recommendations' },
    ],
  },
]

const ALL_SECTION_KEYS = [...new Set(SECTIONS_BY_TYPE.flatMap((t) => t.sections.map((s) => s.key)))]

export default function ReportBranding() {
  const { hasPermission } = usePermissions()
  const canEdit = hasPermission('settings.edit')
  const { push } = useToast()
  const [branding, setBranding] = useState<ReportBranding | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [resetting, setResetting] = useState(false)
  const [confirmReset, setConfirmReset] = useState(false)
  const [logoUrl, setLogoUrl] = useState<string | null>(null)
  const [logoFile, setLogoFile] = useState<File | null>(null)
  const [logoPreview, setLogoPreview] = useState<string | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const [orgName, setOrgName] = useState('')
  const [headerText, setHeaderText] = useState('')
  const [footerText, setFooterText] = useState('')
  const [accent, setAccent] = useState('#1f2937')
  const [sections, setSections] = useState<Record<string, string[]>>({})

  const load = useCallback(async () => {
    try {
      const b = await getBranding()
      setBranding(b)
      setOrgName(b.org_name)
      setHeaderText(b.header_text)
      setFooterText(b.footer_text)
      setAccent(b.accent_color)
      setSections(b.sections ?? {})
      setError(null)
      if (b.logo_url) {
        const url = await getBrandingLogoUrl()
        setLogoUrl(url)
      } else {
        setLogoUrl(null)
      }
    } catch (e) {
      setError(getErrorMessage(e))
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    return () => {
      if (logoUrl) URL.revokeObjectURL(logoUrl)
      if (logoPreview) URL.revokeObjectURL(logoPreview)
    }
  }, [logoUrl, logoPreview])

  function toggleSection(type: string, key: string) {
    setSections((prev) => {
      const current = prev[type] ?? []
      const next = current.includes(key)
        ? current.filter((s) => s !== key)
        : [...current, key]
      const out = { ...prev }
      if (next.length === 0) delete out[type]
      else out[type] = next
      return out
    })
  }

  async function save(e: FormEvent) {
    e.preventDefault()
    if (!canEdit) return
    setSaving(true)
    setError(null)
    try {
      // Only send sections for types the user actually ticked; an
      // omitted type keeps the built-in defaults.
      const cleanSections: Record<string, string[]> = {}
      for (const [type, keys] of Object.entries(sections)) {
        const valid = keys.filter((k) => ALL_SECTION_KEYS.includes(k))
        if (valid.length > 0) cleanSections[type] = valid
      }
      const b = await updateBranding({
        branding_org_name: orgName,
        branding_header_text: headerText,
        branding_footer_text: footerText,
        branding_accent_color: accent,
        branding_sections: cleanSections,
      })
      setBranding(b)
      push('success', 'Report branding saved')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setSaving(false)
    }
  }

  function pickFile(file: File | null) {
    setLogoFile(file)
    if (logoPreview) URL.revokeObjectURL(logoPreview)
    setLogoPreview(file ? URL.createObjectURL(file) : null)
    if (file && file.size > 1_048_576) {
      setError('Logo is larger than the 1 MB limit')
    } else {
      setError(null)
    }
  }

  async function doUpload() {
    if (!logoFile || !canEdit) return
    if (logoFile.size > 1_048_576) {
      setError('Logo is larger than the 1 MB limit')
      return
    }
    setUploading(true)
    setError(null)
    try {
      const b = await uploadBrandingLogo(logoFile)
      setBranding(b)
      setLogoFile(null)
      setLogoPreview(null)
      if (fileRef.current) fileRef.current.value = ''
      const url = await getBrandingLogoUrl()
      if (logoUrl) URL.revokeObjectURL(logoUrl)
      setLogoUrl(url)
      push('success', 'Logo uploaded')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setUploading(false)
    }
  }

  async function removeLogo() {
    if (!canEdit) return
    setUploading(true)
    try {
      const b = await deleteBrandingLogo()
      setBranding(b)
      if (logoUrl) URL.revokeObjectURL(logoUrl)
      setLogoUrl(null)
      push('success', 'Logo removed')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setUploading(false)
    }
  }

  async function doReset() {
    if (!canEdit) return
    setConfirmReset(false)
    setResetting(true)
    try {
      const b = await resetBranding()
      setBranding(b)
      setOrgName(b.org_name)
      setHeaderText(b.header_text)
      setFooterText(b.footer_text)
      setAccent(b.accent_color)
      setSections(b.sections ?? {})
      if (logoUrl) URL.revokeObjectURL(logoUrl)
      setLogoUrl(null)
      setLogoFile(null)
      setLogoPreview(null)
      push('success', 'Report branding reset to the MosNIC defaults')
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setResetting(false)
    }
  }

  if (!branding) {
    return (
      <div>
        <PageHeader title="Report branding" sub="Customise how generated reports look"
          actions={<HelpGuideLink guideId="report-branding" />}
        />
        {error ? <ErrorBox message={error} /> : <Skeleton />}
      </div>
    )
  }

  return (
    <div>
      <PageHeader
        title="Report branding"
        sub="Customise how generated reports look"
        actions={<><HelpGuideLink guideId="report-branding" />{
          canEdit ? (
            <Button variant="secondary" disabled={resetting} onClick={() => setConfirmReset(true)}>
              Reset to defaults
            </Button>
          ) : undefined
        }</>}
      />
      {!canEdit && <PermissionNote permission="settings.edit" action="changing report branding" />}
      {error && <ErrorBox message={error} />}
      {/* Templates (1.26.0): this page edits the Default template.
          The other templates live on the manager page. */}
      <Card className="mb-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-sm text-slate-600 dark:text-slate-300">
            This page edits the <strong>Default</strong> template — today&apos;s branding. Reports can use a different
            look: create up to two more templates and pick one on the report form.
          </p>
          <Link to="/reports/branding/templates" className="text-sm font-medium text-teal-600 hover:underline">
            Manage templates →
          </Link>
        </div>
      </Card>
      <form onSubmit={save} className="space-y-4">
        <Card className="p-6">
          <h2 className="text-lg font-semibold">Identity</h2>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            The organisation name and logo appear in PDF headers and at the top of the Reports page.
            With nothing set, reports use the stock MosNIC branding.
          </p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <Field label="Organisation name" hint="Shown in PDF headers and CSVs. Max 100 characters.">
              <input className={inputCls} value={orgName} disabled={!canEdit} maxLength={100}
                onChange={(e) => setOrgName(e.target.value)} />
            </Field>
            <Field label="Accent colour" hint="Table headers in PDFs. Hex colour, e.g. #1f2937.">
              <div className="flex items-center gap-2">
                <input type="color" value={/^#[0-9a-fA-F]{6}$/.test(accent) ? accent : '#1f2937'}
                  disabled={!canEdit} onChange={(e) => setAccent(e.target.value)}
                  className="h-10 w-12 cursor-pointer rounded border border-slate-300 bg-white dark:border-slate-600" />
                <input className={inputCls} value={accent} disabled={!canEdit} maxLength={7}
                  onChange={(e) => setAccent(e.target.value)} />
              </div>
            </Field>
            <Field label="Header text" hint="Optional line under the organisation name in PDFs. Max 500 characters.">
              <input className={inputCls} value={headerText} disabled={!canEdit} maxLength={500}
                onChange={(e) => setHeaderText(e.target.value)} placeholder="e.g. Internal use only" />
            </Field>
            <Field label="Footer text" hint="Printed at the foot of every PDF page. Max 500 characters.">
              <input className={inputCls} value={footerText} disabled={!canEdit} maxLength={500}
                onChange={(e) => setFooterText(e.target.value)} />
            </Field>
          </div>
        </Card>

        <Card className="p-6">
          <h2 className="text-lg font-semibold">Logo</h2>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            PNG or JPG, up to 1 MB and 4000 px on either side. SVG is accepted and shows on screen,
            but cannot be embedded in PDFs — the organisation name still appears there.
            {branding.logo && !branding.logo_pdf_supported && (
              <span className="font-medium text-amber-600"> The current logo is an SVG, so PDFs show the name only.</span>
            )}
          </p>
          <div className="mt-4 flex flex-wrap items-center gap-4">
            {(logoPreview || logoUrl) && (
              <img src={logoPreview ?? logoUrl ?? undefined} alt="Report logo preview"
                className="max-h-16 max-w-[240px] rounded border border-slate-200 bg-white p-1 dark:border-slate-700" />
            )}
            {branding.logo && <Badge>{branding.logo}</Badge>}
            {!branding.logo && !logoPreview && (
              <span className="text-sm text-slate-500 dark:text-slate-400">No logo set — reports use the MosNIC name only.</span>
            )}
          </div>
          {canEdit && (
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <input ref={fileRef} type="file" accept=".png,.jpg,.jpeg,.svg,image/png,image/jpeg,image/svg+xml"
                onChange={(e) => pickFile(e.target.files?.[0] ?? null)}
                className="text-sm text-slate-600 dark:text-slate-300" />
              <Button type="button" variant="secondary" disabled={!logoFile || uploading} onClick={doUpload}>
                {uploading ? 'Uploading…' : 'Upload logo'}
              </Button>
              {branding.logo && (
                <Button type="button" variant="secondary" disabled={uploading} onClick={removeLogo}>
                  Remove logo
                </Button>
              )}
            </div>
          )}
        </Card>

        <Card className="p-6">
          <h2 className="text-lg font-semibold">Sections by report type</h2>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Tick the sections a report type shows by default. Unticking everything for a type keeps the
            built-in defaults for it. Choosing sections when generating a single report still overrides these.
            The executive tier never shows raw device, port or finding tables.
          </p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            {SECTIONS_BY_TYPE.map((t) => (
              <div key={t.value} className="rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                <h3 className="font-medium">{t.label}</h3>
                <div className="mt-2 flex flex-wrap gap-2">
                  {t.sections.map((s) => {
                    const checked = (sections[t.value] ?? []).includes(s.key)
                    return (
                      <label key={s.key} className="flex cursor-pointer items-center gap-1 rounded-full border border-slate-300 px-2 py-1 text-xs dark:border-slate-600">
                        <input type="checkbox" checked={checked} disabled={!canEdit}
                          onChange={() => toggleSection(t.value, s.key)} />
                        {s.label}
                      </label>
                    )
                  })}
                </div>
                {!sections[t.value] && (
                  <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">Using the built-in defaults.</p>
                )}
              </div>
            ))}
          </div>
        </Card>

        {canEdit && (
          <Button type="submit" disabled={saving}>{saving ? 'Saving…' : 'Save branding'}</Button>
        )}
      </form>
      <ConfirmDialog
        open={confirmReset}
        onClose={() => setConfirmReset(false)}
        onConfirm={doReset}
        title="Reset report branding?"
        message="This removes the logo and restores the stock MosNIC organisation name, colours, text and sections. Reports generated afterwards use the defaults."
        confirmLabel="Reset branding"
      />
    </div>
  )
}

/**
 * CVE watch page (MosNIC 1.30.13; vendor selection 1.35.4;
 * advanced filters 1.35.6).
 *
 * Filters (published date/time presets + custom range, keywords
 * with exclusions, severity multi-select, CVSS range, watched term,
 * read/unread, sort) run server-side with pagination and live in
 * the URL query string, so views are shareable and the back button
 * works. With no URL filters the user's saved default filters apply
 * (Save as my default). Published times are shown and filtered in
 * the viewer's local time. The unread badge always counts every
 * unread CVE for the user's vendor selection, whatever the filters
 * or defaults say. Personal filters never affect alerts or the
 * nightly collection. Keyword matching against NVD is loose and
 * the check runs nightly, so the caveats are stated plainly.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  getCveWatchFeed, saveCveWatchFilterDefaults, saveCveWatchSelection,
  type CveWatchFeed as CveWatchFeedData, type CveWatchFilters,
  type CveWatchSelection,
} from '../api/cveWatch'
import { getErrorMessage } from '../api/client'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import {
  CveWatchRow,
  cveWatchEmptyState,
  cveWatchLastChecked,
  formatCveDateTime,
} from '../components/CveWatchFeed'
import { Button, Card, EmptyState, ErrorBox, Field, Skeleton, inputCls } from '../components/ui'

const DATE_PRESETS = [
  { value: 'all', label: 'All time' },
  { value: 'today', label: 'Today' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: '90d', label: 'Last 90 days' },
  { value: 'custom', label: 'Custom range…' },
]
const SEVERITIES = ['critical', 'high', 'medium', 'low', 'none', 'unknown']
const FILTER_KEYS = ['q', 'exclude', 'term', 'severities', 'cvss_min',
  'cvss_max', 'date_preset', 'published_from', 'published_to', 'read',
  'sort', 'page', 'per_page']

function alertFloorCopy(minSeverity: string | null | undefined): string {
  const floor = (minSeverity || 'none').toLowerCase()
  if (floor === 'none' || floor === '') {
    return 'There is no alert severity floor, so every new CVE can alert. The floor affects alerts only — this feed always shows every severity.'
  }
  const label = floor.charAt(0).toUpperCase() + floor.slice(1)
  return `The alert severity floor is ${label}: only ${label}-and-above CVEs alert. The floor affects alerts only — this feed still shows every severity, and lowering the floor never sends alerts for CVEs already seen.`
}

/** ISO instant -> value for <input type="datetime-local"> (local time). */
function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** datetime-local value (local time) -> ISO instant for the API. */
function fromLocalInput(value: string): string | undefined {
  if (!value) return undefined
  const d = new Date(value)
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString()
}

export default function CveWatch() {
  const { hasPermission } = usePermissions()
  const canViewSettings = hasPermission('settings.view')
  const [params, setParams] = useSearchParams()
  const [feed, setFeed] = useState<CveWatchFeedData | null>(null)
  const [knownTerms, setKnownTerms] = useState<string[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [selection, setSelection] = useState<CveWatchSelection>({
    configured: false, catalogue: [], custom: [],
  })
  const [catalogueSearch, setCatalogueSearch] = useState('')
  const [customTerm, setCustomTerm] = useState('')
  const [savingSelection, setSavingSelection] = useState(false)
  const [savedDefaults, setSavedDefaults] = useState<CveWatchFilters | null>(null)
  const [defaultsMessage, setDefaultsMessage] = useState('')
  const [reloadNonce, setReloadNonce] = useState(0)
  const seqRef = useRef(0)
  const defaultsCheckedRef = useRef(false)

  const q = params.get('q') ?? ''
  const exclude = params.get('exclude') ?? ''
  const term = params.get('term') ?? ''
  const severities = (params.get('severities') ?? '').split(',').filter(Boolean)
  const cvssMin = params.get('cvss_min') ?? ''
  const cvssMax = params.get('cvss_max') ?? ''
  const datePreset = params.get('date_preset') ?? 'all'
  const publishedFrom = params.get('published_from') ?? ''
  const publishedTo = params.get('published_to') ?? ''
  const read = params.get('read') ?? 'all'
  const sort = params.get('sort') ?? 'newest'
  const page = Math.max(1, Number(params.get('page')) || 1)
  const perPage = [25, 50, 100].includes(Number(params.get('per_page')))
    ? Number(params.get('per_page')) : 50
  const hasUrlFilters = FILTER_KEYS.some((k) => params.has(k))

  const [qDraft, setQDraft] = useState(q)
  const [excludeDraft, setExcludeDraft] = useState(exclude)
  useEffect(() => { setQDraft(q) }, [q])
  useEffect(() => { setExcludeDraft(exclude) }, [exclude])

  const validationError =
    datePreset === 'custom' && publishedFrom && publishedTo &&
    publishedFrom > publishedTo
      ? 'The custom range start must not be after its end.'
      : cvssMin !== '' && cvssMax !== '' && Number(cvssMin) > Number(cvssMax)
        ? 'The minimum CVSS score must not be greater than the maximum.'
        : ''

  const updateParams = useCallback((updates: Record<string, string>,
    replace = false) => {
    setParams((prev) => {
      const next = new URLSearchParams(prev)
      for (const [k, v] of Object.entries(updates)) {
        if (v === '') next.delete(k)
        else next.set(k, v)
      }
      if (!('page' in updates)) next.delete('page')
      return next
    }, { replace })
  }, [setParams])

  // Debounced keyword commits (replace, so typing does not flood
  // the back-button history).
  useEffect(() => {
    if (qDraft === q) return
    const t = setTimeout(() => updateParams({ q: qDraft }, true), 400)
    return () => clearTimeout(t)
  }, [qDraft, q, updateParams])
  useEffect(() => {
    if (excludeDraft === exclude) return
    const t = setTimeout(() => updateParams({ exclude: excludeDraft }, true), 400)
    return () => clearTimeout(t)
  }, [excludeDraft, exclude, updateParams])

  const paramsKey = params.toString()
  useEffect(() => {
    if (validationError) { setLoading(false); return }
    const seq = ++seqRef.current
    const useDefaults = !hasUrlFilters && !defaultsCheckedRef.current
    setLoading(true)
    void (async () => {
      try {
        const data = useDefaults
          ? await getCveWatchFeed({
              limit: perPage, offset: 0, apply_defaults: true,
              tz_offset_minutes: -new Date().getTimezoneOffset(),
            })
          : await getCveWatchFeed({
              limit: perPage,
              offset: (page - 1) * perPage,
              q: q || undefined,
              exclude: exclude || undefined,
              term: term || undefined,
              severities: severities.join(',') || undefined,
              cvss_min: cvssMin === '' ? undefined : Number(cvssMin),
              cvss_max: cvssMax === '' ? undefined : Number(cvssMax),
              date_preset: datePreset,
              published_from: datePreset === 'custom'
                ? fromLocalInput(publishedFrom) : undefined,
              published_to: datePreset === 'custom'
                ? fromLocalInput(publishedTo) : undefined,
              read,
              sort,
              tz_offset_minutes: -new Date().getTimezoneOffset(),
            })
        if (seq !== seqRef.current) return
        setFeed(data)
        if (data.selection) setSelection(data.selection)
        setSavedDefaults(data.filter_defaults ?? null)
        setError('')
        if (data.terms.length > 0) {
          setKnownTerms((prev) => Array.from(new Set([...prev, ...data.terms])))
        }
        if (useDefaults) {
          defaultsCheckedRef.current = true
          if (data.defaults_applied && data.filters) {
            // Show the applied defaults in the URL/controls.
            const f = data.filters
            const next = new URLSearchParams()
            if (f.q) next.set('q', f.q)
            if (f.exclude) next.set('exclude', f.exclude)
            if (f.term) next.set('term', f.term)
            if (f.severities.length) next.set('severities', f.severities.join(','))
            if (f.cvss_min !== null) next.set('cvss_min', String(f.cvss_min))
            if (f.cvss_max !== null) next.set('cvss_max', String(f.cvss_max))
            next.set('date_preset', f.date_preset)
            if (f.published_from) next.set('published_from', toLocalInput(f.published_from))
            if (f.published_to) next.set('published_to', toLocalInput(f.published_to))
            next.set('read', f.read)
            next.set('sort', f.sort)
            setParams(next, { replace: true })
          }
        }
      } catch (err) {
        if (seq !== seqRef.current) return
        setError(getErrorMessage(err))
      } finally {
        if (seq === seqRef.current) setLoading(false)
      }
    })()
    // paramsKey captures every filter value above.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paramsKey, reloadNonce, validationError])

  async function saveSelection(next: CveWatchSelection) {
    setSelection(next)
    setSavingSelection(true)
    try {
      const res = await saveCveWatchSelection(next)
      setSelection(res.selection)
      setReloadNonce((n) => n + 1)
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setSavingSelection(false)
    }
  }

  function toggleCatalogue(id: string) {
    const catalogue = selection.catalogue.includes(id)
      ? selection.catalogue.filter((x) => x !== id)
      : [...selection.catalogue, id]
    void saveSelection({ ...selection, configured: true, catalogue })
  }

  function currentFilters(): CveWatchFilters {
    return {
      q, exclude, term, severities,
      cvss_min: cvssMin === '' ? null : Number(cvssMin),
      cvss_max: cvssMax === '' ? null : Number(cvssMax),
      date_preset: datePreset,
      published_from: datePreset === 'custom'
        ? (fromLocalInput(publishedFrom) ?? null) : null,
      published_to: datePreset === 'custom'
        ? (fromLocalInput(publishedTo) ?? null) : null,
      read, sort,
    }
  }

  async function saveDefaults() {
    try {
      const res = await saveCveWatchFilterDefaults(currentFilters())
      setSavedDefaults(res.filter_defaults)
      setDefaultsMessage('Saved as your default filters. They apply to the header list and when you open this page without filters in the address.')
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  async function clearDefaults() {
    try {
      await saveCveWatchFilterDefaults(null)
      setSavedDefaults(null)
      setDefaultsMessage('Your saved default filters have been cleared.')
    } catch (err) {
      setError(getErrorMessage(err))
    }
  }

  function clearFilters() {
    // Explicit all/newest so saved defaults do not re-apply.
    setParams(new URLSearchParams({ date_preset: 'all', sort: 'newest' }))
  }

  function resetToDefaults() {
    defaultsCheckedRef.current = false
    setParams(new URLSearchParams())
    setReloadNonce((n) => n + 1)
  }

  const catalogue = feed?.catalogue ?? []
  const visibleCatalogue = catalogue.filter((entry) =>
    `${entry.label} ${entry.category}`.toLowerCase()
      .includes(catalogueSearch.trim().toLowerCase()))
  const catalogueGroups = Array.from(
    new Set(visibleCatalogue.map((entry) => entry.category)))

  const filtered = q !== '' || exclude !== '' || term !== '' ||
    severities.length > 0 || cvssMin !== '' || cvssMax !== '' ||
    datePreset !== 'all' || read !== 'all'
  const empty = feed && feed.total === 0
    ? cveWatchEmptyState(feed, filtered) : null
  const lastChecked = formatCveDateTime(cveWatchLastChecked(feed))
  const totalAll = feed?.total_all ?? feed?.total ?? 0
  const rangeStart = feed && feed.items.length > 0
    ? (page - 1) * perPage + 1 : 0
  const rangeEnd = feed ? (page - 1) * perPage + feed.items.length : 0
  const termOptions = Array.from(new Set([...knownTerms, ...(term ? [term] : [])]))

  return (
    <div>
      <PageHeader
        title="CVE watch"
        sub="New CVEs matching your watched vendors and products."
        actions={<HelpGuideLink guideId="cve-watch" />}
      />

      <Card className="mb-4">
        <div className="p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">Vendors & technologies</h2>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                {selection.configured
                  ? `Showing only CVEs related to your ${selection.catalogue.length + selection.custom.length} selected ${selection.catalogue.length + selection.custom.length === 1 ? 'item' : 'items'}.`
                  : 'Choose vendors or technologies and this feed will show only CVEs related to them.'}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="secondary" disabled={savingSelection || visibleCatalogue.length === 0}
                onClick={() => void saveSelection({ ...selection, configured: true, catalogue: Array.from(new Set([...selection.catalogue, ...visibleCatalogue.map((e) => e.id)])) })}>
                Select shown
              </Button>
              <Button type="button" variant="secondary" disabled={savingSelection}
                onClick={() => void saveSelection({ configured: true, catalogue: [], custom: [] })}>
                Clear
              </Button>
              <Button type="button" variant="secondary" disabled={savingSelection}
                onClick={() => void saveSelection({ configured: false, catalogue: [], custom: [] })}>
                Show all watched
              </Button>
            </div>
          </div>
          <div className="mt-4">
            <Field dense label="Search vendors and technologies" htmlFor="cve-catalogue-search">
              <input id="cve-catalogue-search" className={inputCls} value={catalogueSearch}
                onChange={(e) => setCatalogueSearch(e.target.value)}
                placeholder="e.g. Cisco, VMware, WordPress" />
            </Field>
          </div>
          {catalogueGroups.map((group) => (
            <div key={group} className="mt-4">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">{group}</h3>
              <div className="mt-2 flex flex-wrap gap-2">
                {visibleCatalogue.filter((e) => e.category === group).map((entry) => {
                  const selected = selection.catalogue.includes(entry.id)
                  return (
                    <button key={entry.id} type="button" aria-pressed={selected}
                      disabled={savingSelection} onClick={() => toggleCatalogue(entry.id)}
                      className={`rounded-full border px-3 py-1.5 text-sm ${selected ? 'border-teal-600 bg-teal-600 text-white' : 'border-slate-300 hover:border-teal-500 dark:border-slate-600'}`}>
                      {entry.label}
                    </button>
                  )
                })}
              </div>
            </div>
          ))}
          {visibleCatalogue.length === 0 && (
            <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">No catalogue entries match that search. Add it as a custom term below.</p>
          )}
          <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-700">
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-56 flex-1">
                <Field dense label="Custom vendor or technology" htmlFor="cve-custom-term">
                  <input id="cve-custom-term" className={inputCls} value={customTerm}
                    onChange={(e) => setCustomTerm(e.target.value)}
                    placeholder="e.g. Acme VPN" />
                </Field>
              </div>
              <Button type="button" disabled={savingSelection || !customTerm.trim()}
                onClick={() => {
                  const termToAdd = customTerm.trim()
                  setCustomTerm('')
                  void saveSelection({ ...selection, configured: true, custom: [...selection.custom, termToAdd] })
                }}>
                Add custom
              </Button>
            </div>
            {selection.custom.length > 0 && (
              <div className="mt-3 flex flex-wrap gap-2">
                {selection.custom.map((custom) => (
                  <button key={custom} type="button" disabled={savingSelection}
                    aria-label={`Remove ${custom}`}
                    onClick={() => void saveSelection({ ...selection, configured: true, custom: selection.custom.filter((x) => x !== custom) })}
                    className="rounded-full border border-teal-600 bg-teal-600 px-3 py-1.5 text-sm text-white">
                    {custom} ×
                  </button>
                ))}
              </div>
            )}
            <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
              Selections are yours only and are checked nightly. Existing global alert terms are unchanged.
            </p>
          </div>
        </div>
      </Card>

      <Card className="mb-4">
        <div className="p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-semibold">Filters</h2>
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                Published dates and times are shown and filtered in your local time.
                Filters combine with your vendor selection above and are kept in the
                page address, so a filtered view can be shared or bookmarked.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="secondary" onClick={clearFilters}>
                Clear filters
              </Button>
              <Button type="button" variant="secondary" onClick={() => void saveDefaults()}>
                Save as my default
              </Button>
              {savedDefaults && (
                <>
                  <Button type="button" variant="secondary" onClick={resetToDefaults}>
                    Reset to my default
                  </Button>
                  <Button type="button" variant="secondary" onClick={() => void clearDefaults()}>
                    Clear saved default
                  </Button>
                </>
              )}
            </div>
          </div>
          {defaultsMessage && (
            <p className="mt-2 text-sm text-teal-700 dark:text-teal-300">{defaultsMessage}</p>
          )}
          <div className="mt-4 grid gap-4 sm:grid-cols-2 lg:grid-cols-3 [&>*]:min-w-0">
            <Field dense label="Published" htmlFor="cve-date-preset">
              <select id="cve-date-preset" className={inputCls} value={datePreset}
                onChange={(e) => updateParams({
                  date_preset: e.target.value,
                  ...(e.target.value !== 'custom'
                    ? { published_from: '', published_to: '' } : {}),
                })}>
                {DATE_PRESETS.map((o) => (
                  <option key={o.value} value={o.value}>{o.label}</option>
                ))}
              </select>
            </Field>
            {datePreset === 'custom' && (
              <>
                <Field dense label="Published from (local time)" htmlFor="cve-published-from">
                  <input id="cve-published-from" type="datetime-local" className={inputCls}
                    value={publishedFrom}
                    onChange={(e) => updateParams({ published_from: e.target.value })} />
                </Field>
                <Field dense label="Published to (local time)" htmlFor="cve-published-to">
                  <input id="cve-published-to" type="datetime-local" className={inputCls}
                    value={publishedTo}
                    onChange={(e) => updateParams({ published_to: e.target.value })} />
                </Field>
              </>
            )}
            <Field dense label="Keyword search" htmlFor="cve-keywords"
              hint="Comma-separated terms must all match the CVE, description, vendor/product or CPE. Prefix a term with - to exclude it.">
              <input id="cve-keywords" className={inputCls} value={qDraft}
                onChange={(e) => setQDraft(e.target.value)}
                placeholder="e.g. cisco, remote code" />
            </Field>
            <Field dense label="Exclude keywords" htmlFor="cve-exclude"
              hint="Comma-separated terms to hide.">
              <input id="cve-exclude" className={inputCls} value={excludeDraft}
                onChange={(e) => setExcludeDraft(e.target.value)}
                placeholder="e.g. denial of service" />
            </Field>
            <Field dense label="Watched term" htmlFor="cve-watch-term">
              <select id="cve-watch-term" className={inputCls} value={term}
                onChange={(e) => updateParams({ term: e.target.value })}>
                <option value="">All terms</option>
                {termOptions.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </Field>
            <Field dense label="Read state" htmlFor="cve-read-state">
              <select id="cve-read-state" className={inputCls} value={read}
                onChange={(e) => updateParams({ read: e.target.value })}>
                <option value="all">Read and unread</option>
                <option value="unread">Unread only</option>
                <option value="read">Read only</option>
              </select>
            </Field>
            <Field dense label="Sort by" htmlFor="cve-sort">
              <select id="cve-sort" className={inputCls} value={sort}
                onChange={(e) => updateParams({ sort: e.target.value })}>
                <option value="newest">Newest published first</option>
                <option value="oldest">Oldest published first</option>
                <option value="severity">Severity (highest first)</option>
                <option value="cvss">CVSS score (highest first)</option>
              </select>
            </Field>
            <Field dense label="CVSS score at least" htmlFor="cve-cvss-min">
              <input id="cve-cvss-min" type="number" min="0" max="10" step="0.1"
                className={inputCls} value={cvssMin} placeholder="0"
                onChange={(e) => updateParams({ cvss_min: e.target.value }, true)} />
            </Field>
            <Field dense label="CVSS score at most" htmlFor="cve-cvss-max">
              <input id="cve-cvss-max" type="number" min="0" max="10" step="0.1"
                className={inputCls} value={cvssMax} placeholder="10"
                onChange={(e) => updateParams({ cvss_max: e.target.value }, true)} />
            </Field>
          </div>
          <div className="mt-2">
            <span className="mb-1 block text-sm font-medium text-slate-700 dark:text-slate-300">
              Severity
            </span>
            <div className="flex flex-wrap gap-2">
              {SEVERITIES.map((sev) => {
                const selected = severities.includes(sev)
                return (
                  <button key={sev} type="button" aria-pressed={selected}
                    aria-label={`Severity ${sev}`}
                    onClick={() => updateParams({
                      severities: (selected
                        ? severities.filter((x) => x !== sev)
                        : [...severities, sev]).join(','),
                    })}
                    className={`rounded-full border px-3 py-1.5 text-sm capitalize ${selected ? 'border-teal-600 bg-teal-600 text-white' : 'border-slate-300 hover:border-teal-500 dark:border-slate-600'}`}>
                    {sev}
                  </button>
                )
              })}
            </div>
          </div>
          {validationError && (
            <p className="mt-3 text-sm text-red-700 dark:text-red-300" role="alert">
              {validationError}
            </p>
          )}
        </div>
        <div className="border-t border-slate-200 px-4 py-3 text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
          <p>
            {lastChecked ? `Last checked ${lastChecked}. ` : 'Not checked yet — the nightly update checks NVD. '}
            {feed && feed.terms_watched > 0
              ? `Watching ${feed.terms_watched} ${feed.terms_watched === 1 ? 'term' : 'terms'}. `
              : ''}
            {feed ? alertFloorCopy(feed.min_severity) : ''}
          </p>
          <p className="mt-1">
            Matching is by keyword, so a CVE can appear because it merely mentions a watched vendor — check the
            matched term on each row before treating it as relevant. NVD publishing lag plus the nightly check mean
            this is not real-time: it shows what was new since the last check. The unread badge always counts every
            unread CVE for your vendors, whatever these filters show.
          </p>
        </div>
      </Card>

      {error && !feed ? (
        <ErrorBox message={`Could not load the CVE watch feed: ${error}`} onRetry={() => setReloadNonce((n) => n + 1)} />
      ) : loading && !feed ? (
        <div className="space-y-2" aria-label="Loading CVE watch feed">
          <Skeleton className="h-16" />
          <Skeleton className="h-16" />
          <Skeleton className="h-16" />
        </div>
      ) : feed && empty ? (
        <Card>
          <EmptyState
            title={empty.title}
            sub={empty.sub}
            action={
              filtered ? (
                <Button type="button" variant="secondary" onClick={clearFilters}>
                  Clear filters
                </Button>
              ) : empty.settingsLink ? (
                canViewSettings ? (
                  <Link to="/settings" className="text-sm font-medium text-teal-600 hover:underline dark:text-teal-400">
                    Settings → Threat intel
                  </Link>
                ) : (
                  <span className="text-sm text-slate-500 dark:text-slate-400">
                    Ask someone who can open Settings to add vendors under Threat intel.
                  </span>
                )
              ) : undefined
            }
          />
        </Card>
      ) : feed ? (
        <Card>
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 text-sm text-slate-500 dark:border-slate-700 dark:text-slate-400">
            <p>
              {feed.items.length > 0
                ? `Showing ${rangeStart}–${rangeEnd} of ${feed.total} ${feed.total === 1 ? 'CVE' : 'CVEs'}`
                : `Showing 0 of ${feed.total} CVEs`}
              {filtered ? ' matching these filters' : ''}
              {` (${totalAll} for your vendors)`}.
            </p>
            <div className="flex items-center gap-2">
              <label htmlFor="cve-per-page" className="text-xs">Per page</label>
              <select id="cve-per-page" className={inputCls} value={perPage}
                onChange={(e) => updateParams({ per_page: e.target.value })}>
                <option value={25}>25</option>
                <option value={50}>50</option>
                <option value={100}>100</option>
              </select>
              <Button type="button" variant="secondary" disabled={page <= 1 || loading}
                onClick={() => updateParams({ page: String(page - 1) })}>
                Previous
              </Button>
              <span>Page {page}</span>
              <Button type="button" variant="secondary"
                disabled={loading || rangeEnd >= feed.total}
                onClick={() => updateParams({ page: String(page + 1) })}>
                Next
              </Button>
            </div>
          </div>
          {feed.items.length === 0 ? (
            <p className="px-4 py-6 text-sm text-slate-500 dark:text-slate-400">
              No CVEs on this page — go back a page or clear the filters.
            </p>
          ) : (
            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {feed.items.map((item) => (
                <CveWatchRow key={item.cve} item={item} />
              ))}
            </div>
          )}
        </Card>
      ) : null}
      {error && feed && (
        <p className="mt-3 text-sm text-red-700 dark:text-red-300" role="alert">
          Could not refresh the feed: {error}
        </p>
      )}
    </div>
  )
}

/**
 * NetBox write-back site selection (per run): Auto (mapping rule /
 * containing prefix / existing device / configured default), an
 * existing NetBox site from the read-only site list, or a new site
 * name + slug typed here. The choice rides in scope.site, so it is
 * bound into the dry-run diff hash and the apply re-plan. A new site
 * is created only on approved apply in review/assisted mode and
 * queues unresolved in strict mode. "Save as default" additionally
 * stores the site as the configured default (config endpoint);
 * otherwise the choice applies to this run only.
 */
import { useEffect, useState } from 'react'
import { api } from '../api/client'
import { Button } from './ui'

export interface SiteSelectionState {
  mode: 'auto' | 'existing' | 'new'
  netbox_id: number | null
  name: string
  slug: string
  slug_edited: boolean
  save_as_default: boolean
}

export const DEFAULT_SITE_SELECTION: SiteSelectionState = {
  mode: 'auto',
  netbox_id: null,
  name: '',
  slug: '',
  slug_edited: false,
  save_as_default: false,
}

export function slugifySiteName(name: string): string {
  return name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 100)
}

export function buildSiteSelection(
  state: SiteSelectionState,
): Record<string, unknown> {
  if (state.mode === 'auto') return { mode: 'auto' }
  return {
    mode: state.mode,
    netbox_id: state.mode === 'existing' ? state.netbox_id : null,
    name: state.name.trim(),
    slug: state.slug.trim() || slugifySiteName(state.name),
    save_as_default: state.save_as_default,
  }
}

export function validateSiteSelection(
  state: SiteSelectionState,
): string | null {
  if (state.mode === 'auto') return null
  if (state.mode === 'existing' && !state.netbox_id) {
    return 'Choose an existing NetBox site, or switch to Auto / New site.'
  }
  if (!state.name.trim()) return 'Site name is required.'
  if (state.name.trim().length > 100) {
    return 'Site name must be at most 100 characters.'
  }
  const slug = state.slug.trim() || slugifySiteName(state.name)
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) {
    return 'Site slug must be lowercase letters, digits and hyphens.'
  }
  return null
}

export function siteSelectionFromScope(
  raw: unknown,
): SiteSelectionState {
  if (!raw || typeof raw !== 'object') return DEFAULT_SITE_SELECTION
  const site = raw as Record<string, unknown>
  const mode = site.mode === 'existing' || site.mode === 'new'
    ? site.mode
    : 'auto'
  if (mode === 'auto') return DEFAULT_SITE_SELECTION
  return {
    mode,
    netbox_id: typeof site.netbox_id === 'number' ? site.netbox_id : null,
    name: String(site.name ?? ''),
    slug: String(site.slug ?? ''),
    slug_edited: true,
    save_as_default: Boolean(site.save_as_default),
  }
}

interface SiteOption {
  id: number
  name: string | null
  slug: string | null
}

const inputCls =
  'w-full rounded-md border border-slate-300 bg-transparent px-2 py-1.5 text-sm dark:border-slate-700'
const labelCls = 'block text-xs font-medium text-slate-500 dark:text-slate-400'

export default function NetBoxSiteSelect({
  value,
  onChange,
  defaultSiteName,
  useDefaultSite,
  busy,
  onSaveDefault,
}: {
  value: SiteSelectionState
  onChange: (next: SiteSelectionState) => void
  defaultSiteName: string
  useDefaultSite: boolean
  busy: boolean
  onSaveDefault: () => Promise<void>
}) {
  const [sites, setSites] = useState<SiteOption[]>([])
  const [sitesError, setSitesError] = useState('')
  const [sitesLoaded, setSitesLoaded] = useState(false)

  useEffect(() => {
    api
      .get<{ sites: SiteOption[]; error: string | null }>(
        '/netbox/writeback/sites',
      )
      .then((r) => {
        setSites(r.sites ?? [])
        setSitesError(r.error ?? '')
      })
      .catch(() => setSitesError('Could not list existing NetBox sites.'))
      .finally(() => setSitesLoaded(true))
  }, [])

  const set = (patch: Partial<SiteSelectionState>) =>
    onChange({ ...value, ...patch })
  const error = validateSiteSelection(value)

  return (
    <div className="space-y-3 text-sm">
      <p className="text-slate-500 dark:text-slate-400">
        Site for this write-back run. <strong>Auto</strong> keeps the
        current behaviour (mapping rule, containing prefix, existing
        device, then{' '}
        {defaultSiteName
          ? `the configured default site “${defaultSiteName}”${useDefaultSite ? '' : ' (currently not used for unmapped devices)'}`
          : 'no configured default site'}
        ). Choosing a site here overrides that for every candidate in
        the run — existing devices planned into a different site show
        a site change in the dry-run diff. The choice is bound into
        the approved diff hash.
      </p>
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        <label>
          <span className={labelCls}>Site</span>
          <select
            className={inputCls}
            value={value.mode}
            disabled={busy}
            onChange={(e) =>
              set({
                mode: e.target.value as SiteSelectionState['mode'],
                save_as_default:
                  e.target.value === 'auto' ? false : value.save_as_default,
              })
            }
          >
            <option value="auto">Auto (mapping / prefix / default)</option>
            <option value="existing">Existing NetBox site…</option>
            <option value="new">New site…</option>
          </select>
        </label>
        {value.mode === 'existing' && (
          <label>
            <span className={labelCls}>Existing NetBox site</span>
            <select
              className={inputCls}
              value={value.netbox_id ?? ''}
              disabled={busy || !sitesLoaded}
              onChange={(e) => {
                const site = sites.find(
                  (s) => s.id === Number(e.target.value),
                )
                if (site) {
                  set({
                    netbox_id: site.id,
                    name: site.name ?? '',
                    slug: site.slug ?? '',
                    slug_edited: true,
                  })
                }
              }}
            >
              <option value="">
                {sitesLoaded ? 'Choose a site…' : 'Loading sites…'}
              </option>
              {sites.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name} ({s.slug})
                </option>
              ))}
            </select>
          </label>
        )}
        {value.mode === 'new' && (
          <>
            <label>
              <span className={labelCls}>New site name</span>
              <input
                className={inputCls}
                value={value.name}
                disabled={busy}
                placeholder="e.g. Home"
                onChange={(e) =>
                  set({
                    name: e.target.value,
                    slug: value.slug_edited
                      ? value.slug
                      : slugifySiteName(e.target.value),
                  })
                }
              />
            </label>
            <label>
              <span className={labelCls}>New site slug</span>
              <input
                className={inputCls}
                value={value.slug}
                disabled={busy}
                placeholder="e.g. home"
                onChange={(e) =>
                  set({ slug: e.target.value, slug_edited: true })
                }
              />
            </label>
          </>
        )}
      </div>
      {value.mode === 'existing' && sitesError && (
        <p className="text-amber-700 dark:text-amber-300">{sitesError}</p>
      )}
      {value.mode === 'existing' && sitesLoaded && !sitesError
        && sites.length === 0 && (
          <p className="text-slate-500 dark:text-slate-400">
            NetBox has no sites yet — choose “New site…” to name one.
          </p>
        )}
      {value.mode === 'new' && (
        <p className="text-slate-500 dark:text-slate-400">
          The dry-run diff shows this site as <strong>create</strong>{' '}
          (or no-op if it already exists with this name and slug).
          It is created in NetBox only when you approve and apply the
          diff in review/assisted mode; in strict mode it queues
          unresolved instead. A name/slug that clashes with a
          different existing site also queues — MosNIC never
          substitutes a site silently.
        </p>
      )}
      {value.mode !== 'auto' && (
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              className="h-4 w-4 accent-teal-600"
              checked={value.save_as_default}
              disabled={busy}
              onChange={(e) => set({ save_as_default: e.target.checked })}
            />
            Also save as the default site (otherwise this run only)
          </label>
          <Button
            variant="secondary"
            disabled={busy || Boolean(error)}
            onClick={() => void onSaveDefault()}
          >
            Save as default site now
          </Button>
        </div>
      )}
      {error && value.mode !== 'auto' && (
        <p className="text-red-600 dark:text-red-400">{error}</p>
      )}
    </div>
  )
}

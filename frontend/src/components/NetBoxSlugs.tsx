/**
 * NetBox write-back slug overrides (1.35.9): one card to add
 * name+slug for the supporting catalogue objects, applied to the
 * whole run at once — plain Dry-run, scoped dry-run and the saved
 * schedule snapshot. Tag/tenant/role apply to every candidate;
 * manufacturer/device-type/platform set the placeholder used only
 * when discovery has no evidence. Empty = untouched (configured
 * settings apply). The site row is the same scope.site choice as
 * the Site card, edited here in place — never a second copy.
 * Choices ride in scope.slugs, bound into the diff hash.
 */
import { Button } from './ui'
import { slugifySiteName, type SiteSelectionState } from './NetBoxSiteSelect'

export type SlugKind =
  | 'tag' | 'tenant' | 'role' | 'manufacturer' | 'device_type' | 'platform'

export interface SlugFieldState {
  name: string
  slug: string
  slug_edited: boolean
}

export interface SlugOverridesState {
  tag: SlugFieldState
  tenant: SlugFieldState
  role: SlugFieldState
  manufacturer: SlugFieldState
  device_type: SlugFieldState
  platform: SlugFieldState
  save_as_defaults: boolean
}

const emptyField = (): SlugFieldState => ({ name: '', slug: '', slug_edited: false })

export const DEFAULT_SLUG_OVERRIDES: SlugOverridesState = {
  tag: emptyField(), tenant: emptyField(), role: emptyField(),
  manufacturer: emptyField(), device_type: emptyField(),
  platform: emptyField(), save_as_defaults: false,
}

export const SLUG_KINDS: { kind: SlugKind; label: string; hint: string }[] = [
  { kind: 'tag', label: 'Tag', hint: 'Union-applied to every object in the run.' },
  { kind: 'tenant', label: 'Tenant', hint: 'Applied to every candidate. Empty = no tenant invented.' },
  { kind: 'role', label: 'Role', hint: 'Applied to every device, overriding hints/rules/default.' },
  { kind: 'manufacturer', label: 'Manufacturer (placeholder)', hint: 'Only when discovery has no manufacturer evidence.' },
  { kind: 'device_type', label: 'Device type (placeholder)', hint: 'Only when discovery has no model evidence.' },
  { kind: 'platform', label: 'Platform (placeholder)', hint: 'Only when discovery has no platform evidence.' },
]

export function hasSlugOverrides(state: SlugOverridesState): boolean {
  return SLUG_KINDS.some(({ kind }) => state[kind].name.trim() !== '')
}

export function buildSlugOverrides(
  state: SlugOverridesState,
): Record<string, unknown> {
  const out: Record<string, unknown> = {
    save_as_defaults: state.save_as_defaults,
  }
  for (const { kind } of SLUG_KINDS) {
    const field = state[kind]
    if (field.name.trim()) {
      out[kind] = {
        name: field.name.trim(),
        slug: field.slug.trim() || slugifySiteName(field.name),
      }
    }
  }
  return out
}

export function validateSlugOverrides(
  state: SlugOverridesState,
): string | null {
  for (const { kind, label } of SLUG_KINDS) {
    const field = state[kind]
    if (!field.name.trim()) {
      if (field.slug.trim()) return `${label}: enter a name with the slug, or clear the slug.`
      continue
    }
    if (field.name.trim().length > 100) {
      return `${label} name must be at most 100 characters.`
    }
    const slug = field.slug.trim() || slugifySiteName(field.name)
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(slug)) {
      return `${label} slug must be lowercase letters, digits and hyphens.`
    }
  }
  return null
}

export function slugOverridesFromScope(raw: unknown): SlugOverridesState {
  const out: SlugOverridesState = {
    tag: emptyField(), tenant: emptyField(), role: emptyField(),
    manufacturer: emptyField(), device_type: emptyField(),
    platform: emptyField(), save_as_defaults: false,
  }
  if (!raw || typeof raw !== 'object') return out
  const slugs = raw as Record<string, unknown>
  for (const { kind } of SLUG_KINDS) {
    const entry = slugs[kind] as Record<string, unknown> | undefined
    if (entry && typeof entry === 'object') {
      out[kind] = {
        name: String(entry.name ?? ''),
        slug: String(entry.slug ?? ''),
        slug_edited: true,
      }
    }
  }
  out.save_as_defaults = Boolean(slugs.save_as_defaults)
  return out
}

/** Config-endpoint payload for "save as defaults" (only set fields). */
export function slugDefaultsPayload(
  state: SlugOverridesState,
): Record<string, string> {
  const keys: Record<SlugKind, [string, string]> = {
    tag: ['netbox_writeback_tag_name', 'netbox_writeback_tag_slug'],
    tenant: ['netbox_writeback_default_tenant_name', 'netbox_writeback_default_tenant_slug'],
    role: ['netbox_writeback_default_role_name', 'netbox_writeback_default_role_slug'],
    manufacturer: ['netbox_writeback_placeholder_manufacturer', 'netbox_writeback_placeholder_manufacturer_slug'],
    device_type: ['netbox_writeback_placeholder_device_type', 'netbox_writeback_placeholder_device_type_slug'],
    platform: ['netbox_writeback_placeholder_platform', 'netbox_writeback_placeholder_platform_slug'],
  }
  const out: Record<string, string> = {}
  for (const { kind } of SLUG_KINDS) {
    const field = state[kind]
    if (field.name.trim()) {
      out[keys[kind][0]] = field.name.trim()
      out[keys[kind][1]] = field.slug.trim() || slugifySiteName(field.name)
    }
  }
  return out
}

const inputCls =
  'w-full rounded-md border border-slate-300 bg-transparent px-2 py-1.5 text-sm dark:border-slate-700'
const labelCls = 'block text-xs font-medium text-slate-500 dark:text-slate-400'

export default function NetBoxSlugs({
  value,
  onChange,
  defaults,
  siteSelection,
  onSiteChange,
  busy,
  onSaveDefaults,
}: {
  value: SlugOverridesState
  onChange: (next: SlugOverridesState) => void
  defaults: Partial<Record<SlugKind, string>>
  siteSelection: SiteSelectionState
  onSiteChange: (next: SiteSelectionState) => void
  busy: boolean
  onSaveDefaults: () => Promise<void>
}) {
  const error = validateSlugOverrides(value)
  const setField = (kind: SlugKind, patch: Partial<SlugFieldState>) =>
    onChange({ ...value, [kind]: { ...value[kind], ...patch } })

  return (
    <div className="space-y-3 text-sm">
      <p className="text-slate-500 dark:text-slate-400">
        Add NetBox names/slugs here and they apply to the{' '}
        <strong>whole run at once</strong> — the plain Dry-run, the
        scoped dry-run below and a saved schedule. Leave a row empty
        to keep the configured setting. Slugs fill in from the name
        and can be edited. An exact existing object is a no-op; a
        name/slug clashing with a different existing object queues
        unresolved — MosNIC never renames NetBox objects. Missing
        objects are created only on approved apply in
        review/assisted mode and queue in strict mode.
      </p>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
          <span className={labelCls}>Site (from the Site card)</span>
          {siteSelection.mode === 'auto' && (
            <p className="mt-1 text-slate-500 dark:text-slate-400">
              Auto (mapping / prefix / default) — choose an existing
              or new site in the Site card to set its slug here.
            </p>
          )}
          {siteSelection.mode === 'existing' && (
            <p className="mt-1">
              {siteSelection.name || '—'}{' '}
              <span className="text-slate-500">({siteSelection.slug || '—'}, existing NetBox site)</span>
            </p>
          )}
          {siteSelection.mode === 'new' && (
            <div className="mt-1 grid gap-2 sm:grid-cols-2">
              <label>
                <span className={labelCls}>Site name</span>
                <input
                  className={inputCls} value={siteSelection.name} disabled={busy}
                  onChange={(e) => onSiteChange({
                    ...siteSelection, name: e.target.value,
                    slug: siteSelection.slug_edited
                      ? siteSelection.slug
                      : slugifySiteName(e.target.value),
                  })}
                />
              </label>
              <label>
                <span className={labelCls}>Site slug</span>
                <input
                  className={inputCls} value={siteSelection.slug} disabled={busy}
                  onChange={(e) => onSiteChange({
                    ...siteSelection, slug: e.target.value, slug_edited: true,
                  })}
                />
              </label>
            </div>
          )}
        </div>
        {SLUG_KINDS.map(({ kind, label, hint }) => (
          <div key={kind} className="rounded-lg border border-slate-200 p-3 dark:border-slate-800">
            <div className="grid gap-2 sm:grid-cols-2">
              <label>
                <span className={labelCls}>{label} name</span>
                <input
                  className={inputCls} value={value[kind].name} disabled={busy}
                  placeholder={defaults[kind] || 'Leave empty to keep setting'}
                  onChange={(e) => setField(kind, {
                    name: e.target.value,
                    slug: value[kind].slug_edited
                      ? value[kind].slug
                      : slugifySiteName(e.target.value),
                  })}
                />
              </label>
              <label>
                <span className={labelCls}>{label} slug</span>
                <input
                  className={inputCls} value={value[kind].slug} disabled={busy}
                  placeholder="auto from name"
                  onChange={(e) => setField(kind, {
                    slug: e.target.value, slug_edited: true,
                  })}
                />
              </label>
            </div>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{hint}</p>
          </div>
        ))}
      </div>
      {hasSlugOverrides(value) && (
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2">
            <input
              type="checkbox" className="h-4 w-4 accent-teal-600"
              checked={value.save_as_defaults} disabled={busy}
              onChange={(e) => onChange({ ...value, save_as_defaults: e.target.checked })}
            />
            Also save as defaults (otherwise this run only)
          </label>
          <Button variant="secondary" disabled={busy || Boolean(error)}
            onClick={() => void onSaveDefaults()}>
            Save slugs as defaults now
          </Button>
        </div>
      )}
      {error && <p className="text-red-600 dark:text-red-400">{error}</p>}
    </div>
  )
}

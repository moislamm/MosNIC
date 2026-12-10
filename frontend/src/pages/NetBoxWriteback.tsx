import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { api, getErrorMessage } from '../api/client'
import { Badge, Button, Card, CollapseToggle, EmptyState, ErrorBox } from '../components/ui'
import NetBoxObjectTypes, { objectTypeLabel } from '../components/NetBoxObjectTypes'
import NetBoxScope, { buildScope, DEFAULT_SCOPE, type ScopeState } from '../components/NetBoxScope'
import NetBoxSiteSelect, {
  buildSiteSelection,
  DEFAULT_SITE_SELECTION,
  validateSiteSelection,
  type SiteSelectionState,
} from '../components/NetBoxSiteSelect'
import NetBoxSlugs, {
  buildSlugOverrides,
  DEFAULT_SLUG_OVERRIDES,
  hasSlugOverrides,
  slugDefaultsPayload,
  validateSlugOverrides,
  type SlugOverridesState,
} from '../components/NetBoxSlugs'
import NetBoxSchedule from '../components/NetBoxSchedule'
import { useCollapsedCards } from '../components/collapsibleCards'

/** NetBox write-back tab (1.35.0; site selection, slug overrides,
 *  scheduled run and collapsible/searchable cards 1.35.9): status,
 *  preflight, dry-run diff, unresolved queue and approved apply.
 *  Off by default; dry-run only reads NetBox. Apply needs the exact
 *  diff hash shown here. Cards collapse/expand (remembered per
 *  browser, like System Settings) and the page search filters to
 *  matching cards without losing form state. */

export interface WritebackStatus {
  enabled: boolean
  mode: 'review' | 'assisted' | 'strict'
  configured: boolean
  url: string | null
  has_write_token: boolean
  tag_name: string
  tag_slug: string
  default_site_name: string
  default_site_slug?: string
  use_default_site: boolean
  default_tenant_name?: string
  default_tenant_slug?: string
  default_role_name?: string
  default_role_slug?: string
  placeholder_manufacturer?: string
  placeholder_device_type?: string
  placeholder_platform?: string
  neighbour_creation: boolean
  prefix_bootstrap: boolean
  cable_creation?: boolean
  auto_apply: boolean
  object_types?: string[]
  object_types_configured?: boolean
  effective_object_types?: string[]
  auto_included_object_types?: string[]
  unresolved_open: number
  object_links: number
  scope_presets?: number
  schedule?: { enabled?: boolean; auto_apply?: boolean; next_run_local?: string | null }
  latest_run: { id: string; status: string; counts: Record<string, number> } | null
}

export interface WritebackItem {
  id?: string
  object_type: string
  mosnic_key: string
  name: string | null
  action: string
  status?: string
  reason: string | null
  reason_code: string | null
  actions: string[]
  candidates: { id: number; name?: string }[]
  field_changes: { field: string; old: unknown; new: unknown }[]
  netbox_id: number | null
}

interface WritebackRun {
  id: string
  status: string
  diff_hash: string
  counts: Record<string, number>
  config?: {
    effective_object_types?: string[]
    scope_summary?: { site_label?: string; slugs_label?: string }
    scope?: { site?: { mode?: string; name?: string; slug?: string } } | null
  }
  items?: WritebackItem[]
}

export function isValidSlug(value: string): boolean {
  return /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(value)
}

const COLLAPSED_KEY = 'mosnic.netboxWritebackCollapsed'

type CardId = 'overview' | 'what' | 'site' | 'slugs' | 'scope' | 'schedule' | 'diff' | 'unresolved'

const DEFAULT_COLLAPSED: Record<CardId, boolean> = {
  overview: false, what: true, site: false, slugs: false,
  scope: false, schedule: true, diff: false, unresolved: false,
}


export default function NetBoxWriteback() {
  const [status, setStatus] = useState<WritebackStatus | null>(null)
  const [run, setRun] = useState<WritebackRun | null>(null)
  const [unresolved, setUnresolved] = useState<WritebackItem[]>([])
  const [preflight, setPreflight] = useState<string>('')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [siteSelection, setSiteSelection] =
    useState<SiteSelectionState>(DEFAULT_SITE_SELECTION)
  const [slugOverrides, setSlugOverrides] =
    useState<SlugOverridesState>(DEFAULT_SLUG_OVERRIDES)
  const [scopeState, setScopeState] = useState<ScopeState>(DEFAULT_SCOPE)
  const [search, setSearch] = useState('')
  const { isCollapsed, setCardCollapsed, setAllCollapsed } =
    useCollapsedCards(COLLAPSED_KEY, DEFAULT_COLLAPSED)
  const siteError = validateSiteSelection(siteSelection)
  const slugError = validateSlugOverrides(slugOverrides)
  const selectionError = siteError ?? slugError

  const load = useCallback(async () => {
    const s = await api.get<WritebackStatus>('/netbox/writeback/status')
    setStatus(s)
    const u = await api.get<{ items: WritebackItem[] }>('/netbox/writeback/unresolved')
    setUnresolved(u.items ?? [])
  }, [])

  useEffect(() => {
    load().catch((e) => setError(getErrorMessage(e)))
  }, [load])

  async function saveSiteAsDefault() {
    const site = buildSiteSelection(siteSelection)
    await api.put('/netbox/writeback/config', {
      netbox_writeback_default_site_name: site.name,
      netbox_writeback_default_site_slug: site.slug,
      netbox_writeback_use_default_site: true,
    })
    setNotice(
      `Default site saved: ${String(site.name)} (${String(site.slug)}). ` +
        'Auto runs will use it for unmapped devices.',
    )
    await load()
  }

  async function saveSlugsAsDefaults() {
    await api.put('/netbox/writeback/config', slugDefaultsPayload(slugOverrides))
    setNotice('Slug defaults saved. Future runs use them unless overridden here.')
    await load()
  }

  async function maybeSaveDefaults() {
    if (siteSelection.mode !== 'auto' && siteSelection.save_as_default) {
      await saveSiteAsDefault()
    }
    if (hasSlugOverrides(slugOverrides) && slugOverrides.save_as_defaults) {
      await saveSlugsAsDefaults()
    }
  }

  async function act(label: string, fn: () => Promise<void>) {
    setBusy(label)
    setError('')
    setNotice('')
    try {
      await fn()
    } catch (e) {
      setError(getErrorMessage(e))
    } finally {
      setBusy('')
    }
  }

  const query = search.trim().toLowerCase()
  const cards = useMemo(() => {
    const objectLabels = (status?.effective_object_types ?? [])
      .map(objectTypeLabel).join(' ')
    const defs: { id: CardId; title: string; sub: string; search: string; show: boolean }[] = [
      {
        id: 'overview', title: 'NetBox write-back',
        sub: 'SNMP/CDP/LLDP discoveries and scoped scan IP inventory → NetBox devices, interfaces, modules, platforms and IPs. Review-first; nothing is ever deleted.',
        search: `overview status preflight dry-run enabled mode tag ${status?.tag_name ?? ''} ${status?.tag_slug ?? ''} default site ${status?.default_site_name ?? ''} ${objectLabels} unresolved links`,
        show: true,
      },
      {
        id: 'what', title: 'What to write back',
        sub: 'Object-type filter for discoveries/inventory. Prerequisites are auto-included; saving is immediate and the next dry-run uses the new selection.',
        search: `object types filter devices interfaces ip addresses prefixes vlans modules platforms neighbours cables supporting presets ${objectLabels}`,
        show: Boolean(status),
      },
      {
        id: 'site', title: 'Site',
        sub: 'Which NetBox site this write-back run lands in — Auto, an existing site, or a new site name. Applies to the plain Dry-run and the scoped dry-run below.',
        search: `site auto existing new slug default mapping prefix ${siteSelection.name} ${siteSelection.slug} ${status?.default_site_name ?? ''}`,
        show: true,
      },
      {
        id: 'slugs', title: 'Slugs',
        sub: 'Add NetBox names/slugs for tag, site, tenant, role and the manufacturer/device-type/platform placeholders — applied to the whole run at once.',
        search: `slugs slug tag tenant role manufacturer device type platform placeholder name save defaults ${Object.values(slugOverrides).map((f) => (typeof f === 'object' ? `${f.name} ${f.slug}` : '')).join(' ')} ${siteSelection.name} ${siteSelection.slug}`,
        show: true,
      },
      {
        id: 'scope', title: 'Scan IP inventory scope',
        sub: 'Date/time, IP, range and subnet filters over scan-discovered inventory, with preview and saved presets. Dry-run binds this exact scope into the diff hash.',
        search: `scope scan ip inventory subnet cidr range include exclude date preset preview candidates vendor hostname alive object types ${scopeState.include} ${scopeState.exclude} ${scopeState.hostname_contains}`,
        show: true,
      },
      {
        id: 'schedule', title: 'Scheduled run',
        sub: 'Run write-back on a schedule from a saved snapshot of these selections. Off and dry-run only by default.',
        search: `schedule scheduled cron daily weekly monthly hourly interval timezone auto-apply run now next last history snapshot ${status?.schedule?.enabled ? 'enabled' : 'disabled'}`,
        show: true,
      },
      {
        id: 'diff', title: run ? `Dry-run diff (${run.status})` : 'Dry-run diff',
        sub: run
          ? `create ${run.counts.create ?? 0} · update ${run.counts.update ?? 0} · no-op ${run.counts.noop ?? 0} · unresolved ${run.counts.unresolved ?? 0} · conflict ${run.counts.conflict ?? 0} · held ${run.counts.held ?? 0} · site: ${run.config?.scope_summary?.site_label ?? 'Auto (mapping / prefix / default)'} · slugs: ${run.config?.scope_summary?.slugs_label ?? 'Configured defaults'} · object types: ${(run.config?.effective_object_types ?? []).map(objectTypeLabel).join(', ') || 'all'}`
          : '',
        search: `dry-run diff create update noop unresolved conflict held apply hash approve ${(run?.items ?? []).map((i) => `${i.object_type} ${i.name ?? ''} ${i.action}`).join(' ')}`,
        show: Boolean(run),
      },
      {
        id: 'unresolved', title: 'Unresolved queue',
        sub: 'Exact missing/ambiguous dependencies. Resolve, then dry-run again.',
        search: `unresolved queue missing ambiguous resolve map ignore ${unresolved.map((i) => `${i.object_type} ${i.name ?? ''} ${i.reason ?? ''}`).join(' ')}`,
        show: true,
      },
    ]
    return defs.filter((d) => d.show)
  }, [status, siteSelection, slugOverrides, scopeState, run, unresolved])

  const matching = query
    ? cards.filter((c) => {
        const haystack = `${c.title} ${c.sub} ${c.search}`.toLowerCase()
        return query.split(/\s+/).every((word) => haystack.includes(word))
      })
    : cards

  if (!status && !error) return <Card className="p-5">Loading write-back status…</Card>

  function renderCard(id: CardId, body: ReactNode) {
    const def = cards.find((c) => c.id === id)
    if (!def || !matching.some((c) => c.id === id)) return null
    const cardCollapsed = query ? false : isCollapsed(id)
    return (
      <Card key={id} className={`mb-4 p-5 ${query ? 'ring-2 ring-teal-500' : ''}`}>
        <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="flex items-start gap-2">
            <CollapseToggle
              collapsed={cardCollapsed}
              label={def.title}
              onToggle={() => setCardCollapsed(id, !isCollapsed(id))}
            />
            <div>
              <h3 className="text-base font-semibold">
                {def.title}
                {query && (
                  <span className="ml-2 align-middle"><Badge color="teal">Match</Badge></span>
                )}
              </h3>
              {def.sub && <p className="mt-0.5 text-sm text-slate-500 dark:text-slate-400">{def.sub}</p>}
            </div>
          </div>
        </div>
        {!cardCollapsed && <div id={`netbox-card-${id}`} role="region" aria-label={def.title}>{body}</div>}
      </Card>
    )
  }

  return (
    <div>
      {error && <ErrorBox message={error} />}
      {notice && <p className="mb-4 text-sm text-teal-700 dark:text-teal-300">{notice}</p>}
      <div className="mb-4 flex flex-wrap items-end gap-2">
        <label className="min-w-56 flex-1">
          <span className="block text-xs font-medium text-slate-500 dark:text-slate-400">
            Search this page
          </span>
          <input
            type="search"
            className="w-full rounded-md border border-slate-300 bg-transparent px-2 py-1.5 text-sm dark:border-slate-700"
            placeholder="e.g. slug, tenant, schedule, preset, unresolved…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Escape') setSearch('') }}
            aria-label="Search write-back cards"
          />
        </label>
        <Button variant="secondary" onClick={() => setAllCollapsed(false)}>Expand all</Button>
        <Button variant="secondary" onClick={() => setAllCollapsed(true)}>Collapse all</Button>
        {query && (
          <Button variant="ghost" onClick={() => setSearch('')}>Clear search</Button>
        )}
      </div>
      <p className="mb-4 text-sm text-slate-500 dark:text-slate-400" aria-live="polite">
        {query
          ? `${matching.length} card(s) match “${search.trim()}” — matching cards are expanded; your entries are kept. Clear the search to restore the previous layout.`
          : 'Cards collapse/expand and are remembered in this browser.'}
      </p>
      {query && matching.length === 0 && (
        <Card className="mb-4 p-5">
          <EmptyState title="No cards match" sub="Try “slug”, “site”, “schedule” or “preset”, or clear the search." />
        </Card>
      )}
      {renderCard('overview', (
        <div className="space-y-2 p-5 text-sm">
          {status && !status.enabled && (
            <p>
              <Badge color="amber">Off</Badge> Write-back is disabled. Preflight and dry-run only read
              NetBox; applying needs it enabled in{' '}
              <Link className="text-teal-600 hover:underline" to="/settings">System settings → NetBox</Link>.
            </p>
          )}
          {status?.enabled && (
            <p>
              <Badge color="green">On</Badge> Mode <strong>{status.mode}</strong>
              {status.mode === 'review' ? ' — apply requires approving the exact dry-run diff.' : ''}
              {status.mode === 'strict' ? ' — existing catalogue objects only.' : ''}
            </p>
          )}
          {status && !status.configured && (
            <p>Not configured: set a NetBox URL and a separate write token in System settings → NetBox.</p>
          )}
          {status && (
            <p className="text-slate-500 dark:text-slate-400">
              Tag “{status.tag_name}” ({status.tag_slug}, union-applied) ·{' '}
              {status.default_site_name
                ? `default site ${status.default_site_name}${status.use_default_site ? '' : ' (not used for unmapped devices)'}`
                : 'no default site'}{' '}
              · writing back{' '}
              {(status.effective_object_types ?? []).map(objectTypeLabel).join(', ') || 'nothing'}
              {(status.auto_included_object_types ?? []).length > 0
                ? ` (auto-included: ${(status.auto_included_object_types ?? []).map(objectTypeLabel).join(', ')})`
                : ''}{' '}
              · {status.object_links} stored NetBox link(s) ·{' '}
              {status.unresolved_open} unresolved
              {status.schedule
                ? ` · schedule ${status.schedule.enabled ? `on, next ${status.schedule.next_run_local ?? '—'}` : 'off'}${status.schedule.auto_apply ? ', auto-apply on' : ', dry-run only'}`
                : ''}
              {status.latest_run
                ? ` · last run ${status.latest_run.status} (${JSON.stringify(status.latest_run.counts)})`
                : ' · no runs yet'}
            </p>
          )}
          <div className="flex flex-wrap gap-2 pt-2">
            <Button
              variant="secondary"
              disabled={busy !== '' || !status?.configured}
              onClick={() =>
                act('preflight', async () => {
                  const r = await api.post<{ ok: boolean; version: string | null; counts: Record<string, number>; errors: Record<string, string> }>(
                    '/netbox/writeback/preflight',
                    {},
                  )
                  setPreflight(
                    r.ok
                      ? `Preflight OK${r.version ? ` (NetBox ${r.version})` : ''}: ${Object.entries(r.counts)
                          .map(([k, v]) => `${k} ${v}`)
                          .join(', ')}`
                      : `Preflight problems: ${Object.entries(r.errors)
                          .map(([k, v]) => `${k}: ${v}`)
                          .join('; ')}`,
                  )
                })
              }
            >
              {busy === 'preflight' ? 'Checking…' : 'Preflight'}
            </Button>
            <Button
              disabled={busy !== '' || !status?.configured || Boolean(selectionError)}
              onClick={() =>
                act('dry-run', async () => {
                  await maybeSaveDefaults()
                  const body =
                    siteSelection.mode === 'auto' && !hasSlugOverrides(slugOverrides)
                      ? {}
                      : {
                          scope: {
                            candidate_source: 'discovery',
                            site: buildSiteSelection(siteSelection),
                            slugs: buildSlugOverrides(slugOverrides),
                          },
                        }
                  const r = await api.post<WritebackRun>('/netbox/writeback/dry-run', body)
                  setRun(r)
                  setConfirm(false)
                  setCardCollapsed('diff', false)
                  await load()
                })
              }
            >
              {busy === 'dry-run' ? 'Running…' : 'Dry-run'}
            </Button>
          </div>
          {selectionError && (
            <p className="text-red-600 dark:text-red-400">{selectionError}</p>
          )}
          {preflight && <p className="pt-1">{preflight}</p>}
        </div>
      ))}

      {status && renderCard('what', (
        <div className="p-5">
          <NetBoxObjectTypes
            value={status.object_types_configured ? JSON.stringify(status.object_types ?? []) : ''}
            legacy={{
              prefix_bootstrap: status.prefix_bootstrap,
              neighbour_creation: status.neighbour_creation,
              cable_creation: status.cable_creation ?? false,
            }}
            disabled={busy !== ''}
            onChange={(value) =>
              act('object-types', async () => {
                await api.put('/netbox/writeback/config', {
                  netbox_writeback_object_types: JSON.parse(value) as string[],
                })
                setNotice('Write-back object types saved. Run a dry-run to see the filtered diff.')
                await load()
              })
            }
          />
        </div>
      ))}

      {renderCard('site', (
        <div className="p-5">
          <NetBoxSiteSelect
            value={siteSelection}
            onChange={setSiteSelection}
            defaultSiteName={status?.default_site_name ?? ''}
            useDefaultSite={status?.use_default_site ?? false}
            busy={busy !== ''}
            onSaveDefault={() =>
              act('save-default-site', saveSiteAsDefault)
            }
          />
        </div>
      ))}

      {renderCard('slugs', (
        <div className="p-5">
          <NetBoxSlugs
            value={slugOverrides}
            onChange={setSlugOverrides}
            defaults={{
              tag: status ? `${status.tag_name} (${status.tag_slug})` : '',
              tenant: status?.default_tenant_name
                ? `${status.default_tenant_name} (${status.default_tenant_slug ?? ''})` : '',
              role: status?.default_role_name
                ? `${status.default_role_name} (${status.default_role_slug ?? ''})` : '',
              manufacturer: status?.placeholder_manufacturer ?? '',
              device_type: status?.placeholder_device_type ?? '',
              platform: status?.placeholder_platform ?? '',
            }}
            siteSelection={siteSelection}
            onSiteChange={setSiteSelection}
            busy={busy !== ''}
            onSaveDefaults={() => act('save-slug-defaults', saveSlugsAsDefaults)}
          />
        </div>
      ))}

      {renderCard('scope', (
        <div className="p-5">
          <NetBoxScope
            busy={busy !== ''}
            siteSelection={siteSelection}
            siteError={selectionError}
            onPresetSite={setSiteSelection}
            slugOverrides={slugOverrides}
            onPresetSlugs={setSlugOverrides}
            value={scopeState}
            onValueChange={setScopeState}
            onDryRun={async (scope) => {
              await act('scoped-dry-run', async () => {
                await maybeSaveDefaults()
                const r = await api.post<WritebackRun>('/netbox/writeback/dry-run', { scope })
                setRun(r)
                setConfirm(false)
                setCardCollapsed('diff', false)
                await load()
              })
            }}
          />
        </div>
      ))}

      {renderCard('schedule', (
        <div className="p-5">
          <NetBoxSchedule
            busy={busy !== ''}
            selectionError={selectionError}
            getCurrentScope={() => buildScope(scopeState, siteSelection, slugOverrides)}
          />
        </div>
      ))}

      {run && renderCard('diff', (
        <div className="overflow-x-auto p-5">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-left text-slate-500 dark:border-slate-800">
                <th className="py-2 pr-2">Action</th>
                <th className="py-2 pr-2">Object</th>
                <th className="py-2 pr-2">Name</th>
                <th className="py-2">Detail</th>
              </tr>
            </thead>
            <tbody>
              {(run.items ?? []).map((item) => (
                <tr key={item.mosnic_key} className="border-b border-slate-100 dark:border-slate-800">
                  <td className="py-2 pr-2">
                    <Badge color={item.action === 'create' ? 'green' : item.action === 'update' ? 'amber' : item.action === 'noop' ? 'slate' : 'red'}>
                      {item.action}
                    </Badge>
                  </td>
                  <td className="py-2 pr-2">{item.object_type}</td>
                  <td className="py-2 pr-2 font-medium">{item.name ?? item.mosnic_key}</td>
                  <td className="py-2">
                    {item.reason ??
                      item.field_changes.map((c) => `${c.field}: ${String(c.old ?? '—')} → ${String(c.new ?? '—')}`).join('; ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <label className="mt-4 flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 h-4 w-4 accent-teal-600"
              checked={confirm}
              onChange={(e) => setConfirm(e.target.checked)}
            />
            <span>
              Apply this exact diff (hash <span className="font-mono">{run.diff_hash.slice(0, 12)}…</span>) to
              NetBox. Creates/updates only — no deletes.
            </span>
          </label>
          <div className="mt-3">
            <Button
              disabled={!confirm || busy !== '' || !status?.enabled}
              onClick={() =>
                act('apply', async () => {
                  const r = await api.post<{ run: WritebackRun; failures: unknown[] }>('/netbox/writeback/apply', {
                    run_id: run.id,
                    diff_hash: run.diff_hash,
                    confirm: true,
                  })
                  setNotice(`Apply ${r.run.status}: ${JSON.stringify(r.run.counts)}`)
                  setRun(null)
                  await load()
                })
              }
            >
              {busy === 'apply' ? 'Applying…' : 'Apply approved diff'}
            </Button>
            {!status?.enabled && (
              <span className="ml-2 text-sm text-slate-500">Enable write-back in System settings to apply.</span>
            )}
          </div>
        </div>
      ))}

      {renderCard('unresolved', (
        <div className="p-5">
          {unresolved.length === 0 ? (
            <EmptyState title="Nothing unresolved" sub="Dry-run diffs with missing sites or ambiguous identity will queue here." />
          ) : (
            <ul className="space-y-3 text-sm">
              {unresolved.map((item) => (
                <li key={item.id ?? item.mosnic_key} className="border-b border-slate-100 pb-3 dark:border-slate-800">
                  <strong>{item.name ?? item.mosnic_key}</strong> ({item.object_type}, {item.action}
                  {item.status === 'ignored' ? ', ignored' : ''}) — {item.reason}
                  <span className="mt-1 flex flex-wrap gap-2">
                    {item.candidates.map((c) => (
                      <Button
                        key={c.id}
                        variant="secondary"
                        disabled={busy !== ''}
                        onClick={() =>
                          act('resolve', async () => {
                            await api.post(`/netbox/writeback/unresolved/${item.id}/resolve`, {
                              action: 'map_to_existing',
                              netbox_id: c.id,
                            })
                            await load()
                          })
                        }
                      >
                        Map to {c.name ?? c.id}
                      </Button>
                    ))}
                    <Button
                      variant="secondary"
                      disabled={busy !== ''}
                      onClick={() =>
                        act('resolve', async () => {
                          await api.post(`/netbox/writeback/unresolved/${item.id}/resolve`, {
                            action: item.status === 'ignored' ? 'retry' : 'ignore',
                          })
                          await load()
                        })
                      }
                    >
                      {item.status === 'ignored' ? 'Retry' : 'Ignore'}
                    </Button>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
    </div>
  )
}

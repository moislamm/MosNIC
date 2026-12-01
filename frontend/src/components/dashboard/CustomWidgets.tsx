import { useEffect, useRef, useState, type FormEvent } from 'react'
import { api, getErrorMessage } from '../../api/client'
import {
  CUSTOM_WIDGET_DEFAULT_SIZE,
  CUSTOM_WIDGET_DESCRIPTIONS,
  CUSTOM_WIDGET_SIZES,
  DASHBOARD_TABS,
  sizeLabel,
  tabLabel,
  type CustomWidget,
  type CustomWidgetType,
  type DashboardTabBadge,
  type WidgetEntry,
} from '../../api/dashboard'
import { Button, ConfirmDialog, Field, Modal, inputCls, useToast } from '../ui'

/**
 * Custom widgets (brief §4.6–§4.8): note, RSS feed, links.
 * Rendered after built-ins in creation order, same chrome plus Edit
 * + Delete. Feed content is rendered as TEXT only — never
 * dangerouslySetInnerHTML.
 */

interface FeedItem {
  title?: string
  link?: string
  published?: string
  pubDate?: string
  date?: string
}

export function NoteWidget({ widget, onSaved }: { widget: CustomWidget; onSaved: (w: CustomWidget) => void }) {
  const { push } = useToast()
  const [text, setText] = useState(String(widget.config.text ?? ''))
  const [editing, setEditing] = useState(false)
  const timer = useRef<number | null>(null)

  useEffect(() => setText(String(widget.config.text ?? '')), [widget.id])

  function save(next: string) {
    if (next.length > 5000) {
      push('error', 'Notes are limited to 5,000 characters.')
      return
    }
    api
      .put<CustomWidget>(`/dashboard/custom-widgets/${widget.id}`, { config: { ...widget.config, text: next } })
      .then((w) => onSaved(w))
      .catch((e) => push('error', getErrorMessage(e)))
  }

  function scheduleSave(next: string) {
    if (timer.current !== null) window.clearTimeout(timer.current)
    timer.current = window.setTimeout(() => save(next), 800)
  }

  if (!editing) {
    return (
      <div className="p-4" onClick={() => setEditing(true)} role="button" tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && setEditing(true)} title="Click to edit this note">
        {text ? (
          <p className="whitespace-pre-wrap text-sm">{text}</p>
        ) : (
          <p className="text-sm text-slate-500 dark:text-slate-400">Empty note — click to write something.</p>
        )}
      </div>
    )
  }
  return (
    <div className="p-4">
      <textarea
        autoFocus
        className={`${inputCls} min-h-32`}
        value={text}
        maxLength={5000}
        onChange={(e) => {
          setText(e.target.value)
          scheduleSave(e.target.value)
        }}
        onBlur={() => {
          if (timer.current !== null) window.clearTimeout(timer.current)
          save(text)
          setEditing(false)
        }}
        aria-label="Note text"
      />
      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{text.length} / 5,000 characters — saves as you type.</p>
    </div>
  )
}

export function RssWidget({ widget }: { widget: CustomWidget }) {
  const [items, setItems] = useState<FeedItem[]>([])
  const [siteTitle, setSiteTitle] = useState('')
  const [staleAt, setStaleAt] = useState<string | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [lastRefresh, setLastRefresh] = useState(0)

  const cfg = widget.config as { url?: string; refresh_minutes?: number; max_items?: number }
  const maxItems = typeof cfg.max_items === 'number' ? Math.min(Math.max(cfg.max_items, 1), 10) : 5

  function load(force = false) {
    if (force && Date.now() - lastRefresh < 60_000) return
    setLoading(true)
    setError('')
    const suffix = force ? '?refresh=true' : ''
    api
      .get<{ items?: FeedItem[]; site_title?: string; stale_since?: string | null; error?: string | null }>(
        `/dashboard/custom-widgets/${widget.id}/feed${suffix}`,
      )
      .then((r) => {
        setItems((r.items ?? []).slice(0, maxItems))
        setSiteTitle(r.site_title ?? '')
        setStaleAt(r.stale_since ?? null)
        if (r.error) setError(r.error)
        if (force) setLastRefresh(Date.now())
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    load()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [widget.id])

  const refreshDisabled = Date.now() - lastRefresh < 60_000

  return (
    <div className="p-4">
      <div className="mb-2 flex items-center justify-between gap-2">
        <p className="min-w-0 truncate text-xs text-slate-500 dark:text-slate-400">{siteTitle || String(cfg.url ?? '')}</p>
        <button
          type="button"
          onClick={() => load(true)}
          disabled={refreshDisabled || loading}
          className="shrink-0 text-xs font-medium text-teal-600 hover:underline disabled:text-slate-400"
        >
          Refresh now
        </button>
      </div>
      {staleAt && (
        <p className="mb-2 rounded bg-amber-100 px-2 py-1 text-xs text-amber-800 dark:bg-amber-900/50 dark:text-amber-300">
          Feed unreachable — showing items from {new Date(staleAt).toLocaleString()}
        </p>
      )}
      {error && !items.length ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">Couldn't load this feed — check the address.</p>
      ) : loading && !items.length ? (
        <p className="text-sm text-slate-500">Loading feed…</p>
      ) : items.length ? (
        <ul className="space-y-2 text-sm">
          {items.map((item, i) => (
            <li key={i}>
              {item.link ? (
                <a href={item.link} target="_blank" rel="noopener noreferrer" className="font-medium hover:text-teal-600">
                  {item.title || item.link}
                </a>
              ) : (
                <span className="font-medium">{item.title || 'Untitled item'}</span>
              )}
              {(item.published || item.pubDate || item.date) && (
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  {new Date(String(item.published || item.pubDate || item.date)).toLocaleString()}
                </span>
              )}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-sm text-slate-500 dark:text-slate-400">No items in this feed yet.</p>
      )}
    </div>
  )
}

export function LinksWidget({ widget }: { widget: CustomWidget }) {
  const links = Array.isArray(widget.config.links) ? (widget.config.links as { label?: string; url?: string }[]) : []
  if (links.length === 0) {
    return (
      <div className="p-4">
        <p className="text-sm text-slate-500 dark:text-slate-400">No links yet — use Edit to add some.</p>
      </div>
    )
  }
  return (
    <ul className="space-y-1 p-4 text-sm">
      {links.map((l, i) => (
        <li key={i}>
          <a href={l.url} target="_blank" rel="noopener noreferrer" className="font-medium text-teal-600 hover:underline">
            {l.label || l.url}
          </a>
        </li>
      ))}
    </ul>
  )
}

/* ---------------- Add / edit form ---------------- */

interface WidgetFormState {
  label: string
  size: [number, number]
  /** The tab the widget lives on (1.17.7): "global" or an engine slug. */
  tab: string
  text: string
  url: string
  refreshMinutes: number
  maxItems: number
  links: { label: string; url: string }[]
}

function formFromWidget(w: CustomWidget | null, type: CustomWidgetType): WidgetFormState {
  const cfg = (w?.config ?? {}) as Record<string, unknown>
  return {
    label: w?.label ?? '',
    size: w?.size ?? CUSTOM_WIDGET_DEFAULT_SIZE[type],
    tab: w?.tab ?? 'global',
    text: typeof cfg.text === 'string' ? cfg.text : '',
    url: typeof cfg.url === 'string' ? cfg.url : '',
    refreshMinutes: typeof cfg.refresh_minutes === 'number' ? cfg.refresh_minutes : 60,
    maxItems: typeof cfg.max_items === 'number' ? cfg.max_items : 5,
    links: Array.isArray(cfg.links)
      ? (cfg.links as { label?: string; url?: string }[]).map((l) => ({ label: l.label ?? '', url: l.url ?? '' }))
      : [{ label: '', url: '' }],
  }
}

function configFromForm(type: CustomWidgetType, f: WidgetFormState): Record<string, unknown> {
  if (type === 'note') return { text: f.text }
  if (type === 'rss') return { url: f.url.trim(), refresh_minutes: f.refreshMinutes, max_items: f.maxItems }
  return { links: f.links.filter((l) => l.url.trim()).map((l) => ({ label: l.label.trim() || l.url.trim(), url: l.url.trim() })) }
}

export function AddWidgetModal({
  open,
  onClose,
  onCreated,
  onUpdated,
  editing,
  builtIns,
  onAddBuiltIn,
  columns,
  activeTab = 'global',
  tabs,
}: {
  open: boolean
  onClose: () => void
  onCreated: (w: CustomWidget) => void
  onUpdated: (w: CustomWidget) => void
  editing?: CustomWidget | null
  /** Hidden built-in widgets the caller may add (§2.6, 1.15.0). */
  builtIns?: WidgetEntry[]
  /** Add one built-in by key — the modal stays open. */
  onAddBuiltIn?: (key: string) => void
  /** Desktop column count, for size labels (1.17.4, brief §3.3).
   *  Defaults to 6. */
  columns?: number
  /** The tab the modal was opened from (1.17.7): a new widget is
   *  created on this tab, and the built-in list is grouped for it. */
  activeTab?: string
  /** The tabs the caller may open (1.17.7): the tab picker lists
   *  these only. Defaults to Global + every engine tab. */
  tabs?: DashboardTabBadge[]
}) {
  const { push } = useToast()
  const [type, setType] = useState<CustomWidgetType | null>(editing?.type ?? null)
  const [form, setForm] = useState<WidgetFormState>(() => formFromWidget(editing ?? null, editing?.type ?? 'note'))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (open) {
      setType(editing?.type ?? null)
      const f = formFromWidget(editing ?? null, editing?.type ?? 'note')
      // A new widget starts on the tab the modal was opened from;
      // editing keeps the widget's own tab.
      setForm({ ...f, tab: editing ? (editing.tab ?? 'global') : activeTab })
      setError('')
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open])

  function pickType(t: CustomWidgetType) {
    setType(t)
    setForm((prev) => ({ ...formFromWidget(editing ?? null, t), tab: prev.tab }))
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    if (!type) return
    if (!form.label.trim()) {
      setError('Give the widget a name.')
      return
    }
    if (type === 'rss' && !/^https?:\/\//i.test(form.url.trim())) {
      setError('The feed address must start with http:// or https://.')
      return
    }
    if (type === 'links' && form.links.some((l) => l.url.trim() && !/^https?:\/\//i.test(l.url.trim()))) {
      setError('Every link must start with http:// or https://.')
      return
    }
    setBusy(true)
    setError('')
    const body = { type, label: form.label.trim().slice(0, 60), size: form.size, config: configFromForm(type, form), tab: form.tab }
    try {
      if (editing) {
        const w = await api.put<CustomWidget>(`/dashboard/custom-widgets/${editing.id}`, body)
        onUpdated(w)
        push('success', 'Widget updated')
      } else {
        const w = await api.post<CustomWidget>('/dashboard/custom-widgets', body)
        onCreated(w)
        push('success', 'Widget added to your dashboard')
      }
      onClose()
    } catch (err) {
      setError(getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  const types: CustomWidgetType[] = ['note', 'rss', 'links']
  // Built-in picker groups (1.17.7): on an engine tab, "This engine"
  // (its own summary widget) first, then "Shared widgets"; on Global,
  // "Shared widgets" first, then one group per engine tab.
  const tabOptions = tabs ?? [{ slug: 'global', label: 'Global', running: false, critical_since_seen: null }, ...DASHBOARD_TABS.map((t) => ({ slug: t.slug, label: t.label, running: false, critical_since_seen: null }))]
  const builtInGroups: { heading: string; items: WidgetEntry[] }[] = []
  if (builtIns !== undefined && onAddBuiltIn) {
    const shared = builtIns.filter((w) => (w.scope ?? 'all') === 'all')
    if (activeTab !== 'global') {
      const own = builtIns.filter((w) => (w.scope ?? 'all') === activeTab)
      if (own.length > 0) builtInGroups.push({ heading: `This engine — ${tabLabel(activeTab)}`, items: own })
      if (shared.length > 0) builtInGroups.push({ heading: 'Shared widgets', items: shared })
    } else {
      if (shared.length > 0) builtInGroups.push({ heading: 'Shared widgets', items: shared })
      for (const t of DASHBOARD_TABS) {
        const items = builtIns.filter((w) => (w.scope ?? 'all') === t.slug)
        if (items.length > 0) builtInGroups.push({ heading: `${t.label} widgets`, items })
      }
    }
  }
  const renderBuiltIns = (items: WidgetEntry[]) => (
    <ul className="space-y-1.5">
      {items.map((w) => (
        <li key={w.key} className="flex items-center gap-3 rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-700">
          <div className="min-w-0 flex-1">
            <p className="truncate font-medium">{w.label || w.title}</p>
            <p className="text-sm text-slate-500 dark:text-slate-400">
              {w.kind === 'range-aware' ? 'In range' : w.kind === 'tool' ? 'Shortcut' : 'Live now'} · {sizeLabel(w.default_size, columns ?? 6)}
            </p>
          </div>
          <Button variant="secondary" type="button" onClick={() => onAddBuiltIn!(w.key)}>
            Add
          </Button>
        </li>
      ))}
    </ul>
  )
  return (
    <Modal open={open} onClose={onClose} title={editing ? `Edit ${editing.label}` : 'Add widget'}>
      {!type ? (
        <div className="space-y-5">
          <div className="grid gap-3">
            {types.map((t) => (
              <button
                key={t}
                type="button"
                onClick={() => pickType(t)}
                className="rounded-lg border border-slate-200 p-4 text-left hover:border-teal-500 hover:bg-teal-50 dark:border-slate-700 dark:hover:bg-teal-950"
              >
                <p className="font-medium capitalize">{t === 'rss' ? 'RSS feed' : t}</p>
                <p className="text-sm text-slate-500 dark:text-slate-400">{CUSTOM_WIDGET_DESCRIPTIONS[t]}</p>
              </button>
            ))}
          </div>
          {!editing && builtIns !== undefined && onAddBuiltIn && (
            <div>
              <h3 className="mb-2 text-sm font-semibold">MosNIC widgets</h3>
              {builtIns.length === 0 ? (
                <p className="text-sm text-slate-500 dark:text-slate-400">All MosNIC widgets are on your dashboard.</p>
              ) : (
                <div className="space-y-4">
                  {builtInGroups.map((g) => (
                    <div key={g.heading}>
                      <h4 className="mb-2 text-xs font-semibold tracking-wide text-slate-500 uppercase dark:text-slate-400">{g.heading}</h4>
                      {renderBuiltIns(g.items)}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <Field label="Widget name" htmlFor="cw-label">
            <input id="cw-label" className={inputCls} value={form.label} maxLength={60} onChange={(e) => setForm({ ...form, label: e.target.value })} placeholder={type === 'note' ? 'e.g. Handover notes' : type === 'rss' ? 'e.g. Security news' : 'e.g. Quick links'} />
          </Field>
          <Field label="Dashboard tab" htmlFor="cw-tab" hint="Which dashboard this widget lives on.">
            <select id="cw-tab" className={inputCls} value={form.tab} onChange={(e) => setForm({ ...form, tab: e.target.value })}>
              {tabOptions.map((t) => (
                <option key={t.slug} value={t.slug}>
                  {t.label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Widget size" htmlFor="cw-size">
            <select
              id="cw-size"
              className={inputCls}
              value={`${form.size[0]}x${form.size[1]}`}
              onChange={(e) => {
                const [c, r] = e.target.value.split('x').map(Number)
                setForm({ ...form, size: [c, r] })
              }}
            >
              {CUSTOM_WIDGET_SIZES[type].map((s) => (
                <option key={`${s[0]}x${s[1]}`} value={`${s[0]}x${s[1]}`}>
                  {sizeLabel(s, columns ?? 6)}
                </option>
              ))}
            </select>
          </Field>
          {type === 'note' && (
            <Field label="Note" htmlFor="cw-text" hint="Plain text, up to 5,000 characters.">
              <textarea id="cw-text" className={`${inputCls} min-h-32`} value={form.text} maxLength={5000} onChange={(e) => setForm({ ...form, text: e.target.value })} />
            </Field>
          )}
          {type === 'rss' && (
            <>
              <Field label="Feed address" htmlFor="cw-url" hint="Public web addresses only — private network addresses are rejected.">
                <input id="cw-url" type="url" className={inputCls} value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} placeholder="https://example.com/feed.xml" />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Refresh every (minutes)" htmlFor="cw-refresh">
                  <input id="cw-refresh" type="number" min={15} max={1440} className={inputCls} value={form.refreshMinutes} onChange={(e) => setForm({ ...form, refreshMinutes: Number(e.target.value) })} />
                </Field>
                <Field label="Max items" htmlFor="cw-max">
                  <input id="cw-max" type="number" min={1} max={10} className={inputCls} value={form.maxItems} onChange={(e) => setForm({ ...form, maxItems: Number(e.target.value) })} />
                </Field>
              </div>
            </>
          )}
          {type === 'links' && (
            <div>
              <p className="mb-2 text-sm font-medium">Links (up to 20)</p>
              {form.links.map((l, i) => (
                <div key={i} className="mb-2 flex gap-2">
                  <input className={inputCls} value={l.label} placeholder="Label" aria-label={`Link ${i + 1} label`} onChange={(e) => setForm({ ...form, links: form.links.map((x, j) => (j === i ? { ...x, label: e.target.value } : x)) })} />
                  <input className={inputCls} value={l.url} placeholder="https://…" aria-label={`Link ${i + 1} address`} onChange={(e) => setForm({ ...form, links: form.links.map((x, j) => (j === i ? { ...x, url: e.target.value } : x)) })} />
                  <Button variant="ghost" type="button" onClick={() => setForm({ ...form, links: form.links.filter((_, j) => j !== i) })} aria-label={`Remove link ${i + 1}`}>
                    ×
                  </Button>
                </div>
              ))}
              <Button
                variant="secondary"
                type="button"
                disabled={form.links.length >= 20}
                onClick={() => setForm({ ...form, links: [...form.links, { label: '', url: '' }] })}
              >
                Add link
              </Button>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Links may point at your own network (for example Home Assistant) — they open in your browser, they are never fetched by the server.</p>
            </div>
          )}
          {error && <p className="text-sm text-red-600 dark:text-red-400">{error}</p>}
          <div className="flex justify-end gap-2">
            {!editing && (
              <Button variant="secondary" type="button" onClick={() => setType(null)}>
                Back
              </Button>
            )}
            <Button type="submit" disabled={busy}>
              {busy ? 'Saving…' : editing ? 'Save changes' : 'Add widget'}
            </Button>
          </div>
        </form>
      )}
    </Modal>
  )
}

export function DeleteCustomWidgetDialog({
  widget,
  onClose,
  onDeleted,
}: {
  widget: CustomWidget | null
  onClose: () => void
  onDeleted: (id: string) => void
}) {
  const { push } = useToast()
  return (
    <ConfirmDialog
      open={widget !== null}
      onClose={onClose}
      title="Delete widget"
      message={
        widget
          ? `Delete “${widget.label}”?${widget.type === 'note' ? ' The note text will be gone with it.' : ''} This cannot be undone.`
          : ''
      }
      confirmLabel="Delete"
      onConfirm={() => {
        if (!widget) return
        api
          .del(`/dashboard/custom-widgets/${widget.id}`)
          .then(() => {
            onDeleted(widget.id)
            push('success', 'Widget deleted')
          })
          .catch((e) => push('error', getErrorMessage(e)))
      }}
    />
  )
}

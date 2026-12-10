/**
 * Appearance picker (1.27.0, brief §1.4): the per-user theme +
 * topology icon set. Used in My Settings and in System Settings.
 * Saves to PUT /my-settings (UserSetting `theme` /
 * `topology_icon_set`) and applies immediately via theme.ts; the
 * localStorage copy keeps the theme painted before the next load.
 * A save failure leaves the previous theme in place and says so.
 */
import { useEffect, useState } from 'react'
import { api, getErrorMessage } from '../api/client'
import { ICON_SETS, THEMES, THEME_IDS, applyIconSet, applyTheme, normaliseIconSet, normaliseTheme, storedIconSet, storedTheme, subscribeTheme, type IconSetId, type ThemeId } from '../theme'
import { Button, Field, inputCls, useToast } from './ui'

export default function AppearancePicker() {
  const { push } = useToast()
  const [theme, setTheme] = useState<ThemeId>(storedTheme())
  const [iconSet, setIconSet] = useState<IconSetId>(storedIconSet())
  const [saving, setSaving] = useState(false)
  const [loaded, setLoaded] = useState(false)

  useEffect(() => subscribeTheme(setTheme), [])

  useEffect(() => {
    let alive = true
    api
      .get<Record<string, string>>('/my-settings')
      .then((s) => {
        if (!alive) return
        // Only a saved server value overrides the local appearance:
        // unset (""/absent) keeps storedTheme()/storedIconSet(), so
        // opening Settings never flips the user's current look.
        if (s.theme && (THEME_IDS as string[]).includes(s.theme)) {
          const t = normaliseTheme(s.theme)
          setTheme(t)
          applyTheme(t)
        }
        if (s.topology_icon_set === 'cisco' || s.topology_icon_set === 'graphic' || s.topology_icon_set === 'standard') {
          const i = normaliseIconSet(s.topology_icon_set)
          setIconSet(i)
          applyIconSet(i)
        }
        setLoaded(true)
      })
      .catch(() => {
        if (alive) setLoaded(true)
      })
    return () => {
      alive = false
    }
  }, [])

  async function save(nextTheme: ThemeId, nextIconSet: IconSetId) {
    setSaving(true)
    try {
      await api.put('/my-settings', { theme: nextTheme, topology_icon_set: nextIconSet })
      applyTheme(nextTheme)
      applyIconSet(nextIconSet)
      push('success', 'Appearance saved — it applies to the whole of MosNIC, for you only.')
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setSaving(false)
    }
  }

  function pickTheme(next: ThemeId) {
    setTheme(next)
    applyTheme(next)
    void save(next, iconSet)
  }

  function pickIconSet(next: IconSetId) {
    setIconSet(next)
    applyIconSet(next)
    void save(theme, next)
  }

  return (
    <div className="space-y-4">
      <Field dense label="Theme" htmlFor="appearance-theme" hint="Applies to the whole of MosNIC, for you only. MosNIC (current) is the theme as it is today — nothing restyled. Switching changes shared colours only; no page is rebuilt. If a theme fails to load, MosNIC falls back to the current theme.">
        <select
          id="appearance-theme"
          className={inputCls}
          value={theme}
          disabled={saving || !loaded}
          onChange={(e) => pickTheme(e.target.value as ThemeId)}
        >
          {THEME_IDS.map((id) => (
            <option key={id} value={id}>
              {THEMES[id].label} — {THEMES[id].desc}
            </option>
          ))}
        </select>
      </Field>
      <div className="flex flex-wrap gap-2" role="group" aria-label="Theme preview">
        {THEME_IDS.map((id) => {
          const t = THEMES[id].tokens
          return (
            <button
              key={id}
              type="button"
              onClick={() => pickTheme(id)}
              aria-pressed={theme === id}
              className={`rounded-lg border px-3 py-2 text-left text-xs ${theme === id ? 'ring-2 ring-offset-1' : ''}`}
              style={{ backgroundColor: t.background, color: t.text, borderColor: t.border }}
              title={THEMES[id].desc}
            >
              <span className="block font-semibold">{THEMES[id].label}</span>
              <span className="mt-1 block h-2 w-16 rounded" style={{ backgroundColor: t.accent }} aria-hidden="true" />
            </button>
          )
        })}
      </div>
      <Field dense label="Topology icon set" htmlFor="appearance-icons" hint="Which shapes the topology map (and device icons) use. Mapping is by device type, vendor and model — not per device. A device with no matching stencil in the chosen set falls back to the standard generic icon for its type: never blank, never a wrong vendor’s stencil.">
        <select
          id="appearance-icons"
          className={inputCls}
          value={iconSet}
          disabled={saving || !loaded}
          onChange={(e) => pickIconSet(e.target.value as IconSetId)}
        >
          {ICON_SETS.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label}
            </option>
          ))}
        </select>
      </Field>
      <p className="text-xs text-slate-500 dark:text-slate-400">
        {ICON_SETS.find((s) => s.id === iconSet)?.desc}
      </p>
      <div>
        <Button type="button" variant="secondary" disabled={saving} onClick={() => void save(theme, iconSet)}>
          {saving ? 'Saving…' : 'Save appearance'}
        </Button>
      </div>
    </div>
  )
}

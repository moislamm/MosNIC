/**
 * Deep Discovery themes (1.27.0, brief §1.4 / contract §Topology).
 *
 * Four token sets in ONE place. `mosnic-current` is the default — the
 * theme MosNIC has today, exactly as it is; the other three only
 * change the shared CSS variables/tokens, never any page.
 * Per-user setting `theme` (UserSetting, default `mosnic-current`)
 * and `topology_icon_set` (UserSetting, default `standard`).
 *
 * The chosen theme is stored in localStorage as well as in
 * /my-settings, so the app can paint the right theme before the
 * first authenticated fetch returns. A load failure falls back to
 * mosnic-current — never a broken page.
 */

export type ThemeId = 'mosnic-current' | 'midnight-teal' | 'daylight' | 'graphite-violet'

export type IconSetId = 'cisco' | 'standard' | 'graphic'

export interface ThemeTokens {
  background: string
  surface: string
  surfaceMuted: string
  text: string
  muted: string
  border: string
  accent: string
  onAccent: string
  focus: string
  shadow: string
  dark: boolean
}

export const THEMES: Record<ThemeId, { label: string; desc: string; tokens: ThemeTokens }> = {
  'mosnic-current': {
    label: 'MosNIC (current)',
    desc: 'The MosNIC theme as it is today — nothing restyled.',
    tokens: {
      background: '#f1f5f9', surface: '#ffffff', surfaceMuted: '#f8fafc',
      text: '#0f172a', muted: '#64748b', border: '#e2e8f0',
      accent: '#0d9488', onAccent: '#ffffff', focus: '#0d9488',
      shadow: 'rgba(15, 23, 42, 0.08)', dark: false,
    },
  },
  'midnight-teal': {
    label: 'Midnight teal',
    desc: 'Dark slate with a teal primary accent and blue secondary.',
    tokens: {
      background: '#0f172a', surface: '#1e293b', surfaceMuted: '#16233a',
      text: '#f1f5f9', muted: '#94a3b8', border: '#334155',
      accent: '#14b8a6', onAccent: '#042f2e', focus: '#14b8a6',
      shadow: 'rgba(0, 0, 0, 0.4)', dark: true,
    },
  },
  daylight: {
    label: 'Daylight',
    desc: 'Bright white surfaces, dark slate text, teal primary.',
    tokens: {
      background: '#ffffff', surface: '#f8fafc', surfaceMuted: '#f1f5f9',
      text: '#0f172a', muted: '#475569', border: '#e2e8f0',
      accent: '#0d9488', onAccent: '#ffffff', focus: '#0d9488',
      shadow: 'rgba(15, 23, 42, 0.08)', dark: false,
    },
  },
  'graphite-violet': {
    label: 'Graphite violet',
    desc: 'Near-black graphite with violet and indigo accents.',
    tokens: {
      background: '#111827', surface: '#1f2937', surfaceMuted: '#182234',
      text: '#f9fafb', muted: '#9ca3af', border: '#374151',
      accent: '#8b5cf6', onAccent: '#ffffff', focus: '#8b5cf6',
      shadow: 'rgba(0, 0, 0, 0.45)', dark: true,
    },
  },
}

export const THEME_IDS: ThemeId[] = ['mosnic-current', 'midnight-teal', 'daylight', 'graphite-violet']

export const ICON_SETS: { id: IconSetId; label: string; desc: string }[] = [
  { id: 'standard', label: 'Standard / generic', desc: 'Neutral switch, router, firewall, host, AP, server, printer and phone shapes. Works for every device. (Default.)' },
  { id: 'cisco', label: 'Cisco stencils', desc: 'Vendor-accurate Cisco shapes for Cisco devices where the model is known. Anything else falls back to the standard icon for its type — never blank, never a wrong vendor’s stencil.' },
  { id: 'graphic', label: 'Graphic / photo-style', desc: 'Richer illustrated icons with the same shapes as standard, drawn bolder.' },
]

export const THEME_STORAGE_KEY = 'mosnic.theme'
export const LEGACY_THEME_STORAGE_KEY = 'mosnic_theme'
export const THEME_CHANGE_EVENT = 'mosnic-theme-change'
export const ICON_SET_STORAGE_KEY = 'mosnic.topology_icon_set'

export function normaliseTheme(value: unknown): ThemeId {
  return typeof value === 'string' && (THEME_IDS as string[]).includes(value) ? (value as ThemeId) : 'mosnic-current'
}

export function normaliseIconSet(value: unknown): IconSetId {
  return value === 'cisco' || value === 'graphic' ? value : 'standard'
}

export function storedTheme(): ThemeId {
  try {
    const stored = localStorage.getItem(THEME_STORAGE_KEY)
    if (stored) return normaliseTheme(stored)
    // 1.35.2 migration: the old header toggle stored only
    // light/dark under mosnic_theme and could disagree with the
    // named per-user theme. Preserve that choice once, as the
    // corresponding named theme; thereafter mosnic.theme (synced
    // with /my-settings) is the single source of truth.
    const legacy = localStorage.getItem(LEGACY_THEME_STORAGE_KEY)
    if (legacy === 'dark') return 'midnight-teal'
    if (legacy === 'light') return 'daylight'
    return 'mosnic-current'
  } catch {
    return 'mosnic-current'
  }
}

export function currentTheme(): ThemeId {
  return normaliseTheme(document.documentElement.dataset.theme || storedTheme())
}

export function isDarkTheme(themeId: ThemeId): boolean {
  return THEMES[normaliseTheme(themeId)].tokens.dark
}

/** Header light/dark toggle mapping. It switches named themes
 *  (never a separate dark-class state), so the picker, storage
 *  and every page stay in agreement. */
export function toggledTheme(themeId: ThemeId): ThemeId {
  return isDarkTheme(themeId) ? 'daylight' : 'midnight-teal'
}

export function toggleTheme(): ThemeId {
  const next = toggledTheme(currentTheme())
  applyTheme(next)
  return next
}

export function subscribeTheme(listener: (theme: ThemeId) => void): () => void {
  const handler = (event: Event) => listener(normaliseTheme((event as CustomEvent<ThemeId>).detail))
  window.addEventListener(THEME_CHANGE_EVENT, handler)
  return () => window.removeEventListener(THEME_CHANGE_EVENT, handler)
}

export function storedIconSet(): IconSetId {
  try {
    return normaliseIconSet(localStorage.getItem(ICON_SET_STORAGE_KEY))
  } catch {
    return 'standard'
  }
}

/** Apply a theme: set the data-theme attribute + the shared CSS
 *  variables on <html>, and the `dark` class for dark themes (the
 *  existing Tailwind dark: variants follow it). Safe to call before
 *  React mounts; a bad value falls back to mosnic-current. */
export function applyTheme(themeId: ThemeId): void {
  const id = normaliseTheme(themeId)
  const tokens = THEMES[id].tokens
  const root = document.documentElement
  root.dataset.theme = id
  root.classList.toggle('dark', tokens.dark)
  const style = root.style
  style.setProperty('--mosnic-bg', tokens.background)
  style.setProperty('--mosnic-surface', tokens.surface)
  style.setProperty('--mosnic-surface-muted', tokens.surfaceMuted)
  style.setProperty('--mosnic-text', tokens.text)
  style.setProperty('--mosnic-muted', tokens.muted)
  style.setProperty('--mosnic-border', tokens.border)
  style.setProperty('--mosnic-accent', tokens.accent)
  style.setProperty('--mosnic-on-accent', tokens.onAccent)
  style.setProperty('--mosnic-focus', tokens.focus)
  style.setProperty('--mosnic-shadow', tokens.shadow)
  try {
    localStorage.setItem(THEME_STORAGE_KEY, id)
    // Keep the legacy key as a derived mirror only; nothing reads
    // it once a named theme exists.
    localStorage.setItem(LEGACY_THEME_STORAGE_KEY, tokens.dark ? 'dark' : 'light')
  } catch {
    // Storage unavailable: the theme still applies for the session.
  }
  window.dispatchEvent(new CustomEvent<ThemeId>(THEME_CHANGE_EVENT, { detail: id }))
}

export function applyIconSet(setId: IconSetId): void {
  const id = normaliseIconSet(setId)
  document.documentElement.dataset.iconSet = id
  try {
    localStorage.setItem(ICON_SET_STORAGE_KEY, id)
  } catch {
    // Storage unavailable: the icon set still applies for the session.
  }
}

import { useCallback, useState } from 'react'

/**
 * Shared collapse state (1.25.0, settings-ux-brief.md §6.5): the
 * header-toggle + Collapse all / Expand all + localStorage pattern
 * that System Settings has had since 1.8.1, extracted so My Settings
 * and Roles can use the same behaviour without drifting apart.
 *
 * One rule matters and is easy to get wrong: `toggle` flips the
 * EFFECTIVE collapsed state, not the stored bit. A unit whose
 * default is collapsed (engine rows) has no stored value until it
 * is touched — flipping the stored bit alone (`!stored[id]`) would
 * store `true` on the first click and the row would stay collapsed,
 * so the first click looked dead (that is how System Settings
 * behaved before this hook: an engine row needed two clicks the
 * first time). `isCollapsed` is the single source of truth for
 * what the user sees; `toggle` writes the opposite of it.
 *
 * Collapse state is per-browser, in localStorage, exactly as System
 * Settings does it today. It does not follow the user to another
 * browser or phone, and it is not stored on the server.
 */
export function useCollapseAll(
  storageKey: string,
  opts?: { defaultCollapsed?: (id: string) => boolean },
) {
  const [stored, setStored] = useState<Record<string, boolean>>(() => {
    try {
      const raw = localStorage.getItem(storageKey)
      return raw ? (JSON.parse(raw) as Record<string, boolean>) : {}
    } catch {
      return {}
    }
  })

  const persist = useCallback(
    (next: Record<string, boolean>) => {
      setStored(next)
      try {
        localStorage.setItem(storageKey, JSON.stringify(next))
      } catch {
        // Storage unavailable (private mode) — collapse still works
        // for this visit, it just is not remembered.
      }
    },
    [storageKey],
  )

  /** What the user sees: the stored bit, else the default. */
  const isCollapsed = useCallback(
    (id: string) => stored[id] ?? opts?.defaultCollapsed?.(id) ?? false,
    [stored, opts],
  )

  /** Flip the effective state and store the result. */
  const toggle = useCallback(
    (id: string) => {
      setStored((prev) => {
        const effective = prev[id] ?? opts?.defaultCollapsed?.(id) ?? false
        const next = { ...prev, [id]: !effective }
        try {
          localStorage.setItem(storageKey, JSON.stringify(next))
        } catch {
          // Storage unavailable — collapse still works this visit.
        }
        return next
      })
    },
    [storageKey, opts],
  )

  /** Collapse every listed id and persist the result. */
  const collapseAll = useCallback(
    (ids: string[]) => {
      setStored((prev) => {
        const next = { ...prev }
        for (const id of ids) next[id] = true
        try {
          localStorage.setItem(storageKey, JSON.stringify(next))
        } catch {
          // Storage unavailable — collapse still works this visit.
        }
        return next
      })
    },
    [storageKey],
  )

  /** Expand every listed id. With `persist: false` the change
   *  applies to this visit only and localStorage is untouched —
   *  System Settings uses that for Expand all while a filter is
   *  active (only the visible rows expand, hidden rows keep the
   *  collapse state they had). */
  const expandAll = useCallback(
    (ids: string[], persistWrite = true) => {
      setStored((prev) => {
        const next = { ...prev }
        for (const id of ids) next[id] = false
        if (persistWrite) {
          try {
            localStorage.setItem(storageKey, JSON.stringify(next))
          } catch {
            // Storage unavailable — expand still works this visit.
          }
        }
        return next
      })
    },
    [storageKey],
  )

  return { stored, isCollapsed, toggle, collapseAll, expandAll, setCollapsed: persist }
}

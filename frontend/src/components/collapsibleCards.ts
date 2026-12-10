/**
 * Collapsible-card state shared by the NetBox Write-back and ARP
 * sync pages (1.35.9): per-card collapse/expand plus collapse/
 * expand all, remembered per browser in localStorage under a
 * namespaced key (same pattern as System Settings sections).
 * Collapsing only hides the card body — form/filter state and
 * polling live outside the body and are never lost.
 */
import { useCallback, useState } from 'react'

export function useCollapsedCards<T extends string>(
  storageKey: string,
  defaults: Record<T, boolean>,
) {
  const [collapsed, setCollapsedState] = useState<Record<string, boolean>>(() => {
    try {
      const raw = localStorage.getItem(storageKey)
      if (raw) return { ...defaults, ...(JSON.parse(raw) as object) }
    } catch { /* private mode */ }
    return { ...defaults }
  })

  const persist = useCallback((next: Record<string, boolean>) => {
    setCollapsedState(next)
    try { localStorage.setItem(storageKey, JSON.stringify(next)) } catch { /* private mode */ }
  }, [storageKey])

  const isCollapsed = useCallback(
    (id: string) => Boolean(collapsed[id] ?? defaults[id as T]),
    [collapsed, defaults],
  )
  const setCardCollapsed = useCallback((id: string, value: boolean) => {
    setCollapsedState((prev) => {
      const next = { ...prev, [id]: value }
      try { localStorage.setItem(storageKey, JSON.stringify(next)) } catch { /* private mode */ }
      return next
    })
  }, [storageKey])
  const toggleCard = useCallback((id: string) => {
    setCollapsedState((prev) => {
      const next = { ...prev, [id]: !(prev[id] ?? defaults[id as T]) }
      try { localStorage.setItem(storageKey, JSON.stringify(next)) } catch { /* private mode */ }
      return next
    })
  }, [storageKey, defaults])
  const setAllCollapsed = useCallback((value: boolean, ids?: string[]) => {
    setCollapsedState((prev) => {
      const next = { ...prev }
      for (const id of ids ?? Object.keys(defaults)) next[id] = value
      try { localStorage.setItem(storageKey, JSON.stringify(next)) } catch { /* private mode */ }
      return next
    })
  }, [storageKey, defaults])

  return { collapsed, isCollapsed, setCardCollapsed, toggleCard, setAllCollapsed, persist }
}

import { useEffect, useRef } from 'react'

/**
 * Poll `callback` every `intervalMs` while `enabled` (1.35.3).
 *
 * Two guards the old bare setInterval pollers lacked:
 * - in-flight: a slow response never stacks a second request on
 *   top of itself (the callback must return its promise);
 * - hidden tab: ticks are skipped while document.hidden, and one
 *   catch-up tick runs when the tab becomes visible again.
 *
 * The callback identity may change every render — the latest one
 * is always used without resetting the timer. `immediate` runs
 * one tick as soon as polling starts (default false: most pages
 * already load once on mount).
 */
export function usePoll(
  callback: () => Promise<unknown> | unknown,
  intervalMs: number,
  enabled = true,
  opts?: { immediate?: boolean },
): void {
  const cbRef = useRef(callback)
  cbRef.current = callback
  const immediate = opts?.immediate ?? false

  useEffect(() => {
    if (!enabled || intervalMs <= 0) return
    let alive = true
    let inFlight = false
    const tick = () => {
      if (!alive || inFlight || document.hidden) return
      inFlight = true
      let result: Promise<unknown> | unknown
      try {
        result = cbRef.current()
      } catch {
        inFlight = false
        return
      }
      Promise.resolve(result)
        .catch(() => undefined)
        .finally(() => {
          inFlight = false
        })
    }
    if (immediate) tick()
    const t = window.setInterval(tick, intervalMs)
    const onVisible = () => {
      if (!document.hidden) tick()
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      alive = false
      window.clearInterval(t)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [enabled, intervalMs, immediate])
}

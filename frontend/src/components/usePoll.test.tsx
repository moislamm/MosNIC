/**
 * @vitest-environment jsdom
 * usePoll in-flight + hidden-tab guards (1.35.3).
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, render } from '@testing-library/react'
import { usePoll } from './usePoll'

afterEach(() => {
  cleanup()
  vi.useRealTimers()
  Object.defineProperty(document, 'hidden', { value: false, configurable: true })
})

function Harness({ cb, enabled = true }: { cb: () => Promise<unknown>; enabled?: boolean }) {
  usePoll(cb, 1000, enabled)
  return null
}

describe('usePoll', () => {
  it('ticks on the interval while enabled', async () => {
    vi.useFakeTimers()
    const cb = vi.fn(async () => undefined)
    render(<Harness cb={cb} />)
    // Stepwise: each tick's promise settles before the next, as in
    // real time (a single 3000ms jump would rightly be deduped
    // by the in-flight guard).
    for (let i = 0; i < 3; i++) {
      await act(async () => { vi.advanceTimersByTime(1000) })
    }
    expect(cb).toHaveBeenCalledTimes(3)
  })

  it('does not tick while disabled', async () => {
    vi.useFakeTimers()
    const cb = vi.fn(async () => undefined)
    render(<Harness cb={cb} enabled={false} />)
    await act(async () => { vi.advanceTimersByTime(3000) })
    expect(cb).not.toHaveBeenCalled()
  })

  it('never stacks a second call while one is in flight', async () => {
    vi.useFakeTimers()
    let release: () => void = () => undefined
    const cb = vi.fn(() => new Promise<void>((r) => { release = r }))
    render(<Harness cb={cb} />)
    await act(async () => { vi.advanceTimersByTime(5000) })
    expect(cb).toHaveBeenCalledTimes(1)
    await act(async () => { release() })
    await act(async () => { vi.advanceTimersByTime(1000) })
    expect(cb).toHaveBeenCalledTimes(2)
  })

  it('skips ticks while hidden and catches up on visible', async () => {
    vi.useFakeTimers()
    const cb = vi.fn(async () => undefined)
    render(<Harness cb={cb} />)
    Object.defineProperty(document, 'hidden', { value: true, configurable: true })
    await act(async () => { vi.advanceTimersByTime(3000) })
    expect(cb).not.toHaveBeenCalled()
    Object.defineProperty(document, 'hidden', { value: false, configurable: true })
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    expect(cb).toHaveBeenCalledTimes(1)
  })
})

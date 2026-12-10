/**
 * @vitest-environment jsdom
 * API client GET dedup + TTL cache (1.35.3).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api, clearApiCache, searchGlobal, setToken } from './client'

function jsonResponse(body: unknown) {
  return {
    status: 200,
    ok: true,
    headers: { get: () => null },
    text: async () => JSON.stringify(body),
  } as unknown as Response
}

let fetchMock: ReturnType<typeof vi.fn>

beforeEach(() => {
  clearApiCache()
  localStorage.clear()
  fetchMock = vi.fn(async () => jsonResponse({ ok: true }))
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('GET in-flight dedup', () => {
  it('shares one fetch for identical concurrent GETs', async () => {
    const [a, b] = await Promise.all([api.get('/devices'), api.get('/devices')])
    expect(fetchMock).toHaveBeenCalledTimes(1)
    expect(a).toEqual(b)
  })

  it('does not dedup different paths or sequential GETs', async () => {
    await api.get('/devices')
    await api.get('/devices')
    await api.get('/scans')
    expect(fetchMock).toHaveBeenCalledTimes(3)
  })

  it('never dedups a GET carrying an AbortSignal', async () => {
    await Promise.all([searchGlobal('a', new AbortController().signal), searchGlobal('a', new AbortController().signal)])
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })
})

describe('30s TTL cache for settings / my-settings / engines', () => {
  it('reuses /settings, /my-settings and /engines within the TTL', async () => {
    await api.get('/settings')
    await api.get('/settings')
    await api.get('/my-settings')
    await api.get('/my-settings')
    await api.get('/engines')
    await api.get('/engines')
    expect(fetchMock).toHaveBeenCalledTimes(3)
  })

  it('expires after 30 seconds', async () => {
    vi.useFakeTimers()
    vi.setSystemTime(1_000_000)
    await api.get('/settings')
    vi.setSystemTime(1_000_000 + 29_000)
    await api.get('/settings')
    expect(fetchMock).toHaveBeenCalledTimes(1)
    vi.setSystemTime(1_000_000 + 31_000)
    await api.get('/settings')
    expect(fetchMock).toHaveBeenCalledTimes(2)
  })

  it('a write invalidates its own cache (PUT /settings also drops /engines)', async () => {
    await api.get('/settings')
    await api.get('/engines')
    await api.get('/my-settings')
    expect(fetchMock).toHaveBeenCalledTimes(3)
    await api.put('/settings', { x: '1' })
    await api.get('/settings')
    await api.get('/engines')
    await api.get('/my-settings') // untouched by the settings write
    expect(fetchMock).toHaveBeenCalledTimes(3 + 1 + 2)
  })

  it('a my-settings write invalidates only my-settings', async () => {
    await api.get('/my-settings')
    await api.get('/settings')
    await api.put('/my-settings', { theme: 'x' })
    await api.get('/my-settings')
    await api.get('/settings')
    expect(fetchMock).toHaveBeenCalledTimes(4)
  })

  it('cached values are clones: caller mutation cannot poison the cache', async () => {
    fetchMock.mockImplementation(async () => jsonResponse({ theme: 'a', nested: { n: 1 } }))
    const first = await api.get<{ theme: string; nested: { n: number } }>('/my-settings')
    first.theme = 'mutated'
    first.nested.n = 99
    const second = await api.get<{ theme: string; nested: { n: number } }>('/my-settings')
    expect(second).toEqual({ theme: 'a', nested: { n: 1 } })
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('changing the token clears the cache', async () => {
    await api.get('/settings')
    setToken('another-token')
    await api.get('/settings')
    expect(fetchMock).toHaveBeenCalledTimes(2)
    setToken(null)
  })
})

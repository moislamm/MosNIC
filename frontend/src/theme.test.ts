// @vitest-environment jsdom
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { applyTheme, currentTheme, storedTheme, subscribeTheme, toggleTheme, toggledTheme } from './theme'

describe('named theme single source of truth', () => {
  beforeEach(() => { localStorage.clear(); document.documentElement.className=''; delete document.documentElement.dataset.theme })
  it('migrates legacy dark/light only when no named theme exists', () => {
    localStorage.setItem('mosnic_theme','dark'); expect(storedTheme()).toBe('midnight-teal')
    localStorage.setItem('mosnic.theme','daylight'); expect(storedTheme()).toBe('daylight')
    localStorage.clear(); localStorage.setItem('mosnic_theme','light'); expect(storedTheme()).toBe('daylight')
  })
  it('applyTheme syncs class, storage, legacy mirror and subscribers', () => {
    const seen:string[]=[]; const off=subscribeTheme(t=>seen.push(t))
    applyTheme('daylight'); expect(document.documentElement.classList.contains('dark')).toBe(false)
    applyTheme('midnight-teal'); expect(document.documentElement.classList.contains('dark')).toBe(true)
    expect(localStorage.getItem('mosnic.theme')).toBe('midnight-teal')
    expect(localStorage.getItem('mosnic_theme')).toBe('dark')
    expect(seen).toEqual(['daylight','midnight-teal']); off()
  })
  it('header toggle switches named themes without returning to mosnic-current', () => {
    expect(toggledTheme('daylight')).toBe('midnight-teal')
    expect(toggledTheme('graphite-violet')).toBe('daylight')
    applyTheme('daylight'); expect(toggleTheme()).toBe('midnight-teal'); expect(currentTheme()).toBe('midnight-teal')
    expect(toggleTheme()).toBe('daylight')
  })
})

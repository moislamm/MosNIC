/**
 * @vitest-environment jsdom
 *
 * New Scan mode pre-selection (MosNIC 1.30.12 engine re-arrangement):
 * a Passive/Active Discovery mode entry renders this wizard with one
 * mode pre-selected — and only when the user holds that mode's
 * permission, exactly as the toggle itself is disabled without it.
 * Pre-selection never bypasses a confirmation: Metasploit Prove/Full
 * still arrive unconfirmed.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { ToastProvider } from '../components/ui'

const state = vi.hoisted(() => ({ perms: [] as string[] }))

vi.mock('../api/client', () => ({
  api: {
    get: vi.fn(async () => ({})),
    post: vi.fn(async () => ({})),
    getAssetClasses: vi.fn(async () => []),
    getTags: vi.fn(async () => []),
  },
  asArray: (data: unknown) => (Array.isArray(data) ? data : []),
  getErrorMessage: (e: unknown) => (e instanceof Error ? e.message : String(e)),
}))

vi.mock('../context/AuthContext', () => ({
  usePermissions: () => ({
    hasPermission: (key: string) => state.perms.includes(key),
    roleName: 'test',
    role: 'test',
    permissions: state.perms,
    meLoaded: true,
  }),
  useAuth: () => ({
    user: null,
    logout: () => undefined,
    hasPermission: (key: string) => state.perms.includes(key),
    roleName: 'test',
    meLoaded: true,
    isAdmin: false,
  }),
}))

vi.mock('../components/TargetScope', () => ({
  TargetBuilder: ({ onTargetsChange }: { onTargetsChange: (t: string[]) => void }) => (
    <button type="button" onClick={() => onTargetsChange(['192.168.1.10'])}>
      set target
    </button>
  ),
  scopeSummary: () => '',
  useTargetValidation: () => ({ result: null, loading: false }),
}))

import NewScan, { type NewScanPreset } from './NewScan'

afterEach(() => cleanup())

/** Render the wizard and walk to step 3 (Ports & options). */
function renderAtOptions(preset: NewScanPreset | undefined, perms: string[]) {
  state.perms = perms
  render(
    <MemoryRouter>
      <ToastProvider>
        <NewScan preset={preset} />
      </ToastProvider>
    </MemoryRouter>,
  )
  fireEvent.click(screen.getByText('set target'))
  fireEvent.click(screen.getByText('Next'))
  fireEvent.click(screen.getByText('Next'))
}

function checkbox(label: RegExp): HTMLInputElement {
  return screen.getByLabelText(label) as HTMLInputElement
}

describe('NewScan mode pre-selection (1.30.12)', () => {
  it('nuclei-safe pre-ticks Nuclei only — not the default-credential check', () => {
    renderAtOptions('nuclei-safe', ['vuln.run'])
    expect(screen.getByRole('heading', { name: 'Nuclei (Safe)' })).toBeTruthy()
    expect(checkbox(/Include vulnerability scan \(Nuclei\)/).checked).toBe(true)
    expect(checkbox(/Default credential check/).checked).toBe(false)
  })

  it('nuclei-safe without vuln.run selects nothing and disables the toggle', () => {
    renderAtOptions('nuclei-safe', [])
    const box = checkbox(/Include vulnerability scan \(Nuclei\)/)
    expect(box.checked).toBe(false)
    expect(box.disabled).toBe(true)
    expect(checkbox(/Default credential check/).checked).toBe(false)
  })

  it('zap-active pre-ticks ZAP only with pentest.zap', () => {
    renderAtOptions('zap-active', ['pentest.zap'])
    expect(checkbox(/Check websites for common weaknesses/).checked).toBe(true)
    cleanup()
    renderAtOptions('zap-active', [])
    const box = checkbox(/Check websites for common weaknesses/)
    expect(box.checked).toBe(false)
    expect(box.disabled).toBe(true)
  })

  it('default-creds pre-ticks the check only with vuln.run', () => {
    renderAtOptions('default-creds', ['vuln.run'])
    expect(checkbox(/Default credential check/).checked).toBe(true)
    expect(checkbox(/Include vulnerability scan \(Nuclei\)/).checked).toBe(false)
    cleanup()
    renderAtOptions('default-creds', [])
    expect(checkbox(/Default credential check/).checked).toBe(false)
  })

  it('metasploit-check pre-enables Check with its permission', () => {
    renderAtOptions('metasploit-check', ['pentest.metasploit.check'])
    expect(checkbox(/Exploit checks \(Metasploit\)/).checked).toBe(true)
    expect(screen.getByRole('button', { name: /Check only/ }).getAttribute('aria-pressed')).toBe('true')
  })

  it('metasploit-prove pre-selects Prove but leaves it unconfirmed', () => {
    renderAtOptions('metasploit-prove', ['pentest.metasploit.check', 'pentest.metasploit.prove'])
    expect(checkbox(/Exploit checks \(Metasploit\)/).checked).toBe(true)
    expect(screen.getByRole('button', { name: /Try to prove it/ }).getAttribute('aria-pressed')).toBe('true')
    // Confirmation is not done for the user.
    expect(screen.getByText('Confirmation needed')).toBeTruthy()
    expect(checkbox(/Yes, run/).checked).toBe(false)
  })

  it('metasploit-full without the full permission selects no tier', () => {
    renderAtOptions('metasploit-full', ['pentest.metasploit.check'])
    // Exploit checks stay off; enabling them manually lands on Check,
    // never on the unpermitted Full tier.
    const box = checkbox(/Exploit checks \(Metasploit\)/)
    expect(box.checked).toBe(false)
    fireEvent.click(box)
    expect(screen.getByRole('button', { name: /Check only/ }).getAttribute('aria-pressed')).toBe('true')
    expect(screen.getByRole('button', { name: /Full test/ }).getAttribute('aria-pressed')).toBe('false')
  })

  it('nuclei-full pre-ticks Nuclei + Full but leaves it unconfirmed (1.33.1)', () => {
    renderAtOptions('nuclei-full', ['vuln.run', 'vuln.nuclei.full'])
    expect(screen.getByRole('heading', { name: 'Nuclei (Full)' })).toBeTruthy()
    expect(checkbox(/Include vulnerability scan \(Nuclei\)/).checked).toBe(true)
    expect(checkbox(/Full mode — include intrusive templates/).checked).toBe(true)
    expect(screen.getByText(/Full mode can disrupt services/)).toBeTruthy()
    expect(screen.getByText(/dos, intrusive, fuzz, bruteforce, local, txt-service and default-login/)).toBeTruthy()
    expect(checkbox(/I understand and confirm Full mode/).checked).toBe(false)
  })

  it('nuclei-full without vuln.nuclei.full selects nothing and disables Full', () => {
    renderAtOptions('nuclei-full', ['vuln.run'])
    const box = checkbox(/Full mode — include intrusive templates/)
    expect(box.checked).toBe(false)
    expect(box.disabled).toBe(true)
    expect(screen.getByText(/vuln\.nuclei\.full/)).toBeTruthy()
  })

  it('no preset keeps every mode off (generic New Scan unchanged)', () => {
    renderAtOptions(undefined, ['vuln.run', 'vuln.nuclei.full', 'pentest.zap', 'pentest.metasploit.check'])
    expect(screen.getByRole('heading', { name: 'New Scan' })).toBeTruthy()
    expect(checkbox(/Include vulnerability scan \(Nuclei\)/).checked).toBe(false)
    expect(checkbox(/Full mode — include intrusive templates/).checked).toBe(false)
    expect(checkbox(/Check websites for common weaknesses/).checked).toBe(false)
    expect(checkbox(/Exploit checks \(Metasploit\)/).checked).toBe(false)
    expect(checkbox(/Default credential check/).checked).toBe(false)
  })
})

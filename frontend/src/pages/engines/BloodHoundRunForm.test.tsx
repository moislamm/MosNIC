/**
 * @vitest-environment jsdom
 *
 * BloodHound run form (MosNIC 1.33.0, brief §2.5): three plain
 * steps, domain picker + add-domain, scope gating (junior view
 * only), question cards with blocked reasons, deep confirmation
 * naming the domain exactly, Advanced collapsed with timing only,
 * typed password cleared on submit, and no method/query/flag field.
 * Plus the answers view: path steps and answer summaries in plain
 * words above the generic table.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'

const auth = vi.hoisted(() => ({ perms: [] as string[] }))

vi.mock('../../api/client', () => ({
  createBloodHoundDomain: vi.fn(),
  createEngineRun: vi.fn(),
  deleteBloodHoundDomain: vi.fn(),
  getErrorMessage: (e: unknown) => (e instanceof Error ? e.message : String(e)),
  listBloodHoundDomains: vi.fn(),
  listEngineCredentials: vi.fn().mockResolvedValue([]),
  updateBloodHoundDomain: vi.fn(),
}))

vi.mock('../../context/AuthContext', () => ({
  usePermissions: () => ({
    hasPermission: (key: string) => auth.perms.includes(key),
    permissions: auth.perms,
    role: null,
    roleName: 'senior',
    meLoaded: true,
  }),
}))

vi.mock('../../components/Access', () => ({
  PermissionNote: ({ permission }: { permission: string }) => (
    <span>Needs {permission}</span>
  ),
}))

vi.mock('../../components/ui', () => ({
  Badge: ({ children }: { children: ReactNode }) => <span>{children}</span>,
  Button: ({ children, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) => (
    <button {...props}>{children}</button>
  ),
  ErrorBox: ({ message }: { message: string }) => <div role="alert">{message}</div>,
  formatDateTime: (v?: string | null) => v ?? '',
  useToast: () => ({ push: vi.fn() }),
}))

import {
  createBloodHoundDomain,
  createEngineRun,
  listBloodHoundDomains,
} from '../../api/client'
import BloodHoundResults from './BloodHoundResults'
import BloodHoundRunForm from './BloodHoundRunForm'

const SENIOR = [
  'bloodhound.view',
  'bloodhound.run',
  'bloodhound.collect.scoped',
  'bloodhound.collect.full',
  'bloodhound.query.sensitive',
]
const JUNIOR = ['bloodhound.view']

const DOMAIN = {
  id: 7,
  domain: 'corp.example.com',
  dc_host: 'dc01.corp.example.com',
  dc_ip: '192.168.1.10',
  scope_default: 'dc_only',
  schedule: 'off',
  credential_set_id: null,
  last_collect_at: '2026-12-01T10:00:00Z',
  last_object_count: 1234,
}

afterEach(() => cleanup())
beforeEach(() => {
  vi.clearAllMocks()
  auth.perms = [...SENIOR]
  vi.mocked(listBloodHoundDomains).mockResolvedValue([DOMAIN] as never)
})

function renderForm(canRun = true) {
  return render(<BloodHoundRunForm canRun={canRun} onCreated={vi.fn()} />)
}

async function pickDomain() {
  fireEvent.click(await screen.findByLabelText(/corp\.example\.com/))
}

describe('BloodHoundRunForm (1.33.0)', () => {
  it('shows the three plain steps, domain picker and question cards, with no method/query/flag field', async () => {
    renderForm()
    expect(screen.getByText(/1\. Pick a domain/)).toBeTruthy()
    expect(screen.getByText(/2\. Pick what you want to find out/)).toBeTruthy()
    expect(screen.getByText(/3\. Supply a login once/)).toBeTruthy()
    expect(await screen.findByText(/dc01\.corp\.example\.com/)).toBeTruthy()
    expect(screen.getByText(/1,234 objects/)).toBeTruthy()
    expect(screen.getByText('Who can become Domain Admin, and how?')).toBeTruthy()
    expect(screen.getByText('What changed since the last collect?')).toBeTruthy()
    expect(screen.queryByLabelText(/cypher/i)).toBeNull()
    expect(screen.queryByLabelText(/collection method/i)).toBeNull()
    expect(screen.queryByLabelText(/flag/i)).toBeNull()
    expect(screen.queryByLabelText(/neo4j/i)).toBeNull()
  })

  it('junior is view-only: no scope radios, sensitive cards say ask a senior', async () => {
    auth.perms = [...JUNIOR]
    renderForm(false)
    expect(await screen.findByText(/cannot start a collect/)).toBeTruthy()
    expect(document.querySelector('input[name="bloodhound-scope"]')).toBeNull()
    expect(screen.getAllByText(/Sensitive — ask a senior/).length).toBeGreaterThan(0)
    expect((screen.getByRole('button', { name: 'Run BloodHound' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('question cards block on scope with the reason shown', async () => {
    renderForm()
    await pickDomain()
    const q1 = screen.getByLabelText(/Who can become Domain Admin/) as HTMLInputElement
    expect(q1.disabled).toBe(true)
    expect(screen.getAllByText(/Needs a standard collect/).length).toBeGreaterThan(0)
    fireEvent.click(document.querySelector('input[name="bloodhound-scope"][value="standard"]')!)
    expect(
      (screen.getByLabelText(/Who can become Domain Admin/) as HTMLInputElement).disabled,
    ).toBe(false)
    const q11 = screen.getByLabelText(/certificate templates/) as HTMLInputElement
    expect(q11.disabled).toBe(true)
    expect(screen.getByText(/Needs a deep collect/)).toBeTruthy()
  })

  it('add-domain posts FQDN + DC and selects the new domain', async () => {
    vi.mocked(listBloodHoundDomains).mockResolvedValue([] as never)
    vi.mocked(createBloodHoundDomain).mockResolvedValue(DOMAIN as never)
    renderForm()
    expect(await screen.findByText(/No domains yet/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Add a domain' }))
    fireEvent.change(screen.getByLabelText('Domain name'), {
      target: { value: 'corp.example.com' },
    })
    fireEvent.change(screen.getByLabelText('Domain controller hostname'), {
      target: { value: 'dc01.corp.example.com' },
    })
    vi.mocked(listBloodHoundDomains).mockResolvedValue([DOMAIN] as never)
    fireEvent.click(screen.getByRole('button', { name: 'Add domain' }))
    await waitFor(() => expect(createBloodHoundDomain).toHaveBeenCalledTimes(1))
    expect(createBloodHoundDomain).toHaveBeenCalledWith(
      expect.objectContaining({
        domain: 'corp.example.com',
        dc_host: 'dc01.corp.example.com',
        scope_default: 'dc_only',
        schedule: 'off',
      }),
    )
    await waitFor(() =>
      expect(
        (document.querySelector('input[name="bloodhound-domain"]') as HTMLInputElement).checked,
      ).toBe(true),
    )
  })

  it('deep requires confirmation naming the domain exactly; submit clears the password', async () => {
    vi.mocked(createEngineRun).mockResolvedValue({ id: 'run-1' } as never)
    renderForm()
    await pickDomain()
    fireEvent.click(document.querySelector('input[name="bloodhound-scope"][value="deep"]')!)
    fireEvent.click(screen.getByLabelText(/certificate templates/))
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'readonly-user' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'secret' } })
    expect(screen.getByText(/contacts every computer in the domain/)).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Run BloodHound' }))
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(createEngineRun).not.toHaveBeenCalled()

    fireEvent.click(screen.getByLabelText(/I understand/))
    fireEvent.change(screen.getByLabelText(/Type the domain exactly/), {
      target: { value: 'corp.example.com' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Run BloodHound' }))
    await waitFor(() => expect(createEngineRun).toHaveBeenCalledTimes(1))
    expect(createEngineRun).toHaveBeenCalledWith('bloodhound', {
      target: 'corp.example.com',
      options: expect.objectContaining({
        domain_id: 7,
        scope: 'deep',
        questions: ['Q11'],
        username: 'readonly-user',
        password: 'secret',
        domain: 'corp.example.com',
        local_auth: false,
        bloodhound_confirmed: true,
        bloodhound_confirm_domain: 'corp.example.com',
        advanced: {},
      }),
    })
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('')
  })

  it('Advanced is collapsed by default and holds timing only', async () => {
    renderForm()
    const toggle = screen.getByRole('button', { name: /Advanced/ })
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    expect(screen.queryByLabelText(/Timeout/)).toBeNull()
    fireEvent.click(toggle)
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByLabelText(/Timeout in seconds/)).toBeTruthy()
    expect(screen.getByLabelText(/Collect throttle/)).toBeTruthy()
    expect(screen.queryByLabelText(/cypher/i)).toBeNull()
  })
})

describe('BloodHoundResults (1.33.0)', () => {
  it('renders answer summaries and path steps in plain words', () => {
    render(
      <BloodHoundResults
        results={[
          {
            id: 'a1',
            kind: 'answer',
            value: 'Q1',
            source: 'bloodhound',
            extra: {
              question: 'Who can become Domain Admin, and how?',
              summary: '1 user can become Domain Admin (shortest path: 3 steps).',
              count: 1,
              top: ['Sarah'],
            },
          } as never,
          {
            id: 'p1',
            kind: 'path',
            value: 'Q1 Sarah',
            source: 'bloodhound',
            extra: {
              steps: [
                { from: 'Sarah', relation: 'is in', to: 'Helpdesk' },
                'Helpdesk is admin on PC-12',
                { principal: 'PC-12', relationship: 'has a session for', next: 'Domain Admin' },
              ],
              length: 3,
              target: 'Domain Admins',
            },
          } as never,
        ]}
      />,
    )
    expect(screen.getByText('Who can become Domain Admin, and how?')).toBeTruthy()
    expect(screen.getByText(/shortest path: 3 steps/)).toBeTruthy()
    expect(screen.getByText('Sarah is in Helpdesk')).toBeTruthy()
    expect(screen.getByText('Helpdesk is admin on PC-12')).toBeTruthy()
    expect(screen.getByText('PC-12 has a session for Domain Admin')).toBeTruthy()
  })

  it('renders nothing for rows without answers or paths', () => {
    const { container } = render(
      <BloodHoundResults
        results={[{ id: 'd1', kind: 'domain', value: 'corp.example.com', extra: {} } as never]}
      />,
    )
    expect(container.textContent).toBe('')
  })
})

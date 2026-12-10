/**
 * @vitest-environment jsdom
 *
 * NetExec run form (MosNIC 1.32.0, brief §2.5): three plain steps,
 * tier gating (junior sees Check only), credential presets say
 * "needs a login", confirmation gate for Prove, Advanced collapsed
 * by default, typed inputs work, and no protocol/module/flag field.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import type { ReactNode } from 'react'

const auth = vi.hoisted(() => ({ perms: [] as string[] }))

vi.mock('../../api/client', () => ({
  api: { get: vi.fn().mockResolvedValue([]) },
  createEngineRun: vi.fn(),
  getErrorMessage: (e: unknown) => (e instanceof Error ? e.message : String(e)),
  listEngineCredentials: vi.fn().mockResolvedValue([]),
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

vi.mock('../../components/TargetListInput', () => ({
  TargetListInput: () => <div>Shared scan list / watchlist</div>,
}))

vi.mock('../../components/ui', () => ({
  Badge: ({ children }: { children: ReactNode }) => <span>{children}</span>,
  Button: ({ children, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) => (
    <button {...props}>{children}</button>
  ),
  ErrorBox: ({ message }: { message: string }) => <div role="alert">{message}</div>,
  useToast: () => ({ push: vi.fn() }),
}))

import { createEngineRun } from '../../api/client'
import NetExecRunForm from './NetExecRunForm'

const SENIOR = [
  'netexec.view',
  'netexec.run',
  'pentest.netexec.check',
  'pentest.netexec.prove',
  'pentest.netexec.full',
]
const JUNIOR = ['netexec.view', 'pentest.netexec.check']

afterEach(() => cleanup())
beforeEach(() => {
  vi.clearAllMocks()
  auth.perms = [...SENIOR]
})

function renderForm(canRun = true) {
  return render(
    <MemoryRouter>
      <NetExecRunForm canRun={canRun} onCreated={vi.fn()} />
    </MemoryRouter>,
  )
}

describe('NetExecRunForm (1.32.0)', () => {
  it('shows the three plain steps and preset cards, with no protocol/module/flag field', () => {
    renderForm()
    expect(screen.getByText(/1\. Pick a computer/)).toBeTruthy()
    expect(screen.getByText(/2\. Pick what you want to find out/)).toBeTruthy()
    expect(screen.getByText(/3\. If a check needs a login/)).toBeTruthy()
    expect(screen.getByText('Quick Windows health check')).toBeTruthy()
    expect(screen.getByText('Check for weak / common passwords')).toBeTruthy()
    expect(screen.queryByLabelText(/protocol/i)).toBeNull()
    expect(screen.queryByLabelText(/module/i)).toBeNull()
    expect(screen.queryByLabelText(/flag/i)).toBeNull()
  })

  it('junior sees Check only — no Prove/Full tier or cards', () => {
    auth.perms = [...JUNIOR]
    renderForm(false)
    expect(document.querySelector('input[name="netexec-tier"][value="check"]')).toBeTruthy()
    expect(document.querySelector('input[name="netexec-tier"][value="prove"]')).toBeNull()
    expect(document.querySelector('input[name="netexec-tier"][value="full"]')).toBeNull()
    expect(screen.queryByText('List users and admins')).toBeNull()
    expect(screen.queryByText('Check for weak / common passwords')).toBeNull()
    expect(screen.queryByText(/Prove —/)).toBeNull()
  })

  it('credential presets say needs a login and unlock once typed', () => {
    renderForm()
    const card = screen.getByLabelText(/List users and admins/) as HTMLInputElement
    expect(card.disabled).toBe(true)
    expect(screen.getAllByText(/Needs a login — add one in step 3/).length).toBeGreaterThan(0)
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'testuser' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'secret' } })
    expect((screen.getByLabelText(/List users and admins/) as HTMLInputElement).disabled).toBe(false)
  })

  it('Advanced is collapsed by default and opens on click', () => {
    renderForm()
    const toggle = screen.getByRole('button', { name: /Advanced/ })
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    expect(screen.queryByLabelText(/Threads/)).toBeNull()
    fireEvent.click(toggle)
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
    const threads = screen.getByLabelText(/Threads/) as HTMLInputElement
    fireEvent.change(threads, { target: { value: '4' } })
    expect(threads.value).toBe('4')
    expect(screen.getByText(/read-only/)).toBeTruthy()
  })

  it('Prove requires confirmation naming a picked computer before it runs', async () => {
    vi.mocked(createEngineRun).mockResolvedValue({ id: 'run-1' } as never)
    renderForm()
    fireEvent.change(screen.getByLabelText('Computers'), {
      target: { value: '192.168.1.45' },
    })
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'testuser' } })
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'secret' } })
    fireEvent.click(screen.getByLabelText(/List users and admins/))
    expect(screen.getByText(/each try is logged on that computer/)).toBeTruthy()

    fireEvent.click(screen.getByRole('button', { name: 'Run NetExec' }))
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(createEngineRun).not.toHaveBeenCalled()

    fireEvent.click(screen.getByLabelText(/I understand/))
    fireEvent.change(screen.getByLabelText(/Type one of the picked computers/), {
      target: { value: '192.168.1.45' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Run NetExec' }))
    await waitFor(() => expect(createEngineRun).toHaveBeenCalledTimes(1))
    expect(createEngineRun).toHaveBeenCalledWith('netexec', {
      target: '192.168.1.45',
      options: expect.objectContaining({
        presets: ['P1', 'P3'],
        tier: 'prove',
        confirmed: true,
        confirm_target: '192.168.1.45',
        username: 'testuser',
        password: 'secret',
      }),
    })
    // The typed password is cleared after the run starts.
    expect((screen.getByLabelText('Password') as HTMLInputElement).value).toBe('')
  })

  it('spray inputs appear only in the Full tier', () => {
    renderForm()
    expect(screen.queryByLabelText(/Accounts to check/)).toBeNull()
    fireEvent.click(document.querySelector('input[name="netexec-tier"][value="full"]')!)
    expect(screen.getByLabelText(/Accounts to check/)).toBeTruthy()
    expect(screen.getByLabelText(/Weak password/)).toBeTruthy()
    expect(screen.getAllByText(/can lock an account/).length).toBeGreaterThan(0)
  })
})

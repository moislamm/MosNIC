/**
 * @vitest-environment jsdom
 *
 * Master Scan run form (MosNIC 1.30.11): the form renders with Smart
 * chain preselected, mode switching re-renders the engine list
 * (sequential shows the reorderable order, parallel shows the
 * auto-groups), a disabled engine is unchecked + uncheckable with
 * "Disabled in Settings", Prowler is unavailable without a cloud
 * credential, and starting a run posts the brief's plan shape.
 */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { ToastProvider } from '../components/ui'

vi.mock('../api/client', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
  },
  asArray: (data: unknown) => (Array.isArray(data) ? data : []),
  getErrorMessage: (e: unknown) => (e instanceof Error ? e.message : String(e)),
  listEngines: vi.fn(),
  listEngineCredentials: vi.fn(),
}))

vi.mock('../api/masterScans', () => ({
  bulkDeleteMasterScans: vi.fn(),
  createMasterScan: vi.fn(),
  listMasterScans: vi.fn(),
}))

vi.mock('../context/AuthContext', () => ({
  usePermissions: () => ({
    hasPermission: () => true,
    roleName: 'superadmin',
    role: 'superadmin',
    permissions: [],
    meLoaded: true,
  }),
}))

import { api, listEngineCredentials, listEngines } from '../api/client'
import { createMasterScan, listMasterScans } from '../api/masterScans'
import MasterScan, { ENGINE_GROUPS } from './MasterScan'

afterEach(() => cleanup())

const ALL_ENGINE_SLUGS = [
  'harvester', 'amass', 'whatweb', 'nikto', 'gobuster', 'ffuf', 'snmp',
  'masscan', 'zmap', 'prowler', 'massdns', 'subfinder', 'neighbours',
  'wmi', 'sweep', 'zeroconf', 'banner', 'flow', 'firewall', 'ssh',
]

function mockEngines(disabled: string[] = []) {
  vi.mocked(listEngines).mockResolvedValue(
    ALL_ENGINE_SLUGS.map((slug) => ({
      slug,
      label: slug,
      version: '1.0',
      kind: 'engine',
      group: 'test',
      enabled: !disabled.includes(slug),
    })),
  )
}

function mockApi() {
  vi.mocked(api.get).mockImplementation(async (path: string) => {
    if (path === '/settings') return { masterscan_enabled: 'true' }
    return {}
  })
  vi.mocked(api.post).mockImplementation(async (path: string) => {
    if (path === '/scans/validate') {
      return {
        entries: [{ input: '192.168.1.0/24', kind: 'cidr', classification: 'private', hosts: 256 }],
        total_hosts: 256,
        allowed: true,
        errors: [],
        requires_public_confirmation: false,
        out_of_scope: [],
      }
    }
    return {}
  })
  vi.mocked(listMasterScans).mockResolvedValue([])
  vi.mocked(listEngineCredentials).mockResolvedValue([])
  vi.mocked(createMasterScan).mockResolvedValue({
    id: 'master-1',
    name: null,
    targets: ['192.168.1.0/24'],
    mode: 'smart',
    status: 'pending',
  } as never)
}

function renderPage() {
  return render(
    <MemoryRouter>
      <ToastProvider>
        <MasterScan />
      </ToastProvider>
    </MemoryRouter>,
  )
}

describe('MasterScan run form (1.30.11)', () => {
  it('renders with Smart chain preselected and the handoff toggles shown', async () => {
    mockEngines()
    mockApi()
    renderPage()
    expect(await screen.findByRole('heading', { name: 'Master Scan' })).toBeTruthy()
    const smart = screen.getByRole('button', { name: /Smart chain/ })
    expect(smart.getAttribute('aria-pressed')).toBe('true')
    expect(screen.getByText('Hand-offs — what each result triggers')).toBeTruthy()
    expect(screen.getByText('Subdomains found — try Amass as a backup')).toBeTruthy()
    // ffuf's rule is off by default (the weakest rule).
    const ffufRule = screen.getByText('Hidden pages were found — fuzz for more').closest('label') as HTMLElement
    expect((within(ffufRule).getByRole('checkbox') as HTMLInputElement).checked).toBe(false)
  })

  it('switching to sequential shows the reorderable order; parallel shows the auto-groups', async () => {
    mockEngines()
    mockApi()
    renderPage()
    await screen.findByRole('heading', { name: 'Master Scan' })
    fireEvent.click(screen.getByRole('button', { name: /One by one/ }))
    expect(await screen.findByText('Run order')).toBeTruthy()
    expect(screen.getByLabelText('Move Masscan up')).toBeTruthy()
    expect(screen.getByLabelText('Move Masscan down')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /At the same time/ }))
    expect(await screen.findByText('Running groups')).toBeTruthy()
    expect(screen.getByText(/Group 1:/)).toBeTruthy()
    expect(screen.queryByText('Run order')).toBeNull()
  })

  it('a disabled engine is unchecked and uncheckable with "Disabled in Settings"', async () => {
    mockEngines(['masscan'])
    mockApi()
    renderPage()
    await screen.findByRole('heading', { name: 'Master Scan' })
    expect(await screen.findByText('Disabled in Settings.')).toBeTruthy()
    const picker = screen.getByText('Which tools should run?').closest('fieldset') as HTMLElement
    const box = within(picker).getByLabelText(/Masscan/) as HTMLInputElement
    expect(box.disabled).toBe(true)
    expect(box.checked).toBe(false)
  })

  it('Prowler is unavailable without a cloud credential', async () => {
    mockEngines()
    mockApi()
    renderPage()
    await screen.findByRole('heading', { name: 'Master Scan' })
    expect(await screen.findByText(/Needs a cloud credential/)).toBeTruthy()
    const picker = screen.getByText('Which tools should run?').closest('fieldset') as HTMLElement
    const box = within(picker).getByLabelText(/Prowler/) as HTMLInputElement
    expect(box.disabled).toBe(true)
  })

  it('Validate shows the resolved hosts, and Start posts the plan', async () => {
    mockEngines()
    mockApi()
    renderPage()
    await screen.findByRole('heading', { name: 'Master Scan' })
    fireEvent.change(screen.getByLabelText('Targets'), { target: { value: '192.168.1.0/24' } })
    fireEvent.click(screen.getByRole('button', { name: 'Validate' }))
    expect(await screen.findByText(/256 hosts/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Start master scan' }))
    await vi.waitFor(() => expect(vi.mocked(createMasterScan)).toHaveBeenCalled())
    const payload = vi.mocked(createMasterScan).mock.calls[0][0]
    expect(payload.mode).toBe('smart')
    expect(payload.targets).toEqual(['192.168.1.0/24'])
    expect(payload.engines).toContain('masscan')
    expect(payload.engines).toContain('nmap')
    expect(payload.engines).not.toContain('zmap')
    expect(payload.fast_scanner).toBe('masscan')
    expect(payload.handoffs?.R7).toBe(false)
    expect(payload.handoffs?.R1).toBe(true)
    expect(payload.engine_options?.nmap).toMatchObject({ vulnerability_scan: true, zap_scan: true })
  })
  it('picker groups offered engines Passive/Active as in the nav (1.30.12)', () => {
    expect(ENGINE_GROUPS.map((g) => g.label)).toEqual(['Passive Discovery', 'Active Discovery'])
    expect(ENGINE_GROUPS[0].slugs).toEqual([
      'nmap', 'nikto', 'whatweb', 'prowler', 'snmp', 'masscan', 'zmap',
      'harvester', 'amass', 'subfinder', 'massdns',
    ])
    expect(ENGINE_GROUPS[1].slugs).toEqual(['gobuster', 'ffuf'])
    // Offered set unchanged: 13 engines, continuous Deep Discovery
    // collectors still not offered (SNMP was already offered).
    const offered = ENGINE_GROUPS.flatMap((g) => g.slugs)
    expect(offered).toHaveLength(13)
    for (const slug of ['neighbours', 'wmi', 'ssh', 'sweep', 'zeroconf', 'banner', 'flow', 'correlation', 'firewall']) {
      expect(offered).not.toContain(slug)
    }
  })
})

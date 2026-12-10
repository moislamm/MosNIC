/**
 * @vitest-environment jsdom
 *
 * Traceroute form + results (MosNIC 1.34.0): typed destination,
 * protocol cards, source label, Advanced collapsed, public
 * warning/typed confirmation, create body; hop cards + table,
 * silent hops, interpretation, DB-IP attribution and compare.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'

const auth = vi.hoisted(() => ({ perms: [] as string[] }))

vi.mock('../../api/client', () => ({
  api: { get: vi.fn() },
  compareTracerouteRuns: vi.fn(),
  createEngineRun: vi.fn(),
  getErrorMessage: (e: unknown) => (e instanceof Error ? e.message : String(e)),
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
  PermissionNote: ({ permission }: { permission: string }) => <span>Needs {permission}</span>,
}))

vi.mock('./TracerouteGeoMap', () => ({
  default: () => <div data-testid="geo-map">Geo map mock</div>,
  hopKey: (h: { ttl: number; responderIp: string | null }) =>
    `${h.ttl}:${h.responderIp ?? '*'}`,
}))
vi.mock('../../components/IntelLookup', () => ({
  IntelButton: ({ target }: { target: string }) => <button type="button">WHOIS {target}</button>,
  isPublicIp: (ip: string) => !ip.startsWith('192.168.'),
}))
vi.mock('../../components/ui', () => ({
  Badge: ({ children }: { children: ReactNode }) => <span>{children}</span>,
  Card: ({ children, className }: { children: ReactNode; className?: string }) => (
    <div className={className}>{children}</div>
  ),
  CollapseToggle: ({ collapsed, label, onToggle }: {
    collapsed: boolean; label: string; onToggle: () => void
  }) => (
    <button type="button" aria-expanded={!collapsed}
      aria-label={collapsed ? `Expand ${label}` : `Collapse ${label}`}
      onClick={onToggle} />
  ),
  Button: ({ children, ...props }: React.ButtonHTMLAttributes<HTMLButtonElement>) => (
    <button {...props}>{children}</button>
  ),
  ErrorBox: ({ message }: { message: string }) => <div role="alert">{message}</div>,
  formatDateTime: (v?: string | null) => v ?? '',
  useToast: () => ({ push: vi.fn() }),
}))

import { api, compareTracerouteRuns, createEngineRun } from '../../api/client'
import type { EngineResult, EngineRun } from '../../api/types'
import TracerouteResults from './TracerouteResults'
import TracerouteRunForm from './TracerouteRunForm'

const SENIOR = ['traceroute.view', 'traceroute.run', 'traceroute.run.public']
const JUNIOR = ['traceroute.view', 'traceroute.run']

afterEach(() => cleanup())
beforeEach(() => {
  vi.clearAllMocks()
  auth.perms = [...SENIOR]
  vi.mocked(api.get).mockResolvedValue({})
  vi.mocked(createEngineRun).mockResolvedValue({ id: 'run-1', target: 'x', status: 'pending' } as EngineRun)
})

describe('TracerouteRunForm (1.34.0)', () => {
  it('shows destination, protocol cards and source; Advanced starts collapsed', async () => {
    render(<TracerouteRunForm canRun onCreated={vi.fn()} />)
    expect(screen.getByLabelText('Destination')).toBeTruthy()
    for (const label of ['ICMP', 'UDP', 'TCP', 'HTTP (TCP/80)', 'HTTPS (TCP/443)', 'DNS (port 53)']) {
      expect(screen.getAllByLabelText(new RegExp(label.replace(/[()]/g, '\\$&'))).length).toBeGreaterThan(0)
    }
    expect(screen.getByText(/This MosNIC server/)).toBeTruthy()
    expect(screen.getByText(/replies\s+may return by a different route/)).toBeTruthy()
    expect(screen.queryByLabelText('Max hops')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Advanced options' }))
    expect(screen.getByLabelText('Max hops')).toBeTruthy()
    expect(screen.getByLabelText('Probes per hop')).toBeTruthy()
    expect(screen.getByLabelText('Address family')).toBeTruthy()
    expect(screen.getByLabelText(/Paris mode/)).toBeTruthy()
    expect(screen.getByLabelText(/Reverse DNS/)).toBeTruthy()
  })

  it('runs a LAN destination with the contract body', async () => {
    const onCreated = vi.fn()
    render(<TracerouteRunForm canRun onCreated={onCreated} />)
    fireEvent.change(screen.getByLabelText('Destination'), { target: { value: '192.168.1.1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Run traceroute' }))
    await waitFor(() => expect(createEngineRun).toHaveBeenCalledTimes(1))
    expect(createEngineRun).toHaveBeenCalledWith(
      'traceroute',
      expect.objectContaining({
        target: '192.168.1.1',
        options: expect.objectContaining({ probe_type: 'https', destination_port: 443, source_node_id: null }),
      }),
    )
    expect(onCreated).toHaveBeenCalled()
  })

  it('public destination warns and needs tick + typed confirmation', async () => {
    render(<TracerouteRunForm canRun onCreated={vi.fn()} />)
    fireEvent.change(screen.getByLabelText('Destination'), { target: { value: '8.8.8.8' } })
    expect(screen.getByText(/Public destination/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Run traceroute' }))
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(createEngineRun).not.toHaveBeenCalled()
    fireEvent.click(screen.getByLabelText(/I understand this sends/))
    fireEvent.change(screen.getByLabelText('Type the destination to confirm'), {
      target: { value: '8.8.8.8' },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Run traceroute' }))
    await waitFor(() => expect(createEngineRun).toHaveBeenCalledTimes(1))
    const body = vi.mocked(createEngineRun).mock.calls[0][1] as { options: Record<string, unknown> }
    expect(body.options.public_confirmed).toBe(true)
    expect(body.options.confirm_destination).toBe('8.8.8.8')
  })

  it('junior cannot run to a literal public IP and sees why', () => {
    auth.perms = [...JUNIOR]
    render(<TracerouteRunForm canRun onCreated={vi.fn()} />)
    fireEvent.change(screen.getByLabelText('Destination'), { target: { value: '8.8.8.8' } })
    expect(screen.getByText('Needs traceroute.run.public')).toBeTruthy()
    expect(
      (screen.getByRole('button', { name: 'Run traceroute' }) as HTMLButtonElement).disabled,
    ).toBe(true)
  })

  it('a pasted URL becomes its host with the HTTPS preset on blur', () => {
    render(<TracerouteRunForm canRun onCreated={vi.fn()} />)
    const input = screen.getByLabelText('Destination') as HTMLInputElement
    fireEvent.change(input, { target: { value: 'https://example.com/page' } })
    fireEvent.blur(input)
    expect(input.value).toBe('example.com')
    expect(
      (document.querySelector('input[name="traceroute-probe-type"][value="https"]') as HTMLInputElement).checked,
    ).toBe(true)
  })

  it('settings defaults pre-fill probe type and hops', async () => {
    vi.mocked(api.get).mockResolvedValue({
      traceroute_default_probe_type: 'https',
      traceroute_default_max_hops: '20',
      traceroute_public_enabled: 'false',
    })
    render(<TracerouteRunForm canRun onCreated={vi.fn()} />)
    await waitFor(() =>
      expect((document.querySelector('input[name="traceroute-probe-type"][value="https"]') as HTMLInputElement).checked).toBe(true),
    )
    fireEvent.change(screen.getByLabelText('Destination'), { target: { value: '8.8.8.8' } })
    expect(screen.getByText(/currently switched off in Settings/)).toBeTruthy()
  })
})

const RUN = {
  id: 'run-2',
  target: 'example.com',
  status: 'completed',
  created_at: '2026-12-08T01:00:00Z',
  options: {
    destination_input: 'example.com',
    destination_ip: '203.0.113.9',
    address_family: 'ipv4',
    probe_type: 'https',
    destination_port: 443,
    transport: 'tcp',
    source_label: 'This MosNIC server',
    summary: {
      reached: true,
      hop_count: 3,
      final_avg_ms: 12.5,
      final_loss_pct: 0,
      silent_hops: [2],
      asn_path: ['64500'],
      notes: ['Destination reached in 3 hops.'],
      geo_attribution: 'IP Geolocation by DB-IP',
    },
  },
} as unknown as EngineRun

const RESULTS: EngineResult[] = [
  {
    id: 1, kind: 'hop', value: '1:192.168.1.1', source: 'probe',
    extra: {
      ttl: 1, responder_ip: '192.168.1.1', responder_name: 'gateway.local', scope: 'private',
      sent: 10, received: 10, loss_pct: 0, avg_ms: 1.1, jitter_ms: 0.2, is_private: true,
    },
  },
  {
    id: 2, kind: 'hop', value: '2:*', source: 'probe',
    extra: { ttl: 2, responder_ip: null, sent: 10, received: 0, loss_pct: 100 },
  },
  {
    id: 3, kind: 'hop', value: '3:203.0.113.9', source: 'probe',
    extra: {
      ttl: 3, responder_ip: '203.0.113.9', scope: 'public', sent: 10, received: 10,
      loss_pct: 0, avg_ms: 12.5, jitter_ms: 1.4, asn: '64500', asn_org: 'Example ISP',
      country_name: 'United Kingdom', city: 'London', is_destination: true,
    },
  },
]

describe('TracerouteResults (1.34.0)', () => {
  it('renders source, hop cards, silent hop, table, interpretation and attribution', () => {
    render(<TracerouteResults results={RESULTS} run={RUN} runs={[RUN]} />)
    expect(screen.getAllByText('Reached').length).toBeGreaterThan(0)
    expect(screen.getAllByText(/This MosNIC server/).length).toBeGreaterThan(0)
    expect(screen.getByText('Hop 1')).toBeTruthy()
    expect(screen.getAllByText(/\* — No reply/).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/Example ISP/).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/London, United Kingdom/).length).toBeGreaterThan(0)
    expect(screen.getByText('What this path shows')).toBeTruthy()
    expect(screen.getByText('Destination reached in 3 hops.')).toBeTruthy()
    expect(screen.getByText(/IP Geolocation by DB-IP/)).toBeTruthy()
    expect(screen.getByText(/City locations for provider routers are approximate/)).toBeTruthy()
    expect(screen.getByText(/forward path from/)).toBeTruthy()
    expect(screen.getByText(/does not fetch the web page/)).toBeTruthy()
    // Detail table columns.
    for (const col of ['Responder', 'Provider / place', 'Sent / received', 'Loss', 'Jitter']) {
      expect(screen.getByText(col)).toBeTruthy()
    }
  })

  it('compares with an earlier run through the compare endpoint', async () => {
    const earlier = {
      ...RUN,
      id: 'run-1',
      created_at: '2026-12-07T01:00:00Z',
    } as EngineRun
    vi.mocked(compareTracerouteRuns).mockResolvedValue({
      changed_hops: [{ ttl: 3, field: 'avg_ms', before: 20, after: 12.5 }],
    })
    render(<TracerouteResults results={RESULTS} run={RUN} runs={[RUN, earlier]} />)
    fireEvent.change(screen.getByLabelText('Earlier run'), { target: { value: 'run-1' } })
    fireEvent.click(screen.getByRole('button', { name: 'Compare' }))
    expect(await screen.findByText(/Hop 3: avg ms: 20 → 12\.5/)).toBeTruthy()
    expect(compareTracerouteRuns).toHaveBeenCalledWith('run-2', 'run-1')
  })
})

/**
 * @vitest-environment jsdom
 */
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import TacacsServer from './TacacsServer'

vi.mock('../api/client', () => ({
  api: {
    get: vi.fn(async (path: string) => {
      if (path.endsWith('/status')) return {
        enabled: false, running_state: 'not_started',
        daemon: 'tac_plus-ng', daemon_pin: 'e7a6eead2f3f32058f69708dc9d4dffaf4f20c1e',
        port: 49, counts: { enabled_clients: 0, enabled_users: 0,
          recent_auth_failures_24h: 0, events: 0 },
        break_glass_checklist: {}, warnings: ['Off by default.'],
      }
      if (path.endsWith('/users')) return { users: [] }
      if (path.endsWith('/groups')) return { groups: [] }
      if (path.endsWith('/clients')) return { clients: [] }
      if (path.endsWith('/client-groups')) return { client_groups: [] }
      if (path.endsWith('/command-policies')) return { command_policies: [], templates: {} }
      if (path.endsWith('/av-profiles')) return { av_profiles: [] }
      return { events: [] }
    }),
    post: vi.fn(), put: vi.fn(), del: vi.fn(),
  },
}))
vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}))

describe('TacacsServer page', () => {
  it('shows off-by-default status and all cards', async () => {
    render(<TacacsServer />)
    expect(await screen.findByText('TACACS+ server (tac_plus-ng)')).toBeTruthy()
    expect(await screen.findByText('Off')).toBeTruthy()
    for (const card of ['Overview', 'Break-glass checklist', 'Users',
      'Groups', 'Device clients', 'Command policies',
      'Privilege / AV-pair profiles', 'Policy simulator',
      'Accounting / logs', 'Configuration']) {
      expect(screen.getByText(card)).toBeTruthy()
    }
    expect(screen.getByText(/No device clients yet/)).toBeTruthy()
  })
})

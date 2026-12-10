/**
 * @vitest-environment jsdom
 */
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import RadiusServer from './RadiusServer'

vi.mock('../api/client', () => ({
  api: {
    get: vi.fn(async (path: string) => {
      if (path.endsWith('/status')) return {
        enabled: false, running_state: 'not_started', ports_published: false,
        ports_note: 'No RADIUS ports are published while disabled.',
        counts: { clients: 0, users: 0, groups: 0, policies: 0,
          active_sessions: 0, recent_accepts: 0, recent_rejects: 0 },
        auth_methods: [{ key: 'pap', label: 'PAP', legacy: false,
          enabled: true, available: true, note: 'Trusted NAS only.' }],
        certificates_expiring_30d: [], credential_warning: 'Prefer EAP-TLS.',
      }
      if (path.endsWith('/clients')) return { clients: [] }
      if (path.endsWith('/users')) return { users: [] }
      if (path.endsWith('/groups')) return { groups: [] }
      if (path.endsWith('/policies')) return { policies: [] }
      if (path.endsWith('/certificates')) return { certificates: [] }
      return { sessions: [] }
    }),
    post: vi.fn(), put: vi.fn(), del: vi.fn(),
  },
}))
vi.mock('../context/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}))

describe('RadiusServer page', () => {
  it('shows off-by-default status and all cards', async () => {
    render(<RadiusServer />)
    expect(await screen.findByText('RADIUS server (FreeRADIUS)')).toBeTruthy()
    expect(await screen.findByText('Off')).toBeTruthy()
    for (const card of ['Status', 'Clients (NAS devices)', 'Users', 'Groups',
      'Policies', 'Certificates', 'Sessions / accounting', 'Test',
      'Config & rollback']) {
      expect(screen.getByText(card)).toBeTruthy()
    }
    expect(screen.getByText(/No NAS clients yet/)).toBeTruthy()
  })
})

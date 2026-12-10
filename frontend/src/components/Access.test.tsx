/**
 * @vitest-environment jsdom
 */
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it, vi } from 'vitest'
import { RequirePermission } from './Access'

const auth = vi.hoisted(() => ({ current: {} as Record<string, unknown> }))
vi.mock('../context/AuthContext', () => ({ useAuth: () => auth.current }))

describe('RequirePermission transient auth failure', () => {
  it('shows retry, not access denied, when /auth/me failed with 502', () => {
    auth.current = {
      hasPermission: () => false,
      meLoaded: false,
      meError: true,
      refreshMe: vi.fn(),
    }
    render(
      <MemoryRouter>
        <RequirePermission perm="system.view" what="system health">
          <div>health</div>
        </RequirePermission>
      </MemoryRouter>,
    )
    expect(screen.getByText(/Couldn't load your permissions/)).toBeTruthy()
    expect(screen.queryByText(/You don't have access/)).toBeNull()
  })
})

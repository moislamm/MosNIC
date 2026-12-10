/**
 * NetExec preset catalogue + gating rules (MosNIC 1.32.0,
 * netexec-brief §2.5.1 / §3 / §5): exact plain names, tiers and
 * risk labels; junior sees Check only; Prove/Full need the
 * confirmation gate; the payload carries the contract options.
 */
import { describe, expect, it } from 'vitest'
import {
  NETEXEC_PRESETS,
  allowedTiers,
  buildNetExecOptions,
  confirmationWording,
  estimateAttempts,
  presetBlockReason,
  tierForPresets,
  validateNetExecForm,
  visiblePresets,
  type NetExecFormState,
} from './netexecPresets'
import {
  DEFAULT_ROLE_PERMISSIONS,
  FALLBACK_CATALOGUE,
  PERMISSION_LABELS,
} from '../../api/permissions'

const NETEXEC_KEYS = [
  'netexec.view',
  'netexec.run',
  'netexec.cancel',
  'netexec.import',
  'netexec.export',
  'netexec.archive',
  'netexec.delete',
  'pentest.netexec.check',
  'pentest.netexec.prove',
  'pentest.netexec.full',
]

function state(overrides: Partial<NetExecFormState> = {}): NetExecFormState {
  return {
    targets: ['192.168.1.45'],
    presets: ['P1'],
    tier: 'check',
    confirmed: false,
    confirmTarget: '',
    username: '',
    password: '',
    credentialSetId: '',
    domain: '',
    localAuth: false,
    userList: [],
    sprayPasswords: [],
    threads: '',
    timeoutSeconds: '',
    gfailLimit: '3',
    ufailLimit: '3',
    failLimit: '10',
    continueOnSuccess: false,
    ...overrides,
  }
}

describe('preset catalogue (brief §2.5.1)', () => {
  it('has P1–P10 with the exact plain names, tiers and risk labels', () => {
    expect(NETEXEC_PRESETS.map((p) => [p.id, p.name, p.tier, p.risk])).toEqual([
      ['P1', 'Quick Windows health check', 'check', 'Safe — reads only'],
      ['P2', 'Find shares anyone can read', 'check', 'Safe — reads only'],
      ['P3', 'List users and admins', 'prove', 'Tries a login'],
      ['P4', 'Check if guest / blank password works', 'check', 'Safe — reads only, but a positive is Critical'],
      ['P5', 'Test these logins I supplied', 'prove', 'Tries a login'],
      ['P6', 'Check for weak / common passwords', 'full', 'Can lock accounts — Full only, confirmation required'],
      ['P7', 'Check who can log on where', 'prove', 'Tries a login'],
      ['P8', 'Check SMB signing, SMBv1 and the print spooler', 'check', 'Safe — reads only'],
      ['P9', 'Check the domain for common mistakes', 'prove', 'Tries a login'],
      ['P10', 'Check SQL Server logins', 'prove', 'Tries a login'],
    ])
  })

  it('credential presets need a login; check presets do not', () => {
    for (const p of NETEXEC_PRESETS) {
      expect(p.needsLogin, p.id).toBe(['P3', 'P5', 'P7', 'P9', 'P10'].includes(p.id))
    }
    const p3 = NETEXEC_PRESETS.find((p) => p.id === 'P3')!
    expect(presetBlockReason(p3, state())).toMatch(/Needs a login/)
    expect(presetBlockReason(p3, state({ username: 'testuser', password: 'x' }))).toBeNull()
    expect(presetBlockReason(p3, state({ credentialSetId: 'cred-1' }))).toBeNull()
  })

  it('P6 needs a user list and password(s)', () => {
    const p6 = NETEXEC_PRESETS.find((p) => p.id === 'P6')!
    expect(presetBlockReason(p6, state())).toMatch(/user list/)
    expect(
      presetBlockReason(p6, state({ userList: ['testuser'], sprayPasswords: ['Password1'] })),
    ).toBeNull()
  })
})

describe('tier gating (brief §3 / §5)', () => {
  it('junior (check key only) sees Check only and no Prove/Full cards', () => {
    const junior = (k: string) => k === 'pentest.netexec.check' || k === 'netexec.view'
    expect(allowedTiers(junior)).toEqual(['check'])
    expect(visiblePresets(junior).map((p) => p.id)).toEqual(['P1', 'P2', 'P4', 'P8'])
  })

  it('senior with all tier keys sees every preset', () => {
    const senior = (k: string) => NETEXEC_KEYS.includes(k)
    expect(allowedTiers(senior)).toEqual(['check', 'prove', 'full'])
    expect(visiblePresets(senior)).toHaveLength(10)
  })

  it('tierForPresets is the lowest covering tier', () => {
    expect(tierForPresets(['P1', 'P8'])).toBe('check')
    expect(tierForPresets(['P1', 'P3'])).toBe('prove')
    expect(tierForPresets(['P3', 'P6'])).toBe('full')
  })
})

describe('confirmation gate (brief §3.2)', () => {
  it('check needs no confirmation', () => {
    expect(confirmationWording('check')).toBeNull()
    expect(validateNetExecForm(state())).toBeNull()
  })

  it('prove requires the tick and an exact picked target', () => {
    const prove = state({
      presets: ['P3'],
      tier: 'prove',
      username: 'testuser',
      password: 'x',
    })
    expect(confirmationWording('prove')).toMatch(/logged on that computer/)
    expect(validateNetExecForm(prove)).toMatch(/confirmation/)
    expect(validateNetExecForm({ ...prove, confirmed: true })).toMatch(/exactly/)
    expect(
      validateNetExecForm({ ...prove, confirmed: true, confirmTarget: '192.168.1.99' }),
    ).toMatch(/exactly/)
    expect(
      validateNetExecForm({ ...prove, confirmed: true, confirmTarget: '192.168.1.45' }),
    ).toBeNull()
  })

  it('full wording names the lockout risk', () => {
    expect(confirmationWording('full')).toMatch(/lock an account/)
    expect(confirmationWording('full')).toMatch(/test account/)
  })
})

describe('payload + estimate', () => {
  it('builds the contract options, omitting empty secrets', () => {
    expect(buildNetExecOptions(state())).toEqual({
      presets: ['P1'],
      tier: 'check',
      confirmed: false,
      confirm_target: '',
      local_auth: false,
      user_list: [],
      spray_passwords: [],
      gfail_limit: 3,
      ufail_limit: 3,
      fail_limit: 10,
      continue_on_success: false,
    })
  })

  it('carries the transient login, spray lists and advanced values', () => {
    const options = buildNetExecOptions(
      state({
        presets: ['P6'],
        tier: 'full',
        confirmed: true,
        confirmTarget: '192.168.1.45',
        username: 'testuser',
        password: 'secret',
        domain: 'HOME',
        userList: ['a', 'b'],
        sprayPasswords: ['Password1'],
        threads: '4',
        timeoutSeconds: '0',
      }),
    )
    expect(options.username).toBe('testuser')
    expect(options.password).toBe('secret')
    expect(options.domain).toBe('HOME')
    expect(options.user_list).toEqual(['a', 'b'])
    expect(options.spray_passwords).toEqual(['Password1'])
    expect(options.threads).toBe(4)
    expect(options.timeout_seconds).toBe(0)
    expect(options.confirmed).toBe(true)
    expect(options.confirm_target).toBe('192.168.1.45')
  })

  it('estimates attempts across hosts', () => {
    expect(estimateAttempts(state({ targets: ['a', 'b'], presets: ['P1', 'P2'] }))).toBe(4)
    expect(
      estimateAttempts(
        state({
          targets: ['a', 'b'],
          presets: ['P6'],
          userList: ['u1', 'u2', 'u3'],
          sprayPasswords: ['p1', 'p2'],
        }),
      ),
    ).toBe(12)
  })
})

describe('RBAC catalogue entries (219 -> 229)', () => {
  it('all 10 new keys have labels and a fallback catalogue group', () => {
    for (const key of NETEXEC_KEYS) {
      expect(PERMISSION_LABELS[key]?.label, key).toBeTruthy()
    }
    const group = FALLBACK_CATALOGUE.find((g) => g.group === 'Windows / AD — NetExec')
    expect(group?.permissions.map((p) => p.key)).toEqual(NETEXEC_KEYS)
  })

  it('junior gets view + check; senior/manager get all 10', () => {
    expect(DEFAULT_ROLE_PERMISSIONS.junior).toContain('netexec.view')
    expect(DEFAULT_ROLE_PERMISSIONS.junior).toContain('pentest.netexec.check')
    expect(DEFAULT_ROLE_PERMISSIONS.junior).not.toContain('pentest.netexec.prove')
    expect(DEFAULT_ROLE_PERMISSIONS.junior).not.toContain('pentest.netexec.full')
    for (const key of NETEXEC_KEYS) {
      expect(DEFAULT_ROLE_PERMISSIONS.senior, key).toContain(key)
      expect(DEFAULT_ROLE_PERMISSIONS.manager, key).toContain(key)
    }
  })
})

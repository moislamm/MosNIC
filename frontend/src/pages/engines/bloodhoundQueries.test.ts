/**
 * BloodHound question catalogue + gating rules (MosNIC 1.33.0,
 * bloodhound-brief §2.5.1 / §3 / §5): exact plain questions, scope
 * needed and sensitivity; junior view-only in the permissions
 * fallback; deep confirmation naming the domain exactly; and the
 * run-creation options contract.
 */
import { describe, expect, it } from 'vitest'
import {
  DEFAULT_ROLE_PERMISSIONS,
  FALLBACK_CATALOGUE,
  PERMISSION_LABELS,
} from '../../api/permissions'
import { bloodhoundConfig } from './engineConfigs'
import {
  BLOODHOUND_QUESTIONS,
  allowedScopes,
  buildBloodHoundOptions,
  questionBlockReason,
  questionById,
  validateBloodHoundForm,
  type BloodHoundFormState,
} from './bloodhoundQueries'

const BLOODHOUND_KEYS = [
  'bloodhound.view',
  'bloodhound.run',
  'bloodhound.cancel',
  'bloodhound.import',
  'bloodhound.export',
  'bloodhound.archive',
  'bloodhound.delete',
  'bloodhound.collect.scoped',
  'bloodhound.collect.full',
  'bloodhound.query.sensitive',
]

const senior = (k: string) => BLOODHOUND_KEYS.includes(k)
const junior = (k: string) => k === 'bloodhound.view'

function state(overrides: Partial<BloodHoundFormState> = {}): BloodHoundFormState {
  return {
    domainId: '7',
    domain: 'corp.example.com',
    domainCollectedBefore: true,
    scope: 'dc_only',
    questions: ['Q6'],
    credentialSetId: '',
    username: 'readonly-user',
    password: 'secret',
    credentialDomain: 'corp.example.com',
    localAuth: false,
    confirmed: false,
    confirmDomain: '',
    timeoutSeconds: '',
    collectThrottleMs: '',
    ...overrides,
  }
}

describe('BloodHound question catalogue (1.33.0)', () => {
  it('is Q1–Q12 with the brief’s plain questions, scopes and sensitivity', () => {
    expect(BLOODHOUND_QUESTIONS.map((q) => [q.id, q.question, q.scopeNeeded, q.sensitive])).toEqual([
      ['Q1', 'Who can become Domain Admin, and how?', 'standard', true],
      ['Q2', 'Who can admin this computer?', 'standard', true],
      ['Q3', 'Who can get to this server?', 'standard', true],
      ['Q4', 'Find accounts that can be Kerberoasted', 'dc_only', true],
      ['Q5', 'Find accounts that can be AS-REP roasted', 'dc_only', true],
      ['Q6', 'Find stale or disabled accounts that still have rights', 'dc_only', false],
      ['Q7', 'Find users with old or never-expiring passwords', 'dc_only', false],
      ['Q8', 'Find groups with dangerous rights on the domain', 'dc_only', true],
      ['Q9', 'Find computers with unconstrained delegation', 'dc_only', true],
      ['Q10', 'Find sessions that expose a privileged account', 'standard', true],
      ['Q11', 'Find certificate templates an attacker could abuse', 'deep', true],
      ['Q12', 'What changed since the last collect?', 'dc_only', false],
    ])
    for (const q of BLOODHOUND_QUESTIONS) {
      expect(q.what.length).toBeGreaterThan(10)
      // No query language or collector flag leaks into the plain copy.
      expect(`${q.question} ${q.what}`).not.toMatch(/cypher|sharphound|DCOnly|CertServices|--/i)
    }
  })

  it('scopes are gated by the collect keys; junior gets none', () => {
    expect(allowedScopes(senior)).toEqual(['dc_only', 'standard', 'deep'])
    expect(allowedScopes(junior)).toEqual([])
    expect(allowedScopes((k) => k === 'bloodhound.collect.scoped')).toEqual([
      'dc_only',
      'standard',
    ])
    expect(allowedScopes((k) => k === 'bloodhound.collect.full')).toEqual(['deep'])
  })

  it('blocked reasons name sensitivity, scope and the Q12 two-collect rule', () => {
    expect(questionBlockReason(questionById('Q1')!, state(), junior)).toMatch(/ask a senior/)
    expect(questionBlockReason(questionById('Q1')!, state(), senior)).toMatch(/standard collect/)
    expect(
      questionBlockReason(questionById('Q11')!, state({ scope: 'standard' }), senior),
    ).toMatch(/deep collect/)
    expect(questionBlockReason(questionById('Q6')!, state(), junior)).toBeNull()
    expect(
      questionBlockReason(
        questionById('Q12')!,
        state({ domainCollectedBefore: false }),
        senior,
      ),
    ).toMatch(/Collect again/)
    expect(questionBlockReason(questionById('Q12')!, state(), senior)).toBeNull()
  })

  it('validates domain, questions, login and the deep confirmation', () => {
    expect(validateBloodHoundForm(state(), senior)).toBeNull()
    expect(validateBloodHoundForm(state({ domainId: '', domain: '' }), senior)).toMatch(/Pick a domain/)
    expect(validateBloodHoundForm(state({ questions: [] }), senior)).toMatch(/at least one question/)
    expect(
      validateBloodHoundForm(state({ username: '', password: '' }), senior),
    ).toMatch(/Supply a login/)
    expect(validateBloodHoundForm(state(), junior)).toMatch(/cannot run/)
    const deep = state({ scope: 'deep', questions: ['Q11'] })
    expect(validateBloodHoundForm(deep, senior)).toMatch(/confirmation/)
    expect(validateBloodHoundForm({ ...deep, confirmed: true }, senior)).toMatch(/exactly/)
    expect(
      validateBloodHoundForm(
        { ...deep, confirmed: true, confirmDomain: 'corp.example.com' },
        senior,
      ),
    ).toBeNull()
    expect(
      validateBloodHoundForm(
        { ...deep, confirmed: true, confirmDomain: 'CORP.example.com' },
        senior,
      ),
    ).toMatch(/exactly/)
  })

  it('builds the contract options for typed and saved logins', () => {
    expect(buildBloodHoundOptions(state(), 7)).toEqual({
      domain_id: 7,
      scope: 'dc_only',
      questions: ['Q6'],
      bloodhound_confirmed: false,
      bloodhound_confirm_domain: '',
      advanced: {},
      username: 'readonly-user',
      password: 'secret',
      domain: 'corp.example.com',
      local_auth: false,
    })
    const deep = buildBloodHoundOptions(
      state({
        scope: 'deep',
        questions: ['Q11'],
        credentialSetId: 'cred-1',
        confirmed: true,
        confirmDomain: 'corp.example.com',
        timeoutSeconds: '3600',
        collectThrottleMs: '250',
      }),
      '7',
    )
    expect(deep).toEqual({
      domain_id: '7',
      scope: 'deep',
      questions: ['Q11'],
      bloodhound_confirmed: true,
      bloodhound_confirm_domain: 'corp.example.com',
      advanced: { timeout_seconds: 3600, collect_throttle_ms: 250 },
      credential_set_id: 'cred-1',
    })
    expect(deep).not.toHaveProperty('password')
  })

  it('config carries the result kinds and no generic fields', () => {
    expect(bloodhoundConfig.slug).toBe('bloodhound')
    expect(bloodhoundConfig.resultKinds).toEqual([
      'domain',
      'principal',
      'path',
      'answer',
      'finding',
    ])
    expect(bloodhoundConfig.fields).toEqual([])
    expect(bloodhoundConfig.versionNote).toContain('off by default')
  })

  it('permissions fallback: junior view only, senior/manager/superadmin all 10', () => {
    for (const key of BLOODHOUND_KEYS) {
      expect(PERMISSION_LABELS[key], key).toBeDefined()
    }
    const group = FALLBACK_CATALOGUE.find((g) => g.group === 'Windows / AD — BloodHound')
    expect(group?.permissions.map((p) => p.key)).toEqual(BLOODHOUND_KEYS)
    expect(DEFAULT_ROLE_PERMISSIONS.junior).toContain('bloodhound.view')
    for (const key of BLOODHOUND_KEYS.slice(1)) {
      expect(DEFAULT_ROLE_PERMISSIONS.junior).not.toContain(key)
    }
    for (const role of ['senior', 'manager', 'superadmin'] as const) {
      for (const key of BLOODHOUND_KEYS) {
        expect(DEFAULT_ROLE_PERMISSIONS[role], `${role} ${key}`).toContain(key)
      }
    }
  })
})

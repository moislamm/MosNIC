/**
 * BloodHound question catalogue + run-form rules (MosNIC 1.33.0,
 * bloodhound-brief §2.4/§2.5.1/§3). Plain questions, collection
 * scopes and sensitivity labels are exactly the brief's table. The
 * user picks a domain and a question; MosNIC collects and answers
 * server-side — no collection-method name, query language or flag
 * is ever a form field here.
 */

export type BloodHoundScope = 'dc_only' | 'standard' | 'deep'

export const BLOODHOUND_SCOPES: {
  scope: BloodHoundScope
  label: string
  perm: string
  blurb: string
}[] = [
  {
    scope: 'dc_only',
    label: 'Domain controllers only',
    perm: 'bloodhound.collect.scoped',
    blurb: 'Reads the directory from the domain controllers only. Fastest and quietest; no session data.',
  },
  {
    scope: 'standard',
    label: 'Standard',
    perm: 'bloodhound.collect.scoped',
    blurb: 'The domain controllers plus sessions and local groups on computers the account can reach.',
  },
  {
    scope: 'deep',
    label: 'Deep',
    perm: 'bloodhound.collect.full',
    blurb: 'Everything in Standard, plus local admins, remote logons and certificate services. Contacts every computer — noisy, and confirmation is required.',
  },
]

export const SCOPE_RANK: Record<BloodHoundScope, number> = {
  dc_only: 0,
  standard: 1,
  deep: 2,
}

export function scopeLabel(scope: BloodHoundScope): string {
  return BLOODHOUND_SCOPES.find((s) => s.scope === scope)?.label ?? scope
}

/** Scopes this user may pick, from their bloodhound.collect.* keys.
 *  A junior (view only) gets none. */
export function allowedScopes(
  hasPermission: (key: string) => boolean,
): BloodHoundScope[] {
  return BLOODHOUND_SCOPES.filter((s) => hasPermission(s.perm)).map((s) => s.scope)
}

export interface BloodHoundQuestion {
  id: string
  /** The plain question, exactly as shown (brief §2.5.1). */
  question: string
  /** One plain sentence: what it answers. */
  what: string
  /** Minimum collection scope that gathers the data it needs. */
  scopeNeeded: BloodHoundScope
  /** Sensitive answers need bloodhound.query.sensitive. */
  sensitive: boolean
}

export const BLOODHOUND_QUESTIONS: BloodHoundQuestion[] = [
  {
    id: 'Q1',
    question: 'Who can become Domain Admin, and how?',
    what: 'Finds the shortest chain of steps from an ordinary account to Domain Admin, and shows it step by step.',
    scopeNeeded: 'standard',
    sensitive: true,
  },
  {
    id: 'Q2',
    question: 'Who can admin this computer?',
    what: 'Lists the users and groups who are local admins on each computer found.',
    scopeNeeded: 'standard',
    sensitive: true,
  },
  {
    id: 'Q3',
    question: 'Who can get to this server?',
    what: 'Lists the users and groups who can log on to each server found, including remote logons.',
    scopeNeeded: 'standard',
    sensitive: true,
  },
  {
    id: 'Q4',
    question: 'Find accounts that can be Kerberoasted',
    what: 'Accounts whose service ticket can be requested and cracked offline.',
    scopeNeeded: 'dc_only',
    sensitive: true,
  },
  {
    id: 'Q5',
    question: 'Find accounts that can be AS-REP roasted',
    what: 'Accounts whose login can be attacked without knowing the password first.',
    scopeNeeded: 'dc_only',
    sensitive: true,
  },
  {
    id: 'Q6',
    question: 'Find stale or disabled accounts that still have rights',
    what: 'Dead accounts that still hold privilege — remove the rights, then the account.',
    scopeNeeded: 'dc_only',
    sensitive: false,
  },
  {
    id: 'Q7',
    question: 'Find users with old or never-expiring passwords',
    what: 'Passwords that have not changed in a long time, or never will.',
    scopeNeeded: 'dc_only',
    sensitive: false,
  },
  {
    id: 'Q8',
    question: 'Find groups with dangerous rights on the domain',
    what: 'Principals who can copy the whole directory, or rewrite who is a Domain Admin.',
    scopeNeeded: 'dc_only',
    sensitive: true,
  },
  {
    id: 'Q9',
    question: 'Find computers with unconstrained delegation',
    what: 'Any login on that computer can be reused as that user elsewhere.',
    scopeNeeded: 'dc_only',
    sensitive: true,
  },
  {
    id: 'Q10',
    question: 'Find sessions that expose a privileged account',
    what: 'A Domain Admin logged on to an ordinary computer at collect time — compromising it gives their session away.',
    scopeNeeded: 'standard',
    sensitive: true,
  },
  {
    id: 'Q11',
    question: 'Find certificate templates an attacker could abuse',
    what: 'Templates that let a low-privilege user get a certificate for a privileged account.',
    scopeNeeded: 'deep',
    sensitive: true,
  },
  {
    id: 'Q12',
    question: 'What changed since the last collect?',
    what: 'New privilege, new group members and new sessions since the previous collect.',
    scopeNeeded: 'dc_only',
    sensitive: false,
  },
]

export function questionById(id: string): BloodHoundQuestion | undefined {
  return BLOODHOUND_QUESTIONS.find((q) => q.id === id)
}

/** The domain fields the run form needs (GET /bloodhound/domains). */
export interface BloodHoundDomainLike {
  id: string | number
  domain: string
  last_collect_at?: string | null
}

export interface BloodHoundFormState {
  domainId: string
  /** The picked domain's FQDN ('' when none is picked). */
  domain: string
  /** Whether the picked domain has been collected before (Q12). */
  domainCollectedBefore: boolean
  scope: BloodHoundScope
  questions: string[]
  credentialSetId: string
  username: string
  password: string
  /** Credential domain; defaults to the picked domain. */
  credentialDomain: string
  localAuth: boolean
  confirmed: boolean
  confirmDomain: string
  timeoutSeconds: string
  collectThrottleMs: string
}

export function hasBloodHoundLogin(
  s: Pick<BloodHoundFormState, 'username' | 'password' | 'credentialSetId'>,
): boolean {
  return s.credentialSetId.trim() !== '' || (s.username.trim() !== '' && s.password !== '')
}

/** Why this question cannot be picked right now, or null when it
 *  can. The reason is shown on the card — never a dead button. */
export function questionBlockReason(
  question: BloodHoundQuestion,
  s: Pick<BloodHoundFormState, 'scope' | 'domain' | 'domainCollectedBefore'>,
  hasPermission: (key: string) => boolean,
): string | null {
  if (question.sensitive && !hasPermission('bloodhound.query.sensitive')) {
    return 'Sensitive — ask a senior'
  }
  if (SCOPE_RANK[s.scope] < SCOPE_RANK[question.scopeNeeded]) {
    return `Needs a ${scopeLabel(question.scopeNeeded).toLowerCase()} collect — pick that scope above`
  }
  if (question.id === 'Q12' && s.domain !== '' && !s.domainCollectedBefore) {
    return 'Collect again to see what changed — this domain has not been collected yet'
  }
  return null
}

/** First validation problem in plain language, or null when the run
 *  may start. The backend re-checks all of this. */
export function validateBloodHoundForm(
  s: BloodHoundFormState,
  hasPermission: (key: string) => boolean,
): string | null {
  if (s.domainId.trim() === '' || s.domain.trim() === '') {
    return 'Pick a domain in step 1 (or add one first).'
  }
  if (!allowedScopes(hasPermission).includes(s.scope)) {
    return `Your role cannot run a ${scopeLabel(s.scope).toLowerCase()} collect.`
  }
  if (s.questions.length === 0) return 'Pick at least one question in step 2.'
  for (const id of s.questions) {
    const q = questionById(id)
    if (!q) return `Unknown question ${id}.`
    const blocked = questionBlockReason(q, s, hasPermission)
    if (blocked) return `“${q.question}”: ${blocked.charAt(0).toLowerCase()}${blocked.slice(1)}.`
  }
  if (!hasBloodHoundLogin(s)) {
    return 'Supply a login in step 3 — a saved read-only account, or a username and password for this run.'
  }
  if (s.scope === 'deep') {
    if (!s.confirmed) return 'Tick the confirmation box first — a deep collect contacts every computer in the domain.'
    if (s.confirmDomain !== s.domain) {
      return 'Type the domain exactly, to confirm the deep collect.'
    }
  }
  return null
}

function intOrUndefined(text: string): number | undefined {
  const n = Number(text)
  return text.trim() !== '' && Number.isFinite(n) && n >= 0 ? Math.floor(n) : undefined
}

/** The run-creation options body (contract: POST /api/v1/bloodhound/runs
 *  {target: domain, options}). A typed password travels only here,
 *  only for this run — it is never stored on the run row. */
export function buildBloodHoundOptions(
  s: BloodHoundFormState,
  domainId: string | number,
): Record<string, unknown> {
  const advanced: Record<string, unknown> = {}
  const timeout = intOrUndefined(s.timeoutSeconds)
  if (timeout !== undefined) advanced.timeout_seconds = timeout
  const throttle = intOrUndefined(s.collectThrottleMs)
  if (throttle !== undefined) advanced.collect_throttle_ms = throttle
  const options: Record<string, unknown> = {
    domain_id: domainId,
    scope: s.scope,
    questions: [...s.questions],
    bloodhound_confirmed: s.scope === 'deep' ? s.confirmed : false,
    bloodhound_confirm_domain: s.scope === 'deep' ? s.confirmDomain : '',
    advanced,
  }
  if (s.credentialSetId.trim() !== '') {
    options.credential_set_id = s.credentialSetId.trim()
  } else {
    options.username = s.username.trim()
    options.password = s.password
    options.domain = s.credentialDomain.trim() || s.domain
    options.local_auth = s.localAuth
  }
  return options
}

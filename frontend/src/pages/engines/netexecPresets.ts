/**
 * NetExec preset catalogue + run-form rules (MosNIC 1.32.0,
 * netexec-brief §2.5.1 / §3). Plain names, tiers and risk labels are
 * exactly the brief's table. The user picks an intent; MosNIC builds
 * the command server-side — no protocol, module or flag is ever a
 * form field here.
 */

export type NetExecTier = 'check' | 'prove' | 'full'

export const NETEXEC_TIERS: { tier: NetExecTier; label: string; perm: string; blurb: string }[] = [
  {
    tier: 'check',
    label: 'Check',
    perm: 'pentest.netexec.check',
    blurb: 'Reads only — no supplied login is tried.',
  },
  {
    tier: 'prove',
    label: 'Prove',
    perm: 'pentest.netexec.prove',
    blurb: 'Tries the one login you supply and lists what it can see.',
  },
  {
    tier: 'full',
    label: 'Full',
    perm: 'pentest.netexec.full',
    blurb: 'Everything in Prove, plus checking for weak / common passwords. Can lock accounts.',
  },
]

export const TIER_RANK: Record<NetExecTier, number> = { check: 0, prove: 1, full: 2 }

export interface NetExecPreset {
  id: string
  name: string
  tier: NetExecTier
  /** One plain sentence: what it checks. */
  what: string
  /** Risk label, exactly as the brief's table. */
  risk: string
  /** Needs the one supplied login (step 3) before it can be picked. */
  needsLogin: boolean
}

export const NETEXEC_PRESETS: NetExecPreset[] = [
  {
    id: 'P1',
    name: 'Quick Windows health check',
    tier: 'check',
    what: 'Checks whether each computer answers, and records its system, domain or workgroup, and whether signing and the old SMBv1 are on or off.',
    risk: 'Safe — reads only',
    needsLogin: false,
  },
  {
    id: 'P2',
    name: 'Find shares anyone can read',
    tier: 'check',
    what: 'Lists shared folders that can be read with no login, or as guest — anyone on the network can read those.',
    risk: 'Safe — reads only',
    needsLogin: false,
  },
  {
    id: 'P3',
    name: 'List users and admins',
    tier: 'prove',
    what: 'Uses your login to list the users and groups on each computer, including who is a local admin.',
    risk: 'Tries a login',
    needsLogin: true,
  },
  {
    id: 'P4',
    name: 'Check if guest / blank password works',
    tier: 'check',
    what: 'Checks whether a guest login, or a login with no password, is accepted.',
    risk: 'Safe — reads only, but a positive is Critical',
    needsLogin: false,
  },
  {
    id: 'P5',
    name: 'Test these logins I supplied',
    tier: 'prove',
    what: 'Tries the login you supply on each service the computer offers, and reports where it works and whether it is an admin.',
    risk: 'Tries a login',
    needsLogin: true,
  },
  {
    id: 'P6',
    name: 'Check for weak / common passwords',
    tier: 'full',
    what: 'Tries the password(s) you list against the accounts you list. A match means that account’s password is trivially guessable.',
    risk: 'Can lock accounts — Full only, confirmation required',
    needsLogin: false,
  },
  {
    id: 'P7',
    name: 'Check who can log on where',
    tier: 'prove',
    what: 'Uses your login to list who is logged on, or has a session, on each computer.',
    risk: 'Tries a login',
    needsLogin: true,
  },
  {
    id: 'P8',
    name: 'Check SMB signing, SMBv1 and the print spooler',
    tier: 'check',
    what: 'Checks whether signing is off (logins can be relayed), the old SMBv1 is on, or the print spooler is on. It only reports — it triggers nothing.',
    risk: 'Safe — reads only',
    needsLogin: false,
  },
  {
    id: 'P9',
    name: 'Check the domain for common mistakes',
    tier: 'prove',
    what: 'Uses your login on a domain controller to list domain users and groups and check for common domain mistakes. Needs a domain controller among the picked computers.',
    risk: 'Tries a login',
    needsLogin: true,
  },
  {
    id: 'P10',
    name: 'Check SQL Server logins',
    tier: 'prove',
    what: 'Tries the login you supply on SQL Server, and reports whether it works and whether it is an admin there.',
    risk: 'Tries a login',
    needsLogin: true,
  },
]

export function presetById(id: string): NetExecPreset | undefined {
  return NETEXEC_PRESETS.find((p) => p.id === id)
}

/** Tiers this user may pick, from their pentest.netexec.* keys.
 *  A junior (check only) sees Check only. */
export function allowedTiers(hasPermission: (key: string) => boolean): NetExecTier[] {
  return NETEXEC_TIERS.filter((t) => hasPermission(t.perm)).map((t) => t.tier)
}

/** Preset cards offered to this user: only tiers they hold are
 *  offered at all (brief §5 — a junior is not offered Prove/Full). */
export function visiblePresets(hasPermission: (key: string) => boolean): NetExecPreset[] {
  const allowed = new Set(allowedTiers(hasPermission))
  return NETEXEC_PRESETS.filter((p) => allowed.has(p.tier))
}

/** The lowest tier that covers every picked preset. */
export function tierForPresets(presetIds: string[]): NetExecTier {
  let tier: NetExecTier = 'check'
  for (const id of presetIds) {
    const p = presetById(id)
    if (p && TIER_RANK[p.tier] > TIER_RANK[tier]) tier = p.tier
  }
  return tier
}

/** Split a typed host / user / password list (commas or new lines). */
export function parseList(text: string): string[] {
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export interface NetExecFormState {
  targets: string[]
  presets: string[]
  tier: NetExecTier
  confirmed: boolean
  confirmTarget: string
  username: string
  password: string
  credentialSetId: string
  domain: string
  localAuth: boolean
  userList: string[]
  sprayPasswords: string[]
  threads: string
  timeoutSeconds: string
  gfailLimit: string
  ufailLimit: string
  failLimit: string
  continueOnSuccess: boolean
}

export function hasLogin(s: Pick<NetExecFormState, 'username' | 'password' | 'credentialSetId'>): boolean {
  return s.credentialSetId.trim() !== '' || (s.username.trim() !== '' && s.password !== '')
}

/** Why this preset cannot be picked right now, or null when it can.
 *  Credential presets need a login first; P6 needs the Full tier
 *  plus a user list and password(s) (brief §2.5.1 availability). */
export function presetBlockReason(
  preset: NetExecPreset,
  s: Pick<NetExecFormState, 'username' | 'password' | 'credentialSetId' | 'userList' | 'sprayPasswords'>,
): string | null {
  if (preset.needsLogin && !hasLogin(s)) return 'Needs a login — add one in step 3 below'
  if (preset.id === 'P6' && (s.userList.length === 0 || s.sprayPasswords.length === 0)) {
    return 'Needs a user list and password(s) — add them below'
  }
  return null
}

/** Plain-language confirmation wording per tier (brief §3.2). */
export function confirmationWording(tier: NetExecTier): string | null {
  if (tier === 'prove') {
    return 'This will try the login you supplied on each computer you picked, and each try is logged on that computer.'
  }
  if (tier === 'full') {
    return 'This will try passwords against the accounts you listed, and it can lock an account if it guesses wrong too many times — use the test account, not a real one.'
  }
  return null
}

/** First validation problem in plain language, or null when the run
 *  may start. The backend re-checks all of this; this only saves a
 *  round-trip and keeps the wording next to the form. */
export function validateNetExecForm(s: NetExecFormState): string | null {
  if (s.targets.length === 0) return 'Pick at least one computer in step 1.'
  if (s.presets.length === 0) return 'Pick at least one check in step 2.'
  const needed = tierForPresets(s.presets)
  if (TIER_RANK[s.tier] < TIER_RANK[needed]) {
    return `The checks you picked need the ${needed === 'full' ? 'Full' : 'Prove'} tier.`
  }
  for (const id of s.presets) {
    const p = presetById(id)
    if (!p) return `Unknown check ${id}.`
    const blocked = presetBlockReason(p, s)
    if (blocked) return `“${p.name}”: ${blocked.charAt(0).toLowerCase()}${blocked.slice(1)}.`
  }
  if (s.tier !== 'check') {
    if (!s.confirmed) return 'Tick the confirmation box first — Prove and Full try real logins.'
    if (!s.targets.includes(s.confirmTarget.trim())) {
      return 'Type one of the picked computers exactly, to confirm.'
    }
  }
  return null
}

/** Rough login-attempt estimate for the estimate line (brief §8):
 *  attempts, not seconds alone. Check presets that try guest/blank
 *  count two tries per computer; a supplied login counts one per
 *  computer; P6 counts users × passwords × computers. */
export function estimateAttempts(s: Pick<NetExecFormState, 'targets' | 'presets' | 'userList' | 'sprayPasswords'>): number {
  const hosts = s.targets.length
  let attempts = 0
  for (const id of s.presets) {
    if (id === 'P6') attempts += hosts * s.userList.length * s.sprayPasswords.length
    else if (id === 'P2' || id === 'P4') attempts += hosts * 2
    else if (id === 'P1' || id === 'P8') attempts += 0
    else attempts += hosts
  }
  return attempts
}

function intOrUndefined(text: string): number | undefined {
  const n = Number(text)
  return text.trim() !== '' && Number.isFinite(n) ? Math.floor(n) : undefined
}

/** The run-creation options body (contract: POST /api/v1/netexec/runs
 *  {target, options}). Secrets travel only here, only for this run —
 *  they are never stored on the run row. */
export function buildNetExecOptions(s: NetExecFormState): Record<string, unknown> {
  const spray = s.presets.includes('P6')
  const options: Record<string, unknown> = {
    presets: [...s.presets],
    tier: s.tier,
    confirmed: s.tier === 'check' ? false : s.confirmed,
    confirm_target: s.tier === 'check' ? '' : s.confirmTarget.trim(),
    local_auth: s.localAuth,
    user_list: spray ? [...s.userList] : [],
    spray_passwords: spray ? [...s.sprayPasswords] : [],
    gfail_limit: intOrUndefined(s.gfailLimit) ?? 3,
    ufail_limit: intOrUndefined(s.ufailLimit) ?? 3,
    fail_limit: intOrUndefined(s.failLimit) ?? 10,
    continue_on_success: s.continueOnSuccess,
  }
  if (s.credentialSetId.trim() !== '') {
    options.credential_set_id = s.credentialSetId.trim()
  } else if (s.username.trim() !== '') {
    options.username = s.username.trim()
    if (s.password !== '') options.password = s.password
  }
  if (s.domain.trim() !== '' && !s.localAuth) options.domain = s.domain.trim()
  const threads = intOrUndefined(s.threads)
  if (threads !== undefined) options.threads = threads
  const timeout = intOrUndefined(s.timeoutSeconds)
  if (timeout !== undefined) options.timeout_seconds = timeout
  return options
}

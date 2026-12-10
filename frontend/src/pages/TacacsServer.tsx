import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { api } from '../api/client'
import { useAuth } from '../context/AuthContext'
import { Badge, Button, Card, CardHeader, EmptyState, Field, inputCls } from '../components/ui'

/* TACACS+ server (managed tac_plus-ng) — 1.38.0.
 * Default OFF: no TCP/49 listener until enabled here AND the compose
 * "tacacs" profile is started on the host. Secrets masked/shown once.
 * Every device keeps a local break-glass admin independent of MosNIC. */

type AnyRow = Record<string, any>

function Section({ title, sub, children, defaultOpen = true }: {
  title: string; sub?: string; children: ReactNode; defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen)
  return (
    <Card>
      <CardHeader title={title} sub={sub} actions={
        <Button onClick={() => setOpen(!open)}>{open ? 'Collapse' : 'Expand'}</Button>} />
      {open && <div className="space-y-3 p-4">{children}</div>}
    </Card>
  )
}

const CHECKLIST: [string, string][] = [
  ['local_break_glass_tested', 'Local break-glass admin tested on every device'],
  ['console_or_oob_known', 'Console / out-of-band access known'],
  ['second_admin_path', 'Second admin path available'],
  ['device_clock_checked', 'Device clock/timezone checked'],
  ['source_address_nat_checked', 'Source address / NAT path to MosNIC checked'],
  ['secret_in_vault', 'Shared secret recorded in your vault'],
  ['rollback_known', 'Rollback config/command known'],
]

export default function TacacsServer() {
  const { hasPermission } = useAuth()
  const canUsers = hasPermission('tacacs.manage_users')
  const canClients = hasPermission('tacacs.manage_clients')
  const canPolicies = hasPermission('tacacs.manage_policies')
  const canService = hasPermission('tacacs.manage_service')
  const canAcct = hasPermission('tacacs.view_accounting')
  const [status, setStatus] = useState<AnyRow | null>(null)
  const [users, setUsers] = useState<AnyRow[]>([])
  const [groups, setGroups] = useState<AnyRow[]>([])
  const [clients, setClients] = useState<AnyRow[]>([])
  const [clientGroups, setClientGroups] = useState<AnyRow[]>([])
  const [policies, setPolicies] = useState<AnyRow[]>([])
  const [templates, setTemplates] = useState<AnyRow>({})
  const [avProfiles, setAvProfiles] = useState<AnyRow[]>([])
  const [events, setEvents] = useState<AnyRow[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [q, setQ] = useState('')
  const [checklist, setChecklist] = useState<Record<string, boolean>>({})
  const [userForm, setUserForm] = useState({ username: '', password: '', groups: '', primary_group: '', privilege_level: '' })
  const [groupForm, setGroupForm] = useState({ name: '', privilege_level: '' })
  const [clientForm, setClientForm] = useState({ name: '', ip_or_cidr: '', break_glass_confirmed: false })
  const [policyForm, setPolicyForm] = useState({ name: '', template: 'read_only' })
  const [avForm, setAvForm] = useState({ name: '', privilege_level: 1, pairs: 'timeout=600' })
  const [simForm, setSimForm] = useState({ username: '', client_name: '', command: 'show version' })
  const [simResult, setSimResult] = useState<AnyRow | null>(null)
  const [configPreview, setConfigPreview] = useState<AnyRow | null>(null)

  const load = useCallback(async () => {
    try {
      const [s, u, g, c, cg, p, av] = await Promise.all([
        api.get<AnyRow>('/tacacs-server/status'),
        api.get<AnyRow>('/tacacs-server/users'),
        api.get<AnyRow>('/tacacs-server/groups'),
        api.get<AnyRow>('/tacacs-server/clients'),
        api.get<AnyRow>('/tacacs-server/client-groups'),
        api.get<AnyRow>('/tacacs-server/command-policies'),
        api.get<AnyRow>('/tacacs-server/av-profiles'),
      ])
      setStatus(s); setUsers(u.users ?? []); setGroups(g.groups ?? [])
      setClients(c.clients ?? []); setClientGroups(cg.client_groups ?? [])
      setPolicies(p.command_policies ?? []); setTemplates(p.templates ?? {})
      setAvProfiles(av.av_profiles ?? [])
      setChecklist(s.break_glass_checklist ?? {})
      if (canAcct) {
        const ev = await api.get<AnyRow>('/tacacs-server/events?limit=100')
        setEvents(ev.events ?? [])
      }
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load TACACS+ server')
    }
  }, [canAcct])
  useEffect(() => { void load() }, [load])

  async function act(fn: () => Promise<any>, ok: string) {
    try {
      const r = await fn()
      setNotice(r?.shared_secret_once
        ? `${ok} Shared secret (shown once — copy it into the device now): ${r.shared_secret_once}`
        : ok)
      setError('')
      await load()
      return r
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Something went wrong')
    }
  }

  const match = (row: AnyRow) =>
    !q || JSON.stringify(row).toLowerCase().includes(q.toLowerCase())
  if (!status && !error) return <div className="p-4 text-sm">Loading TACACS+ server…</div>

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">TACACS+ server (tac_plus-ng)</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Central device-admin AAA for switches, routers and firewalls: authentication,
          privilege/AV-pair authorisation, per-command authorisation and accounting.
          Off by default; no listener is published until you enable it here and start
          the compose profile on the host. Legacy TACACS+ is obfuscation, not
          encryption — trusted management network only.
        </p>
      </div>
      {error && <div className="rounded bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">{error}</div>}
      {notice && <div className="rounded bg-teal-50 p-3 text-sm text-teal-800 dark:bg-teal-950 dark:text-teal-200">{notice}</div>}
      <input className={inputCls} placeholder="Search users, clients, policies…"
        value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search TACACS+" />

      <Section title="Overview" sub="Daemon health, config version and counts">
        <p className="text-sm">
          {status?.enabled ? <Badge color="green">Enabled (desired)</Badge>
            : <Badge color="amber">Off</Badge>}{' '}
          {status?.daemon} pin {(status?.daemon_pin ?? '').slice(0, 12)} · running state:{' '}
          {status?.running_state} · TCP/{status?.port ?? 49} · single instance
        </p>
        <p className="text-sm">
          {status?.counts?.enabled_clients ?? 0} enabled client(s) ·{' '}
          {status?.counts?.enabled_users ?? 0} enabled user(s) ·{' '}
          {status?.counts?.recent_auth_failures_24h ?? 0} auth failure(s) in 24h ·{' '}
          {status?.counts?.events ?? 0} accounting/auth event(s)
        </p>
        <p className="text-sm">Config hash: {status?.current_config_hash ?? 'none promoted yet'}
          {' '}· last validation: {status?.last_validation_status ?? 'never'}
          {status?.last_error ? ` · last error: ${status.last_error}` : ''}</p>
        {(status?.warnings ?? []).map((w: string) => (
          <p key={w} className="text-sm text-amber-700 dark:text-amber-300">{w}</p>))}
        {canService && (
          <Button onClick={() => act(
            () => api.put('/tacacs-server/status', { enabled: !status?.enabled }),
            status?.enabled ? 'TACACS+ server disabled.'
              : 'Desired state enabled. Now start the compose tacacs profile on the host.')}>
            {status?.enabled ? 'Disable TACACS+ server' : 'Enable TACACS+ server (desired state)'}
          </Button>)}
      </Section>

      <Section title="Break-glass checklist" sub="Required before enabling — TACACS+ must never be the only way into a device">
        {CHECKLIST.map(([key, label]) => (
          <label key={key} className="flex items-center gap-2 text-sm">
            <input type="checkbox" disabled={!canService}
              checked={!!checklist[key]}
              onChange={(e) => setChecklist({ ...checklist, [key]: e.target.checked })} />
            {label}
          </label>))}
        {canService && <Button onClick={() => act(
          () => api.put('/tacacs-server/status', { break_glass_checklist: checklist }),
          'Checklist saved.')}>Save checklist</Button>}
      </Section>

      <Section title="Users" sub="Device-admin identities — separate from MosNIC login users; passwords stored as one-way hashes">
        {users.filter(match).length === 0
          ? <EmptyState title="No TACACS+ users yet" sub="MosNIC login passwords are never copied here." />
          : users.filter(match).map((u) => (
            <div key={u.id} className="flex flex-wrap items-center gap-2 text-sm">
              <strong>{u.username}</strong> {u.enabled ? 'enabled' : 'disabled'} ·
              groups: {(u.groups ?? []).join(', ') || 'none'} · privilege{' '}
              {u.effective_privilege_level} · policy {u.command_policy ?? 'none (deny)'} ·
              password {u.password_masked ?? 'not set'} · failures {u.failure_count}
              {canUsers && <Button onClick={() => act(
                () => api.del(`/tacacs-server/users/${u.id}`), 'User deleted.')}>Delete</Button>}
            </div>))}
        {canUsers && (
          <div className="grid gap-2 md:grid-cols-5">
            <Field label="Username"><input className={inputCls} value={userForm.username}
              onChange={(e) => setUserForm({ ...userForm, username: e.target.value })} /></Field>
            <Field label="Password" hint="Hashed (SHA512-crypt); PAP/ASCII login only, no CHAP.">
              <input type="password" className={inputCls} value={userForm.password}
                onChange={(e) => setUserForm({ ...userForm, password: e.target.value })} /></Field>
            <Field label="Groups (comma separated)"><input className={inputCls} value={userForm.groups}
              onChange={(e) => setUserForm({ ...userForm, groups: e.target.value })} /></Field>
            <Field label="Primary group"><input className={inputCls} value={userForm.primary_group}
              onChange={(e) => setUserForm({ ...userForm, primary_group: e.target.value })} /></Field>
            <Field label="Privilege override 0–15"><input className={inputCls} value={userForm.privilege_level}
              onChange={(e) => setUserForm({ ...userForm, privilege_level: e.target.value })} /></Field>
            <Button onClick={() => act(() => api.post('/tacacs-server/users', {
              username: userForm.username, password: userForm.password || undefined,
              groups: userForm.groups.split(',').map((s) => s.trim()).filter(Boolean),
              primary_group: userForm.primary_group || undefined,
              privilege_level: userForm.privilege_level ? Number(userForm.privilege_level) : undefined,
            }), 'User created.')}>Add user</Button>
          </div>)}
      </Section>

      <Section title="Groups" sub="Primary group carries privilege, AV profile and command policy">
        {groups.filter(match).map((g) => (
          <p key={g.id} className="text-sm"><strong>{g.name}</strong> privilege{' '}
            {g.privilege_level ?? 'default 1'} {g.enabled ? '' : '(disabled)'}</p>))}
        {groups.length === 0 && <EmptyState title="No groups yet" sub="Groups carry reusable policy." />}
        {canUsers && (
          <div className="flex flex-wrap gap-2">
            <input className={inputCls} placeholder="Group name" value={groupForm.name}
              onChange={(e) => setGroupForm({ ...groupForm, name: e.target.value })} />
            <input className={inputCls} placeholder="Privilege 0–15" value={groupForm.privilege_level}
              onChange={(e) => setGroupForm({ ...groupForm, privilege_level: e.target.value })} />
            <Button onClick={() => act(() => api.post('/tacacs-server/groups', {
              name: groupForm.name,
              privilege_level: groupForm.privilege_level ? Number(groupForm.privilege_level) : undefined,
            }), 'Group created.')}>Add group</Button>
          </div>)}
      </Section>

      <Section title="Device clients" sub="Switches, routers and firewalls allowed to speak TACACS+; unique secret per device">
        {clients.filter(match).length === 0
          ? <EmptyState title="No device clients yet" sub="Inventory discovery never creates a client for you." />
          : clients.filter(match).map((c) => (
            <div key={c.id} className="flex flex-wrap items-center gap-2 text-sm">
              <strong>{c.name}</strong> {c.ip_or_cidr} · {c.enabled ? 'enabled' : 'disabled'} ·
              secret {c.secret_masked ?? 'not set'}
              {c.break_glass_confirmed ? ' · break-glass confirmed' : ' · break-glass NOT confirmed'}
              {canClients && <Button onClick={() => act(
                () => api.del(`/tacacs-server/clients/${c.id}`), 'Client deleted.')}>Delete</Button>}
            </div>))}
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Client groups: {clientGroups.map((g) => g.name).join(', ') || 'none yet'}.
          Broad CIDRs (0.0.0.0/0) are rejected; use the narrowest device address.
        </p>
        {canClients && (
          <div className="grid gap-2 md:grid-cols-4">
            <Field label="Name"><input className={inputCls} value={clientForm.name}
              onChange={(e) => setClientForm({ ...clientForm, name: e.target.value })} /></Field>
            <Field label="IP or CIDR"><input className={inputCls} value={clientForm.ip_or_cidr}
              onChange={(e) => setClientForm({ ...clientForm, ip_or_cidr: e.target.value })} /></Field>
            <Field label="Local break-glass confirmed">
              <input type="checkbox" checked={clientForm.break_glass_confirmed}
                onChange={(e) => setClientForm({ ...clientForm, break_glass_confirmed: e.target.checked })} /></Field>
            <Button onClick={() => act(
              () => api.post('/tacacs-server/clients', { ...clientForm, generate_secret: true }),
              'Client created.')}>Add client (generate secret)</Button>
          </div>)}
      </Section>

      <Section title="Command policies" sub="Per-command authorisation; deny wins, default deny. Only works when the device asks.">
        {policies.filter(match).map((p) => (
          <p key={p.id} className="text-sm"><strong>{p.name}</strong> default {p.default_action} ·{' '}
            {(p.rules ?? []).length} rule(s) {p.enabled ? '' : '(disabled)'}</p>))}
        {policies.length === 0 && <EmptyState title="No command policies yet" sub="Without a policy, commands are denied." />}
        {canPolicies && (
          <div className="flex flex-wrap gap-2">
            <input className={inputCls} placeholder="Policy name" value={policyForm.name}
              onChange={(e) => setPolicyForm({ ...policyForm, name: e.target.value })} />
            <select className={inputCls} value={policyForm.template}
              onChange={(e) => setPolicyForm({ ...policyForm, template: e.target.value })}>
              {Object.keys(templates).map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
            <Button onClick={() => act(() => api.post('/tacacs-server/command-policies', {
              name: policyForm.name,
              description: templates[policyForm.template]?.description,
              default_action: templates[policyForm.template]?.default_action ?? 'deny',
              rules: templates[policyForm.template]?.rules ?? [],
            }), 'Policy created from template (vendor-dependent example).')}>Add from template</Button>
          </div>)}
      </Section>

      <Section title="Privilege / AV-pair profiles" sub="Session authorisation attributes; unknown mandatory pairs can prevent login" defaultOpen={false}>
        {avProfiles.filter(match).map((a) => (
          <p key={a.id} className="text-sm"><strong>{a.name}</strong> privilege {a.privilege_level} ·{' '}
            {(a.av_pairs ?? []).map((p: AnyRow) => `${p.name}${p.mandatory ? '=' : '*'}${p.value}`).join(', ')}</p>))}
        {avProfiles.length === 0 && <EmptyState title="No AV profiles yet" sub="Privilege level alone is sent until you add one." />}
        {canPolicies && (
          <div className="flex flex-wrap gap-2">
            <input className={inputCls} placeholder="Profile name" value={avForm.name}
              onChange={(e) => setAvForm({ ...avForm, name: e.target.value })} />
            <input className={inputCls} placeholder="name=value, name*value" value={avForm.pairs}
              onChange={(e) => setAvForm({ ...avForm, pairs: e.target.value })} />
            <Button onClick={() => act(() => api.post('/tacacs-server/av-profiles', {
              name: avForm.name, privilege_level: avForm.privilege_level,
              av_pairs: avForm.pairs.split(',').map((s) => s.trim()).filter(Boolean).map((s) => {
                const m = s.match(/^([^=*]+)([=*])(.*)$/)
                return m ? { name: m[1], mandatory: m[2] === '=', value: m[3] }
                  : { name: s, mandatory: true, value: '' }
              }),
            }), 'AV profile created.')}>Add AV profile</Button>
          </div>)}
      </Section>

      <Section title="Policy simulator" sub="See allow/deny and the deciding rule without contacting a device" defaultOpen={false}>
        <div className="grid gap-2 md:grid-cols-4">
          <Field label="Username"><input className={inputCls} value={simForm.username}
            onChange={(e) => setSimForm({ ...simForm, username: e.target.value })} /></Field>
          <Field label="Client name"><input className={inputCls} value={simForm.client_name}
            onChange={(e) => setSimForm({ ...simForm, client_name: e.target.value })} /></Field>
          <Field label="Command"><input className={inputCls} value={simForm.command}
            onChange={(e) => setSimForm({ ...simForm, command: e.target.value })} /></Field>
          <Button onClick={async () => setSimResult(await act(
            () => api.post('/tacacs-server/simulate', {
              username: simForm.username || undefined,
              client_name: simForm.client_name || undefined,
              command: simForm.command }), 'Simulation finished.'))}>Simulate</Button>
        </div>
        {simResult && <p className="text-sm">Auth: <strong>{simResult.auth}</strong>
          {simResult.reason ? ` — ${simResult.reason}` : ''}
          {simResult.privilege_level !== undefined
            ? ` · privilege ${simResult.privilege_level}` : ''}
          {simResult.command_decision
            ? ` · command ${simResult.command_decision.decision} (${simResult.command_decision.reason})` : ''}
          {simResult.av_pairs ? ` · AV ${JSON.stringify(simResult.av_pairs)}` : ''}</p>}
      </Section>

      <Section title="Accounting / logs" sub="Auth, authorisation and command accounting (sensitive)" defaultOpen={false}>
        {!canAcct && <p className="text-sm">Viewing accounting needs the tacacs.view_accounting permission.</p>}
        {events.filter(match).map((e) => (
          <p key={e.id} className="text-sm">{e.event_time} · <strong>{e.event_type}</strong> ·{' '}
            {e.username ?? '—'} via {e.client_name ?? e.source_address ?? '—'} ·{' '}
            {e.result ?? ''} {e.command ?? ''}</p>))}
        {canAcct && events.length === 0 &&
          <EmptyState title="No events yet" sub="Events appear once devices send auth/accounting records." />}
      </Section>

      <Section title="Configuration" sub="Candidate → validate → promote → rollback; raw config (with secrets) is never shown" defaultOpen={false}>
        <div className="flex flex-wrap gap-2">
          <Button onClick={async () => setConfigPreview(await act(
            () => api.get('/tacacs-server/config/preview'), 'Preview loaded.'))}>Preview redacted summary</Button>
          {canService && <Button onClick={() => act(
            () => api.post('/tacacs-server/config/promote'),
            'Config validated and promoted (or last-known-good kept on failure).')}>Validate & promote</Button>}
          {canService && <Button onClick={() => act(
            () => api.post('/tacacs-server/config/rollback'), 'Rolled back.')}>Roll back</Button>}
        </div>
        {configPreview && <p className="text-sm">
          Hash {configPreview.summary?.hash} · {configPreview.summary?.clients} client(s) ·{' '}
          {configPreview.summary?.users} user(s). {configPreview.note}</p>}
      </Section>
    </div>
  )
}

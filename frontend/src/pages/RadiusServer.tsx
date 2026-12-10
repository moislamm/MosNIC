import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { api } from '../api/client'
import { useAuth } from '../context/AuthContext'
import { Badge, Button, Card, CardHeader, EmptyState, Field, inputCls } from '../components/ui'

/* RADIUS server (managed FreeRADIUS), 1.37.0. Default OFF: no ports are published until the service is
 * explicitly enabled here AND the compose "radius" profile is started
 * on the host. Secrets are masked; a shared secret is shown once. */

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

function SearchBox({ value, onChange, label }: {
  value: string; onChange: (v: string) => void; label: string
}) {
  return <input className={inputCls} placeholder={`Search ${label}…`}
    value={value} onChange={(e) => onChange(e.target.value)} aria-label={`Search ${label}`} />
}

export default function RadiusServer() {
  const { hasPermission } = useAuth()
  const canManage = hasPermission('radius_server.manage')
  const canSecrets = hasPermission('radius_server.secrets')
  const canTest = hasPermission('radius_server.test')
  const [status, setStatus] = useState<AnyRow | null>(null)
  const [clients, setClients] = useState<AnyRow[]>([])
  const [users, setUsers] = useState<AnyRow[]>([])
  const [groups, setGroups] = useState<AnyRow[]>([])
  const [policies, setPolicies] = useState<AnyRow[]>([])
  const [certs, setCerts] = useState<AnyRow[]>([])
  const [sessions, setSessions] = useState<AnyRow[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [q, setQ] = useState('')
  const [clientForm, setClientForm] = useState({ name: '', ip_or_cidr: '', client_type: 'generic', break_glass_confirmed: false })
  const [userForm, setUserForm] = useState({ username: '', password: '', groups: '' })
  const [groupForm, setGroupForm] = useState({ name: '' })
  const [policyForm, setPolicyForm] = useState({ name: '', priority: 100, outcome: 'accept', match_ssid: '', vlan_id: '' })
  const [certForm, setCertForm] = useState({ name: '', cert_type: 'ca', common_name: '', days: 365 })
  const [testForm, setTestForm] = useState({ username: '', password: '', client_name: '', ssid: '', auth_type: 'pap' })
  const [testResult, setTestResult] = useState<AnyRow | null>(null)
  const [simResult, setSimResult] = useState<AnyRow | null>(null)
  const [configPreview, setConfigPreview] = useState<AnyRow | null>(null)

  const load = useCallback(async () => {
    try {
      const [s, c, u, g, p, cert, sess] = await Promise.all([
        api.get<AnyRow>('/radius-server/status'),
        api.get<AnyRow>('/radius-server/clients'),
        api.get<AnyRow>('/radius-server/users'),
        api.get<AnyRow>('/radius-server/groups'),
        api.get<AnyRow>('/radius-server/policies'),
        api.get<AnyRow>('/radius-server/certificates'),
        api.get<AnyRow>('/radius-server/sessions'),
      ])
      setStatus(s); setClients(c.clients ?? []); setUsers(u.users ?? [])
      setGroups(g.groups ?? []); setPolicies(p.policies ?? [])
      setCerts(cert.certificates ?? []); setSessions(sess.sessions ?? [])
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Could not load RADIUS server')
    }
  }, [])
  useEffect(() => { void load() }, [load])

  async function act(fn: () => Promise<any>, ok: string) {
    try {
      const r = await fn()
      setNotice(r?.shared_secret_once
        ? `${ok} Shared secret (shown once — copy it into the NAS now): ${r.shared_secret_once}`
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

  if (!status && !error) return <div className="p-4 text-sm">Loading RADIUS server…</div>

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-semibold">RADIUS server (FreeRADIUS)</h1>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          One login store for OPNsense, Omada, VPN and Wi-Fi. This is separate from
          “Sign in to MosNIC with RADIUS”. It is off by default and publishes no
          ports until you enable it here and start the compose profile on the host.
        </p>
      </div>
      {error && <div className="rounded bg-red-50 p-3 text-sm text-red-700 dark:bg-red-950 dark:text-red-300">{error}</div>}
      {notice && <div className="rounded bg-teal-50 p-3 text-sm text-teal-800 dark:bg-teal-950 dark:text-teal-200">{notice}</div>}
      <SearchBox value={q} onChange={setQ} label="clients, users, policies…" />

      <Section title="Status" sub="Desired state, config version and counts">
        <p className="text-sm">
          {status?.enabled ? <Badge color="green">Enabled (desired)</Badge>
            : <Badge color="amber">Off</Badge>}{' '}
          Running state: {status?.running_state ?? 'not_started'} · single instance ·
          ports published: {status?.ports_published === false ? 'no' : 'see host compose profile'}
        </p>
        <p className="text-sm text-slate-500 dark:text-slate-400">{status?.ports_note}</p>
        <p className="text-sm">
          {status?.counts?.clients ?? 0} NAS client(s) · {status?.counts?.users ?? 0} user(s) ·{' '}
          {status?.counts?.groups ?? 0} group(s) · {status?.counts?.policies ?? 0} policy(ies) ·{' '}
          {status?.counts?.active_sessions ?? 0} active session(s) · recent accepts{' '}
          {status?.counts?.recent_accepts ?? 0} / rejects {status?.counts?.recent_rejects ?? 0}
        </p>
        <p className="text-sm">Config hash: {status?.current_config_hash ?? 'none promoted yet'}
          {' '}· last validation: {status?.last_validation_status ?? 'never'}
          {status?.last_error ? ` · last error: ${status.last_error}` : ''}</p>
        {(status?.certificates_expiring_30d?.length ?? 0) > 0 &&
          <p className="text-sm text-amber-600">Certificates expiring within 30 days: {status!.certificates_expiring_30d.join(', ')}</p>}
        <div className="space-y-1">
          {(status?.auth_methods ?? []).map((m: AnyRow) => (
            <p key={m.key} className="text-sm">
              <strong>{m.label}</strong>{m.legacy ? ' (legacy)' : ''}:{' '}
              {m.enabled ? 'enabled' : 'disabled'}
              {m.available ? '' : ` — unavailable: ${m.unavailable_reason}`}{' '}
              <span className="text-slate-500 dark:text-slate-400">{m.note}</span>
            </p>))}
        </div>
        <p className="text-sm text-amber-700 dark:text-amber-300">{status?.credential_warning}</p>
        {canManage && (
          <Button onClick={() => act(
            () => api.put('/radius-server/status', { enabled: !status?.enabled }),
            status?.enabled ? 'RADIUS server disabled.' : 'Desired state enabled. Now start the compose profile on the host to publish ports.')}>
            {status?.enabled ? 'Disable RADIUS server' : 'Enable RADIUS server (desired state)'}
          </Button>)}
      </Section>

      <Section title="Clients (NAS devices)" sub="OPNsense, Omada, switches, access points and VPN gateways">
        {clients.filter(match).length === 0
          ? <EmptyState title="No NAS clients yet" sub="Add the device that will ask MosNIC to check logins. Nothing is created for you." />
          : clients.filter(match).map((c) => (
            <div key={c.id} className="flex flex-wrap items-center gap-2 text-sm">
              <strong>{c.name}</strong> {c.ip_or_cidr} · {c.client_type} ·{' '}
              {c.enabled ? 'enabled' : 'disabled'} · secret {c.secret_masked ?? 'not set'}
              {c.break_glass_confirmed ? ' · break-glass confirmed' : ' · break-glass NOT confirmed'}
              {canManage && <Button onClick={() => act(
                () => api.del(`/radius-server/clients/${c.id}`), 'Client deleted.')}>Delete</Button>}
            </div>))}
        {canManage && (
          <div className="grid gap-2 md:grid-cols-4">
            <Field label="Name"><input className={inputCls} value={clientForm.name}
              onChange={(e) => setClientForm({ ...clientForm, name: e.target.value })} /></Field>
            <Field label="IP or CIDR"><input className={inputCls} value={clientForm.ip_or_cidr}
              onChange={(e) => setClientForm({ ...clientForm, ip_or_cidr: e.target.value })} /></Field>
            <Field label="Type"><select className={inputCls} value={clientForm.client_type}
              onChange={(e) => setClientForm({ ...clientForm, client_type: e.target.value })}>
              {['generic', 'opnsense', 'omada', 'switch', 'ap_controller', 'vpn'].map(
                (t) => <option key={t} value={t}>{t}</option>)}</select></Field>
            <Field label="Local break-glass admin confirmed on this device">
              <input type="checkbox" checked={clientForm.break_glass_confirmed}
                onChange={(e) => setClientForm({ ...clientForm, break_glass_confirmed: e.target.checked })} /></Field>
            <Button disabled={!canSecrets} onClick={() => act(
              () => api.post('/radius-server/clients', { ...clientForm, generate_secret: true }),
              'Client created.')}>Add client (generate secret)</Button>
            {!canSecrets && <p className="text-xs">Creating a client needs the radius_server.secrets permission.</p>}
          </div>)}
      </Section>

      <Section title="Users" sub="Network users — separate from MosNIC login users">
        {users.filter(match).length === 0
          ? <EmptyState title="No network users yet" sub="MosNIC login passwords are never copied here." />
          : users.filter(match).map((u) => (
            <div key={u.id} className="flex flex-wrap items-center gap-2 text-sm">
              <strong>{u.username}</strong> {u.enabled ? 'enabled' : 'disabled'} ·
              groups: {(u.groups ?? []).join(', ') || 'none'} · password {u.password_masked ?? 'not set'} ·
              failures {u.failure_count}
              {canManage && <Button onClick={() => act(
                () => api.del(`/radius-server/users/${u.id}`), 'User deleted.')}>Delete</Button>}
            </div>))}
        {canManage && (
          <div className="grid gap-2 md:grid-cols-4">
            <Field label="Username"><input className={inputCls} value={userForm.username}
              onChange={(e) => setUserForm({ ...userForm, username: e.target.value })} /></Field>
            <Field label="Password" hint="Stored encrypted; PAP/CHAP and MS-CHAPv2 need cleartext-equivalent material.">
              <input type="password" className={inputCls} value={userForm.password}
                onChange={(e) => setUserForm({ ...userForm, password: e.target.value })} /></Field>
            <Field label="Groups (comma separated)"><input className={inputCls} value={userForm.groups}
              onChange={(e) => setUserForm({ ...userForm, groups: e.target.value })} /></Field>
            <Button onClick={() => act(() => api.post('/radius-server/users', {
              username: userForm.username, password: userForm.password || undefined,
              groups: userForm.groups.split(',').map((s) => s.trim()).filter(Boolean),
            }), 'User created.')}>Add user</Button>
          </div>)}
      </Section>

      <Section title="Groups" sub="Group members and reply attributes">
        {groups.filter(match).map((g) => (
          <p key={g.id} className="text-sm"><strong>{g.name}</strong> — members:{' '}
            {(g.members ?? []).join(', ') || 'none'}</p>))}
        {groups.length === 0 && <EmptyState title="No groups yet" sub="Groups bind users to policies." />}
        {canManage && (
          <div className="flex gap-2">
            <input className={inputCls} placeholder="Group name" value={groupForm.name}
              onChange={(e) => setGroupForm({ name: e.target.value })} />
            <Button onClick={() => act(() => api.post('/radius-server/groups', groupForm),
              'Group created.')}>Add group</Button>
          </div>)}
      </Section>

      <Section title="Policies" sub="First match wins; the default is reject">
        {policies.filter(match).map((p) => (
          <p key={p.id} className="text-sm"><strong>{p.name}</strong> priority {p.priority} →{' '}
            {p.outcome}{p.match_ssid ? ` · SSID ${p.match_ssid}` : ''}
            {p.vlan_id ? ` · VLAN ${p.vlan_id}` : ''}</p>))}
        {policies.length === 0 && <EmptyState title="No policies yet" sub="Without an accepting policy, everyone is rejected." />}
        {canManage && (
          <div className="grid gap-2 md:grid-cols-5">
            <Field label="Name"><input className={inputCls} value={policyForm.name}
              onChange={(e) => setPolicyForm({ ...policyForm, name: e.target.value })} /></Field>
            <Field label="Priority"><input type="number" className={inputCls} value={policyForm.priority}
              onChange={(e) => setPolicyForm({ ...policyForm, priority: Number(e.target.value) })} /></Field>
            <Field label="Outcome"><select className={inputCls} value={policyForm.outcome}
              onChange={(e) => setPolicyForm({ ...policyForm, outcome: e.target.value })}>
              <option value="accept">accept</option><option value="reject">reject</option></select></Field>
            <Field label="Match SSID"><input className={inputCls} value={policyForm.match_ssid}
              onChange={(e) => setPolicyForm({ ...policyForm, match_ssid: e.target.value })} /></Field>
            <Field label="VLAN ID"><input className={inputCls} value={policyForm.vlan_id}
              onChange={(e) => setPolicyForm({ ...policyForm, vlan_id: e.target.value })} /></Field>
            <Button onClick={() => act(() => api.post('/radius-server/policies', {
              ...policyForm, match_ssid: policyForm.match_ssid || undefined,
              vlan_id: policyForm.vlan_id ? Number(policyForm.vlan_id) : undefined,
            }), 'Policy created.')}>Add policy</Button>
          </div>)}
      </Section>

      <Section title="Certificates" sub="CA, server and client certificates for EAP-TLS / PEAP" defaultOpen={false}>
        {certs.filter(match).map((c) => (
          <div key={c.id} className="flex flex-wrap items-center gap-2 text-sm">
            <strong>{c.name}</strong> {c.cert_type} · {c.status} · expires {c.not_after ?? '—'}
            {' '}({c.days_remaining ?? '—'} days) · fingerprint {(c.fingerprint_sha256 ?? '').slice(0, 16)}…
            {canManage && c.status === 'active' && <Button onClick={() => act(
              () => api.post(`/radius-server/certificates/${c.id}/revoke`),
              'Certificate revoked. Promote config to publish the CRL.')}>Revoke</Button>}
          </div>))}
        {certs.length === 0 && <EmptyState title="No certificates yet" sub="Create a dedicated RADIUS CA first, then a server certificate." />}
        {canManage && (
          <div className="grid gap-2 md:grid-cols-4">
            <Field label="Name"><input className={inputCls} value={certForm.name}
              onChange={(e) => setCertForm({ ...certForm, name: e.target.value })} /></Field>
            <Field label="Type"><select className={inputCls} value={certForm.cert_type}
              onChange={(e) => setCertForm({ ...certForm, cert_type: e.target.value })}>
              <option value="ca">CA</option><option value="server">Server</option>
              <option value="client">Client</option></select></Field>
            <Field label="Common name"><input className={inputCls} value={certForm.common_name}
              onChange={(e) => setCertForm({ ...certForm, common_name: e.target.value })} /></Field>
            <Button disabled={!canSecrets} onClick={() => act(
              () => api.post('/radius-server/certificates', certForm),
              'Certificate created. Private key stays encrypted in MosNIC.')}>Create certificate</Button>
          </div>)}
      </Section>

      <Section title="Sessions / accounting" sub="Start, interim and stop records from NAS devices" defaultOpen={false}>
        {sessions.filter(match).map((s) => (
          <p key={s.id} className="text-sm"><strong>{s.username ?? '—'}</strong> via {s.nas_identifier} ·{' '}
            {s.status} · {s.called_station_id ?? ''} · {s.framed_ip ?? ''} · in {s.input_octets} / out {s.output_octets} bytes</p>))}
        {sessions.length === 0 && <EmptyState title="No accounting sessions yet" sub="Sessions appear once a NAS sends accounting records." />}
      </Section>

      <Section title="Test" sub="Local harness and policy simulator — no live request is sent" defaultOpen={false}>
        <div className="grid gap-2 md:grid-cols-5">
          <Field label="Username"><input className={inputCls} value={testForm.username}
            onChange={(e) => setTestForm({ ...testForm, username: e.target.value })} /></Field>
          <Field label="Password"><input type="password" className={inputCls} value={testForm.password}
            onChange={(e) => setTestForm({ ...testForm, password: e.target.value })} /></Field>
          <Field label="Client name"><input className={inputCls} value={testForm.client_name}
            onChange={(e) => setTestForm({ ...testForm, client_name: e.target.value })} /></Field>
          <Field label="SSID"><input className={inputCls} value={testForm.ssid}
            onChange={(e) => setTestForm({ ...testForm, ssid: e.target.value })} /></Field>
          <Field label="Auth type"><select className={inputCls} value={testForm.auth_type}
            onChange={(e) => setTestForm({ ...testForm, auth_type: e.target.value })}>
            <option value="pap">PAP</option><option value="mschapv2_peap">PEAP/MS-CHAPv2</option>
            <option value="eap_tls">EAP-TLS</option><option value="chap_legacy">CHAP (legacy)</option>
          </select></Field>
        </div>
        {canTest && <div className="flex gap-2">
          <Button onClick={async () => setTestResult(await act(
            () => api.post('/radius-server/test-auth', {
              ...testForm, client_name: testForm.client_name || undefined,
              ssid: testForm.ssid || undefined }), 'Test finished.'))}>Run test authentication</Button>
          <Button onClick={async () => setSimResult(await act(
            () => api.post('/radius-server/simulate', {
              username: testForm.username, client_name: testForm.client_name || undefined,
              ssid: testForm.ssid || undefined, auth_type: testForm.auth_type }),
            'Simulation finished.'))}>Simulate policy</Button>
        </div>}
        {testResult && <p className="text-sm">Result: <strong>{testResult.result}</strong> — {testResult.reason}. {testResult.note}</p>}
        {simResult && <p className="text-sm">Simulator: <strong>{simResult.outcome}</strong>
          {simResult.matched_policy ? ` via ${simResult.matched_policy}` : ' (default reject)'} ·
          attributes {JSON.stringify(simResult.reply_attributes)}</p>}
      </Section>

      <Section title="Config & rollback" sub="Generated FreeRADIUS bundle (secrets redacted here)" defaultOpen={false}>
        <div className="flex flex-wrap gap-2">
          <Button onClick={async () => setConfigPreview(await act(
            () => api.get('/radius-server/config/preview'), 'Preview loaded.'))}>Preview redacted config</Button>
          {canManage && <Button onClick={() => act(
            () => api.post('/radius-server/config/promote'),
            'Config staged, validated and promoted (or left last-known-good on failure).')}>Validate & promote</Button>}
          {canManage && <Button onClick={() => act(
            () => api.post('/radius-server/config/rollback'), 'Rolled back.')}>Roll back</Button>}
        </div>
        {configPreview && (
          <div className="space-y-2">
            <p className="text-sm">Bundle hash {configPreview.bundle_hash}</p>
            {Object.entries(configPreview.files ?? {}).map(([name, content]) => (
              <details key={name}><summary className="cursor-pointer text-sm font-medium">{name}</summary>
                <pre className="overflow-auto rounded bg-slate-100 p-2 text-xs dark:bg-slate-900">{String(content)}</pre></details>))}
          </div>)}
      </Section>
    </div>
  )
}

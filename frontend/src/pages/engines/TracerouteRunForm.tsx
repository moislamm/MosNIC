/**
 * Traceroute run form (MosNIC 1.34.0, traceroute brief §3.1):
 * destination, probe-type cards and the source label up front;
 * Advanced (port, hops, probes, timing, Paris mode, reverse DNS,
 * address family) collapsed by default. Public-looking destinations
 * get a warning plus a typed confirmation naming the destination —
 * the server resolves the name and enforces the real policy.
 * Defaults come from Settings → Engines → Traceroute when readable.
 */
import { useEffect, useState } from 'react'
import { api, createEngineRun, getErrorMessage } from '../../api/client'
import type { EngineRun } from '../../api/types'
import { PermissionNote } from '../../components/Access'
import { Button, ErrorBox, useToast } from '../../components/ui'
import { usePermissions } from '../../context/AuthContext'
import {
  DEFAULT_FORM,
  PROBE_PRESETS,
  buildTracerouteBody,
  classifyDestination,
  formDefaultsFromSettings,
  needsPublicConfirm,
  parseDestinationInput,
  probePreset,
  publicEnabledFromSettings,
  validateTracerouteForm,
  type ProbeType,
  type TracerouteFormState,
} from './traceroute'

const inputCls =
  'w-full min-w-0 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800'
const labelCls = 'mb-1 block text-sm font-medium'
const hintCls = 'mt-1 text-xs text-slate-500 dark:text-slate-400'

export interface TracerouteRunFormProps {
  canRun: boolean
  onCreated: (run: EngineRun) => void
}

export default function TracerouteRunForm({ canRun, onCreated }: TracerouteRunFormProps) {
  const { hasPermission } = usePermissions()
  const { push } = useToast()
  const canRunPublic = hasPermission('traceroute.run.public')

  const [form, setForm] = useState<TracerouteFormState>({ ...DEFAULT_FORM })
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [formError, setFormError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [publicEnabled, setPublicEnabled] = useState<boolean | null>(null)

  // Settings defaults (best effort: a role that cannot read
  // /settings simply starts from the built-in defaults).
  useEffect(() => {
    let alive = true
    api
      .get<Record<string, unknown>>('/settings')
      .then((settings) => {
        if (!alive) return
        setPublicEnabled(publicEnabledFromSettings(settings))
        setForm((prev) =>
          prev.destination === '' && !prev.publicConfirmed
            ? { ...formDefaultsFromSettings(settings), destination: prev.destination }
            : prev,
        )
      })
      .catch(() => undefined)
    return () => {
      alive = false
    }
  }, [])

  const parsed = parseDestinationInput(form.destination)
  const classification = form.destination.trim()
    ? classifyDestination(form.destination)
    : null
  const showPublic = classification !== null && needsPublicConfirm(classification.cls)
  const preset = probePreset(form.probeType)
  // A literal public IP without the public permission will certainly
  // be refused; a public-looking name might still resolve privately,
  // so that case warns but does not block here.
  const publicBlocked =
    classification?.cls === 'public' && !canRunPublic

  function set<K extends keyof TracerouteFormState>(key: K, value: TracerouteFormState[K]) {
    setForm((prev) => ({ ...prev, [key]: value }))
  }

  function setDestination(value: string) {
    setForm((prev) => ({
      ...prev,
      destination: value,
      // A new destination voids any earlier public confirmation.
      publicConfirmed: false,
      confirmDestination: '',
    }))
  }

  /** A pasted URL becomes its host + preset when the field loses
   *  focus, so the user sees exactly what will be probed. */
  function normaliseDestination() {
    const p = parseDestinationInput(form.destination)
    if (!p.fromUrl) return
    setForm((prev) => ({
      ...prev,
      destination: p.destination,
      probeType: p.probeType ?? prev.probeType,
      destinationPort:
        p.port !== undefined && p.probeType !== 'http' && p.probeType !== 'https'
          ? String(p.port)
          : prev.destinationPort,
      publicConfirmed: false,
      confirmDestination: '',
    }))
  }

  function pickProbe(value: ProbeType) {
    setForm((prev) => ({
      ...prev,
      probeType: value,
      // Port follows the preset unless the user typed one for a
      // port-editable probe; fixed presets always use their port.
      destinationPort: probePreset(value).portFixed ? '' : prev.destinationPort,
    }))
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    const error = validateTracerouteForm(form)
    if (error) {
      setFormError(error)
      return
    }
    setFormError('')
    setSubmitting(true)
    try {
      const run = await createEngineRun('traceroute', buildTracerouteBody(form))
      push('success', `Traceroute to ${parsed.destination} started`)
      setForm((prev) => ({ ...prev, publicConfirmed: false, confirmDestination: '' }))
      onCreated(run)
    } catch (err) {
      setFormError(getErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const numberField = (
    id: string,
    label: string,
    key: 'maxHops' | 'probesPerHop' | 'timeoutSeconds' | 'intervalMs' | 'packetSize' | 'firstTtl' | 'destinationPort',
    hint: string,
    step?: string,
  ) => (
    <div className="min-w-0">
      <label htmlFor={id} className={labelCls}>{label}</label>
      <input
        id={id}
        type="number"
        inputMode="decimal"
        step={step}
        className={inputCls}
        value={form[key]}
        onChange={(e) => set(key, e.target.value)}
      />
      <p className={hintCls}>{hint}</p>
    </div>
  )

  return (
    <form onSubmit={submit} className="mt-4 space-y-4">
      {formError && <ErrorBox message={formError} />}
      {!canRun && <PermissionNote permission="traceroute.run" action="run traceroute" />}

      <div>
        <label htmlFor="traceroute-destination" className={labelCls}>Destination</label>
        <input
          id="traceroute-destination"
          className={inputCls}
          value={form.destination}
          onChange={(e) => setDestination(e.target.value)}
          onBlur={normaliseDestination}
          placeholder="192.168.1.1 or example.com"
          autoComplete="off"
        />
        <p className={hintCls}>
          One hostname or IP address. A pasted http:// or https:// address is reduced to its
          host — the page itself is never fetched.
        </p>
        {parsed.fromUrl && (
          <p className="mt-1 text-xs text-teal-700 dark:text-teal-300">
            Will probe {parsed.destination} with the {parsed.probeType === 'https' ? 'HTTPS (TCP/443)' : 'HTTP (TCP/80)'} preset.
          </p>
        )}
      </div>

      <fieldset>
        <legend className={labelCls}>Probe type</legend>
        <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
          {PROBE_PRESETS.map((p) => {
            const selected = form.probeType === p.value
            return (
              <label
                key={p.value}
                className={`block min-w-0 cursor-pointer rounded-lg border px-3 py-2 text-sm ${
                  selected
                    ? 'border-teal-600 bg-teal-50 dark:border-teal-500 dark:bg-teal-900/20'
                    : 'border-slate-200 dark:border-slate-700'
                }`}
              >
                <span className="flex items-center gap-2 font-medium">
                  <input
                    type="radio"
                    name="traceroute-probe-type"
                    value={p.value}
                    checked={selected}
                    onChange={() => pickProbe(p.value)}
                    className="h-4 w-4 shrink-0 accent-teal-600"
                  />
                  {p.label}
                </span>
                <span className="mt-1 block text-xs text-slate-500 dark:text-slate-400">{p.desc}</span>
              </label>
            )
          })}
        </div>
      </fieldset>

      <p className="rounded-lg bg-slate-50 px-3 py-2 text-sm text-slate-600 dark:bg-slate-800 dark:text-slate-300">
        Source: <strong>This MosNIC server</strong>. The path is measured from here — replies
        may return by a different route.
      </p>

      {showPublic && (
        <div className="space-y-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-3 dark:border-amber-800 dark:bg-amber-900/20">
          <p className="text-sm text-amber-900 dark:text-amber-100">
            <strong>Public destination.</strong> {classification?.reason} Probes will cross
            other people&apos;s networks. Public runs need the public-destination setting on
            and the <span className="font-mono text-xs">traceroute.run.public</span> permission;
            the server checks the resolved address before probing.
          </p>
          {publicEnabled === false && (
            <p className="text-sm text-amber-900 dark:text-amber-100">
              Public traceroute destinations are currently switched off in Settings → Engines →
              Traceroute, so a public run will be refused until they are enabled.
            </p>
          )}
          {!canRunPublic && (
            <PermissionNote permission="traceroute.run.public" action="run traceroute to public destinations" />
          )}
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-0.5 h-4 w-4 shrink-0 accent-teal-600"
              checked={form.publicConfirmed}
              onChange={(e) => set('publicConfirmed', e.target.checked)}
            />
            <span>I understand this sends {preset.label} probes towards a public destination.</span>
          </label>
          <div>
            <label htmlFor="traceroute-confirm-destination" className={labelCls}>
              Type the destination to confirm
            </label>
            <input
              id="traceroute-confirm-destination"
              className={inputCls}
              value={form.confirmDestination}
              onChange={(e) => set('confirmDestination', e.target.value)}
              placeholder={parsed.destination}
              autoComplete="off"
            />
          </div>
        </div>
      )}
      {classification && (classification.cls === 'blocked' || classification.cls === 'invalid') && (
        <p className="rounded-lg bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-900/20 dark:text-red-300">
          {classification.reason}
        </p>
      )}

      <div>
        <button
          type="button"
          aria-expanded={advancedOpen}
          onClick={() => setAdvancedOpen((v) => !v)}
          className="text-sm font-medium text-teal-700 hover:underline dark:text-teal-300"
        >
          {advancedOpen ? 'Hide advanced options' : 'Advanced options'}
        </button>
        {advancedOpen && (
          <div className="mt-3 space-y-4">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3 [&>*]:min-w-0">
              {preset.defaultPort !== null && !preset.portFixed &&
                numberField(
                  'traceroute-destination-port',
                  'Destination port',
                  'destinationPort',
                  `Blank uses ${preset.defaultPort}.`,
                )}
              {preset.portFixed && (
                <div className="min-w-0">
                  <span className={labelCls}>Destination port</span>
                  <p className="px-1 py-2 text-sm text-slate-600 dark:text-slate-300">
                    {preset.defaultPort} (fixed by the {preset.label} preset)
                  </p>
                </div>
              )}
              {form.probeType === 'dns' && (
                <div className="min-w-0">
                  <label htmlFor="traceroute-dns-transport" className={labelCls}>DNS transport</label>
                  <select
                    id="traceroute-dns-transport"
                    className={inputCls}
                    value={form.dnsTransport}
                    onChange={(e) => set('dnsTransport', e.target.value as 'udp' | 'tcp')}
                  >
                    <option value="udp">UDP</option>
                    <option value="tcp">TCP</option>
                  </select>
                  <p className={hintCls}>How the DNS probes travel to port 53.</p>
                </div>
              )}
              <div className="min-w-0">
                <label htmlFor="traceroute-address-family" className={labelCls}>Address family</label>
                <select
                  id="traceroute-address-family"
                  className={inputCls}
                  value={form.addressFamily}
                  onChange={(e) => set('addressFamily', e.target.value as TracerouteFormState['addressFamily'])}
                >
                  <option value="auto">Auto</option>
                  <option value="ipv4">IPv4</option>
                  <option value="ipv6">IPv6</option>
                </select>
                <p className={hintCls}>Pick IPv6 explicitly when a name has both and you want the IPv6 path.</p>
              </div>
              {numberField('traceroute-max-hops', 'Max hops', 'maxHops', '1–64. Default 30.')}
              {numberField('traceroute-probes-per-hop', 'Probes per hop', 'probesPerHop', '1–200. More probes make loss and jitter more trustworthy.')}
              {numberField('traceroute-timeout', 'Timeout (seconds)', 'timeoutSeconds', '0.2–5 seconds per probe.', '0.1')}
              {numberField('traceroute-interval', 'Probe interval (ms)', 'intervalMs', '10–5000 ms between probes.')}
              {numberField('traceroute-packet-size', 'Packet size (bytes)', 'packetSize', '28–512 bytes.')}
              {numberField('traceroute-first-ttl', 'First TTL', 'firstTtl', 'Start probing at this hop (1 = from the beginning).')}
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              <label className="flex items-start gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                <input
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 shrink-0 accent-teal-600"
                  checked={form.parisMode}
                  onChange={(e) => set('parisMode', e.target.checked)}
                />
                <span>
                  <span className="block font-medium">Paris mode (consistent flow)</span>
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    Keeps probes on one path where load balancing would otherwise mix parallel
                    routes. Turn off only to reveal those parallel branches.
                  </span>
                </span>
              </label>
              <label className="flex items-start gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                <input
                  type="checkbox"
                  className="mt-0.5 h-4 w-4 shrink-0 accent-teal-600"
                  checked={form.reverseDns}
                  onChange={(e) => set('reverseDns', e.target.checked)}
                />
                <span>
                  <span className="block font-medium">Reverse DNS names</span>
                  <span className="block text-xs text-slate-500 dark:text-slate-400">
                    Look up a name for each responding hop. A failed lookup simply shows the IP.
                  </span>
                </span>
              </label>
            </div>
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" variant="primary" disabled={!canRun || submitting || publicBlocked}>
          {submitting ? 'Starting…' : 'Run traceroute'}
        </Button>
        <span className="text-xs text-slate-500 dark:text-slate-400">
          One destination per run. A hop that does not reply is normal and is shown as *.
        </span>
      </div>
    </form>
  )
}

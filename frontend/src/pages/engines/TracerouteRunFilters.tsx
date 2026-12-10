/**
 * Traceroute run-history filters (visual geo map release): sent to
 * the backend runs list, which validates them and matches hop
 * criteria server-side under owner scope. Date/owner/archived stay
 * in the generic EnginePage Runs header.
 */
import { Button } from '../../components/ui'
import { PROBE_PRESETS } from './traceroute'

export type RunFilterValues = Record<string, string>

const inputCls =
  'w-full min-w-0 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800'

function Field({
  label, name, value, onChange, placeholder, type = 'text',
}: {
  label: string
  name: string
  value: RunFilterValues
  onChange: (v: RunFilterValues) => void
  placeholder?: string
  type?: string
}) {
  return (
    <div className="min-w-0">
      <label htmlFor={`tr-filter-${name}`} className="mb-1 block text-sm font-medium">{label}</label>
      <input
        id={`tr-filter-${name}`}
        type={type}
        value={value[name] ?? ''}
        placeholder={placeholder}
        onChange={(e) => onChange({ ...value, [name]: e.target.value })}
        className={inputCls}
      />
    </div>
  )
}

function Select({
  label, name, value, onChange, options,
}: {
  label: string
  name: string
  value: RunFilterValues
  onChange: (v: RunFilterValues) => void
  options: { value: string; label: string }[]
}) {
  return (
    <div className="min-w-0">
      <label htmlFor={`tr-filter-${name}`} className="mb-1 block text-sm font-medium">{label}</label>
      <select
        id={`tr-filter-${name}`}
        value={value[name] ?? ''}
        onChange={(e) => onChange({ ...value, [name]: e.target.value })}
        className={inputCls}
      >
        {options.map((o) => (
          <option key={o.value} value={o.value}>{o.label}</option>
        ))}
      </select>
    </div>
  )
}

export default function TracerouteRunFilters({
  value, onChange,
}: {
  value: RunFilterValues
  onChange: (v: RunFilterValues) => void
}) {
  const active = Object.values(value).some((v) => v.trim() !== '')
  return (
    <div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <Field label="Destination / scan search" name="destination" value={value} onChange={onChange} placeholder="example.com or 203.0.113.9" />
        <Field label="IP or subnet (destination or any hop)" name="ip" value={value} onChange={onChange} placeholder="203.0.113.0/24" />
        <Select label="Protocol" name="protocol" value={value} onChange={onChange}
          options={[{ value: '', label: 'Any protocol' },
            ...PROBE_PRESETS.map((p) => ({ value: p.value, label: p.label }))]} />
        <Select label="Status" name="status" value={value} onChange={onChange}
          options={[{ value: '', label: 'Any status' },
            ...['pending', 'running', 'completed', 'failed', 'cancelled']
              .map((s) => ({ value: s, label: s }))]} />
        <Select label="Destination reached" name="reached" value={value} onChange={onChange}
          options={[{ value: '', label: 'Reached or not' },
            { value: 'true', label: 'Reached' },
            { value: 'false', label: 'Not reached' }]} />
        <Field label="AS number (any hop)" name="asn" value={value} onChange={onChange} placeholder="64500" />
        <Field label="ISP / network organisation (any hop)" name="isp" value={value} onChange={onChange} placeholder="Example Transit" />
        <Field label="Country (any hop)" name="country" value={value} onChange={onChange} placeholder="GB or United Kingdom" />
        <Field label="City (any hop)" name="city" value={value} onChange={onChange} placeholder="London" />
        <Field label="Keyword (run or hop)" name="keyword" value={value} onChange={onChange} placeholder="router name, AS, place…" />
        <Field label="Minimum probe-reply loss % (any hop)" name="min_loss" value={value} onChange={onChange} type="number" placeholder="0" />
        <Field label="Maximum average latency ms (any hop)" name="max_latency" value={value} onChange={onChange} type="number" placeholder="100" />
        <Select label="Hop type present" name="hop_scope" value={value} onChange={onChange}
          options={[{ value: '', label: 'Any hop type' },
            { value: 'silent', label: 'Silent / no reply' },
            { value: 'private', label: 'Private / local' },
            { value: 'cgnat', label: 'CGNAT' },
            { value: 'public', label: 'Public' },
            { value: 'no-geo', label: 'Public, no geo' },
            { value: 'country-only', label: 'Country-only placement' }]} />
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button type="button" variant="secondary" disabled={!active} onClick={() => onChange({})}>
          Clear run filters
        </Button>
        <span className="text-xs text-slate-500 dark:text-slate-400">
          Filters apply to the Runs list below (with the date, owner and archived
          controls in its header). Invalid IP/subnet, AS or threshold values are
          refused with an explanation.
        </span>
      </div>
    </div>
  )
}

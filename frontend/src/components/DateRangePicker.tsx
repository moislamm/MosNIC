import { useEffect, useRef, useState } from 'react'
import { Button, inputCls } from './ui'

/** Shared date-range picker (date-filters brief §2 D2, reused by the
 *  syslog Events tab in 1.19.0): preset shortcuts (Today, Last 7
 *  days, Last 30 days, All time) plus explicit from/to date-and-time
 *  inputs. Times are entered in the user's timezone and sent as ISO
 *  8601 UTC. Clearing the picker ("All time") removes from/to from
 *  the request entirely. An invalid range (from >= to, span over a
 *  year) is shown inline and never submitted. Plain en-GB wording. */

export type DateRangeValue = { from?: string; to?: string }

const MAX_DAYS = 365

type Preset = 'today' | '7d' | '30d' | 'all' | 'custom'

/** The named presets (everything except a hand-picked range). */
export type DateRangePreset = Exclude<Preset, 'custom'>

const PRESETS: { key: Exclude<Preset, 'custom'>; label: string }[] = [
  { key: 'today', label: 'Today' },
  { key: '7d', label: 'Last 7 days' },
  { key: '30d', label: 'Last 30 days' },
  { key: 'all', label: 'All time' },
]

function pad(n: number): string {
  return String(n).padStart(2, '0')
}

/** A Date as a datetime-local input value (local timezone). */
function toLocalInput(d: Date): string {
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function fromIso(iso: string | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '' : toLocalInput(d)
}

function startOfToday(): Date {
  const d = new Date()
  d.setHours(0, 0, 0, 0)
  return d
}

export function validateRange(fromLocal: string, toLocal: string): string {
  if (!fromLocal || !toLocal) return ''
  const from = new Date(fromLocal)
  const to = new Date(toLocal)
  if (Number.isNaN(from.getTime()) || Number.isNaN(to.getTime())) return ''
  if (from >= to) return 'End must be after start'
  if (to.getTime() - from.getTime() > MAX_DAYS * 24 * 60 * 60 * 1000) return 'Date range is at most a year'
  return ''
}

export default function DateRangePicker({
  from,
  to,
  onChange,
  label,
  initialPreset,
}: {
  from?: string | null
  to?: string | null
  onChange: (value: DateRangeValue) => void
  label?: string
  /** Preset to highlight on first render when the caller already
   *  knows the range came from that preset (e.g. a saved default) —
   *  otherwise a from/to pair reads as "custom". Remount (key) to
   *  apply a preset learned after mount. */
  initialPreset?: DateRangePreset
}) {
  const [preset, setPreset] = useState<Preset>(initialPreset ?? (from || to ? 'custom' : 'all'))
  const [fromLocal, setFromLocal] = useState(() => fromIso(from ?? undefined))
  const [toLocal, setToLocal] = useState(() => fromIso(to ?? undefined))
  const [error, setError] = useState('')
  // The last (from, to) this picker itself emitted, so the sync below
  // only reacts to changes made elsewhere (e.g. "Clear all").
  const lastEmitted = useRef<{ from?: string | null; to?: string | null }>({ from, to })

  useEffect(() => {
    if (from === lastEmitted.current.from && to === lastEmitted.current.to) return
    lastEmitted.current = { from, to }
    setFromLocal(fromIso(from ?? undefined))
    setToLocal(fromIso(to ?? undefined))
    setPreset(from || to ? 'custom' : 'all')
    setError('')
  }, [from, to])

  function emit(value: DateRangeValue) {
    lastEmitted.current = { from: value.from ?? null, to: value.to ?? null }
    onChange(value)
  }

  function applyPreset(key: Exclude<Preset, 'custom'>) {
    setPreset(key)
    setError('')
    if (key === 'all') {
      setFromLocal('')
      setToLocal('')
      emit({})
      return
    }
    const now = new Date()
    const start = key === 'today' ? startOfToday() : new Date(now.getTime() - (key === '7d' ? 7 : 30) * 24 * 60 * 60 * 1000)
    setFromLocal(toLocalInput(start))
    setToLocal(toLocalInput(now))
    emit({ from: start.toISOString(), to: now.toISOString() })
  }

  function applyCustom(nextFrom: string, nextTo: string) {
    setPreset('custom')
    setFromLocal(nextFrom)
    setToLocal(nextTo)
    if (!nextFrom && !nextTo) {
      setError('')
      emit({})
      return
    }
    if (!nextFrom || !nextTo) return // half-filled: keep the previous range, no error yet
    const err = validateRange(nextFrom, nextTo)
    setError(err)
    if (!err) emit({ from: new Date(nextFrom).toISOString(), to: new Date(nextTo).toISOString() })
  }

  return (
    <div className="flex flex-wrap items-end gap-2">
      <div>
        {label && <div className="mb-1 text-xs font-medium text-slate-500 dark:text-slate-400">{label}</div>}
        <div className="flex flex-wrap gap-1" role="group" aria-label="Date range presets">
          {PRESETS.map((p) => (
            <Button
              key={p.key}
              type="button"
              variant={preset === p.key ? 'primary' : 'secondary'}
              onClick={() => applyPreset(p.key)}
            >
              {p.label}
            </Button>
          ))}
        </div>
      </div>
      <label className="text-xs text-slate-500 dark:text-slate-400">
        From
        <input
          type="datetime-local"
          className={inputCls}
          value={fromLocal}
          onChange={(e) => applyCustom(e.target.value, toLocal)}
          aria-label="From date and time"
        />
      </label>
      <label className="text-xs text-slate-500 dark:text-slate-400">
        To
        <input
          type="datetime-local"
          className={inputCls}
          value={toLocal}
          onChange={(e) => applyCustom(fromLocal, e.target.value)}
          aria-label="To date and time"
        />
      </label>
      {error && <p className="w-full text-xs text-red-600 dark:text-red-400" role="alert">{error}</p>}
    </div>
  )
}

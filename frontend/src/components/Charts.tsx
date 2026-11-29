import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { FindingsSummary } from '../api/types'
import { SEVERITY_ORDER } from '../api/types'
import { SEVERITY_HEX } from './Findings'

const COLORS = ['#0d9488', '#0ea5e9', '#f59e0b', '#8b5cf6', '#ef4444', '#22c55e', '#ec4899', '#64748b']

/** Theme-aware tooltip: colours come from CSS variables defined in
 *  index.css (:root / .dark), so the tooltip follows the `dark` class
 *  instead of a hardcoded near-white background (which was unreadable
 *  in dark mode). */
const tooltipStyle = {
  backgroundColor: 'var(--mosnic-tooltip-bg)',
  borderRadius: 8,
  border: '1px solid var(--mosnic-tooltip-border)',
  color: 'var(--mosnic-tooltip-text)',
  fontSize: 13,
} as React.CSSProperties
const tooltipItemStyle = { color: 'var(--mosnic-tooltip-text)' } as React.CSSProperties

export function TrendChart({ data }: { data: { date: string; count: number }[] }) {
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} />
          <XAxis dataKey="date" tick={{ fontSize: 12 }} stroke="#94a3b8" />
          <YAxis allowDecimals={false} tick={{ fontSize: 12 }} stroke="#94a3b8" />
          <Tooltip contentStyle={tooltipStyle} itemStyle={tooltipItemStyle} />
          <Area type="monotone" dataKey="count" name="Hosts discovered" stroke="#0d9488" fill="#0d9488" fillOpacity={0.25} strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

export function TopPortsChart({
  data,
  onSelect,
}: {
  data: { port: number; count: number }[]
  /** When given, bars are clickable and call this with the port number. */
  onSelect?: (port: number) => void
}) {
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 16, left: 8, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12 }} stroke="#94a3b8" />
          <YAxis type="category" dataKey="port" tick={{ fontSize: 12 }} stroke="#94a3b8" width={48} />
          <Tooltip contentStyle={tooltipStyle} itemStyle={tooltipItemStyle} formatter={(v) => [v, 'Hosts']} labelFormatter={(l) => `Port ${l}`} />
          <Bar dataKey="count" name="Hosts" fill="#0d9488" radius={[0, 4, 4, 0]} cursor={onSelect ? 'pointer' : undefined}>
            {onSelect
              ? data.map((d) => <Cell key={d.port} fill="#0d9488" onClick={() => onSelect(d.port)} />)
              : null}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

export function TopServicesChart({
  data,
  onSelect,
}: {
  data: { service: string; count: number }[]
  /** When given, bars are clickable and call this with the service name. */
  onSelect?: (service: string) => void
}) {
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 16, left: 8, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={{ fontSize: 12 }} stroke="#94a3b8" />
          <YAxis type="category" dataKey="service" tick={{ fontSize: 12 }} stroke="#94a3b8" width={110} />
          <Tooltip contentStyle={tooltipStyle} itemStyle={tooltipItemStyle} formatter={(v) => [v, 'Hosts']} labelFormatter={(l) => `Service ${l}`} />
          <Bar dataKey="count" name="Hosts" radius={[0, 4, 4, 0]} cursor={onSelect ? 'pointer' : undefined}>
            {data.map((d, i) => (
              <Cell
                key={d.service}
                fill={COLORS[i % COLORS.length]}
                onClick={onSelect ? () => onSelect(d.service) : undefined}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

export function OsPieChart({
  data,
  onSelect,
}: {
  data: { os: string; count: number }[]
  /** When given, slices are clickable and call this with the OS string. */
  onSelect?: (os: string) => void
}) {
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={data}
            dataKey="count"
            nameKey="os"
            cx="50%"
            cy="50%"
            outerRadius={95}
            label={({ name, percent }) => `${name} ${((percent || 0) * 100).toFixed(0)}%`}
            onClick={onSelect ? (_entry, index) => onSelect(data[index].os) : undefined}
            cursor={onSelect ? 'pointer' : undefined}
          >
            {data.map((_, i) => (
              <Cell key={i} fill={COLORS[i % COLORS.length]} />
            ))}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} itemStyle={tooltipItemStyle} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}

/** Findings by severity, coloured with the shared severity system
 *  (critical red, high orange, medium amber, low blue, info slate).
 *  Zero-count severities are omitted. Slices are clickable when
 *  onSelect is given, and navigate to the filtered findings list. */
export function SeverityDonut({
  summary,
  onSelect,
}: {
  summary: FindingsSummary
  onSelect?: (severity: string) => void
}) {
  const data = SEVERITY_ORDER.filter((s) => (summary[s] ?? 0) > 0).map((s) => ({
    name: s[0].toUpperCase() + s.slice(1),
    severity: s,
    value: summary[s] ?? 0,
  }))
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={data}
            dataKey="value"
            nameKey="name"
            cx="50%"
            cy="50%"
            innerRadius={55}
            outerRadius={95}
            label={({ name, value }) => `${name}: ${value}`}
            onClick={onSelect ? (_entry, index) => onSelect(data[index].severity) : undefined}
            cursor={onSelect ? 'pointer' : undefined}
          >
            {data.map((d) => (
              <Cell key={d.severity} fill={SEVERITY_HEX[d.severity]} />
            ))}
          </Pie>
          <Tooltip contentStyle={tooltipStyle} itemStyle={tooltipItemStyle} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}

export function OutcomeChart({ completed, failed, running }: { completed: number; failed: number; running: number }) {
  const data = [
    { name: 'Completed', value: completed },
    { name: 'Failed', value: failed },
    { name: 'Running', value: running },
  ]
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie data={data} dataKey="value" nameKey="name" cx="50%" cy="50%" innerRadius={55} outerRadius={95} label={({ name, value }) => `${name}: ${value}`}>
            <Cell fill="#22c55e" />
            <Cell fill="#ef4444" />
            <Cell fill="#f59e0b" />
          </Pie>
          <Tooltip contentStyle={tooltipStyle} itemStyle={tooltipItemStyle} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}

import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { FindingsSummary, ReportChart } from '../api/types'
import { SEVERITY_ORDER } from '../api/types'
import { SEVERITY_HEX } from './Findings'

const COLORS = ['#0d9488', '#0ea5e9', '#f59e0b', '#8b5cf6', '#ef4444', '#22c55e', '#ec4899', '#64748b']

/** Theme-aware tooltip: colours come from CSS variables defined in
 *  index.css (:root / .dark), so the tooltip follows the `dark` class
 *  instead of a hardcoded near-white background (which was unreadable
 *  in dark mode). `fontSize` is the tick size from the widget's text
 *  size (1.24.0): 11/12/13 for Small/Medium/Large, tooltip one notch
 *  up (12/13/14). Defaults are exactly today's values (12/13). */
function tooltipStyleFor(fontSize = 12) {
  return {
    backgroundColor: 'var(--mosnic-tooltip-bg)',
    borderRadius: 8,
    border: '1px solid var(--mosnic-tooltip-border)',
    color: 'var(--mosnic-tooltip-text)',
    fontSize: fontSize + 1,
  } as React.CSSProperties
}
const tooltipStyle = tooltipStyleFor()
const tooltipItemStyle = { color: 'var(--mosnic-tooltip-text)' } as React.CSSProperties

export function TrendChart({ data, fontSize = 12 }: { data: { date: string; count: number }[]; fontSize?: number }) {
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} />
          <XAxis dataKey="date" tick={{ fontSize }} stroke="#94a3b8" />
          <YAxis allowDecimals={false} tick={{ fontSize }} stroke="#94a3b8" />
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
          <Area type="monotone" dataKey="count" name="Hosts discovered" stroke="#0d9488" fill="#0d9488" fillOpacity={0.25} strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

export function TopPortsChart({
  data,
  onSelect,
  fontSize = 12,
}: {
  data: { port: number; count: number }[]
  /** When given, bars are clickable and call this with the port number. */
  onSelect?: (port: number) => void
  fontSize?: number
}) {
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 16, left: 8, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={{ fontSize }} stroke="#94a3b8" />
          <YAxis type="category" dataKey="port" tick={{ fontSize }} stroke="#94a3b8" width={48} />
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} formatter={(v) => [v, 'Hosts']} labelFormatter={(l) => `Port ${l}`} />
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
  fontSize = 12,
}: {
  data: { service: string; count: number }[]
  /** When given, bars are clickable and call this with the service name. */
  onSelect?: (service: string) => void
  fontSize?: number
}) {
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 16, left: 8, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} horizontal={false} />
          <XAxis type="number" allowDecimals={false} tick={{ fontSize }} stroke="#94a3b8" />
          <YAxis type="category" dataKey="service" tick={{ fontSize }} stroke="#94a3b8" width={110} />
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} formatter={(v) => [v, 'Hosts']} labelFormatter={(l) => `Service ${l}`} />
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
  fontSize = 12,
}: {
  data: { os: string; count: number }[]
  /** When given, slices are clickable and call this with the OS string. */
  onSelect?: (os: string) => void
  fontSize?: number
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
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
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
  fontSize = 12,
}: {
  summary: FindingsSummary
  onSelect?: (severity: string) => void
  fontSize?: number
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
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}

export function OutcomeChart({ completed, failed, running, fontSize = 12 }: { completed: number; failed: number; running: number; fontSize?: number }) {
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
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}

/* ---------- Report charts (1.17.16, report-charts-brief.md §5.4) ---------
 * The existing wrappers above cover six charts (severity donut,
 * posture trend, services, outcome, OS pie, ports). The rest need one
 * small generic bar wrapper, one line wrapper (TrendChart's series is
 * hardcoded "Hosts discovered", which a posture trend is not), and
 * one grouped/stacked bar wrapper — reused for every chart that fits.
 * Which wrapper each chart uses:
 *   chart_severity → SeverityDonut (summary rebuilt from labels)
 *   chart_posture → GenericLineChart
 *   chart_services → TopServicesChart
 *   chart_outcome → OutcomeChart
 *   chart_os → OsPieChart
 *   chart_ports → TopPortsChart
 *   chart_trend / chart_arp_changes / chart_runs → GenericGroupedBarChart
 *   chart_conflicts → GenericGroupedBarChart (stacked)
 *   every other bar chart → GenericBarChart */

export function GenericBarChart({
  data,
  colours,
  onSelect,
  fontSize = 12,
  name = 'Count',
  heightClass = 'h-72',
}: {
  data: { label: string; value: number }[]
  colours?: string[]
  /** When given, bars are clickable and call this with the label
   *  (1.30.20 chart picker: bar form keeps the pie's click-through). */
  onSelect?: (label: string) => void
  fontSize?: number
  name?: string
  heightClass?: string
}) {
  return (
    <div className={`${heightClass} w-full`}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} vertical={false} />
          <XAxis dataKey="label" tick={{ fontSize }} stroke="#94a3b8" interval={0} angle={data.length > 6 ? -25 : 0} textAnchor={data.length > 6 ? 'end' : 'middle'} height={data.length > 6 ? 56 : 30} />
          <YAxis allowDecimals={false} tick={{ fontSize }} stroke="#94a3b8" />
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
          <Bar dataKey="value" name={name} radius={[4, 4, 0, 0]} cursor={onSelect ? 'pointer' : undefined}>
            {data.map((d, i) => (
              <Cell
                key={d.label}
                fill={(colours && colours[i]) || COLORS[i % COLORS.length]}
                onClick={onSelect ? () => onSelect(d.label) : undefined}
              />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

/** Generic pie over {label, value} rows (1.30.20 chart picker).
 *  Zero rows have no slice to draw and are omitted; when nothing is
 *  positive the caller has already shown its empty state, so this
 *  renders a plain note instead of an empty circle. */
export function GenericPieChart({
  data,
  colours,
  onSelect,
  fontSize = 12,
  donut = false,
  heightClass = 'h-72',
}: {
  data: { label: string; value: number }[]
  colours?: string[]
  /** When given, slices are clickable and call this with the label. */
  onSelect?: (label: string) => void
  fontSize?: number
  donut?: boolean
  heightClass?: string
}) {
  const rows = data
    .map((d, i) => ({ ...d, colour: (colours && colours[i]) || COLORS[i % COLORS.length] }))
    .filter((d) => d.value > 0)
  if (rows.length === 0)
    return <p className="flex h-32 items-center justify-center text-sm text-slate-500 dark:text-slate-400">No data to chart yet.</p>
  return (
    <div className={`${heightClass} w-full`}>
      <ResponsiveContainer width="100%" height="100%">
        <PieChart>
          <Pie
            data={rows}
            dataKey="value"
            nameKey="label"
            cx="50%"
            cy="50%"
            innerRadius={donut ? 55 : 0}
            outerRadius={95}
            label={({ name, value }) => `${name}: ${value}`}
            onClick={onSelect ? (_entry, index) => onSelect(rows[index].label) : undefined}
            cursor={onSelect ? 'pointer' : undefined}
          >
            {rows.map((d) => (
              <Cell key={d.label} fill={d.colour} />
            ))}
          </Pie>
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  )
}

/** Generic trend (area over time) over {date, value} rows — the
 *  TrendChart look for series that are not hosts-discovered
 *  (1.30.20: posture, flow, syslog, traffic). */
export function GenericTrendChart({
  data,
  name,
  fontSize = 12,
  domain,
  heightClass = 'h-72',
}: {
  data: { date: string; value: number }[]
  name: string
  fontSize?: number
  domain?: [number | 'auto', number | 'auto']
  heightClass?: string
}) {
  return (
    <div className={`${heightClass} w-full`}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} />
          <XAxis dataKey="date" tick={{ fontSize }} stroke="#94a3b8" />
          <YAxis allowDecimals={false} domain={domain} tick={{ fontSize }} stroke="#94a3b8" />
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
          <Area type="monotone" dataKey="value" name={name} stroke="#0d9488" fill="#0d9488" fillOpacity={0.25} strokeWidth={2} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  )
}

export function GenericLineChart({
  data,
  name,
  fontSize = 12,
  domain = [0, 100],
  heightClass = 'h-72',
}: {
  data: { date: string; value: number }[]
  name: string
  fontSize?: number
  /** Y-axis domain. The default [0, 100] is the posture-score scale
   *  report charts have always used; count/byte series pass
   *  ['auto', 'auto'] (1.30.20) instead of being clipped at 100. */
  domain?: [number | 'auto', number | 'auto']
  heightClass?: string
}) {
  return (
    <div className={`${heightClass} w-full`}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} />
          <XAxis dataKey="date" tick={{ fontSize }} stroke="#94a3b8" />
          <YAxis domain={domain} tick={{ fontSize }} stroke="#94a3b8" />
          <Tooltip contentStyle={tooltipStyleFor(fontSize)} itemStyle={tooltipItemStyle} />
          <Line type="monotone" dataKey="value" name={name} stroke="#2563eb" strokeWidth={2} dot={{ r: 3 }} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  )
}

export function GenericGroupedBarChart({
  labels,
  series,
  colours,
  stacked,
}: {
  labels: string[]
  series: { name: string; values: number[] }[]
  colours?: string[]
  /** Stacked bars (conflicts: pending + resolved in one bar). */
  stacked?: boolean
}) {
  const data = labels.map((label, i) => {
    const row: Record<string, string | number> = { label }
    for (const s of series) row[s.name] = s.values[i] ?? 0
    return row
  })
  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 0 }}>
          <CartesianGrid strokeDasharray="3 3" stroke="#94a3b8" opacity={0.3} vertical={false} />
          <XAxis dataKey="label" tick={{ fontSize: 12 }} stroke="#94a3b8" interval={0} angle={labels.length > 6 ? -25 : 0} textAnchor={labels.length > 6 ? 'end' : 'middle'} height={labels.length > 6 ? 56 : 30} />
          <YAxis allowDecimals={false} tick={{ fontSize: 12 }} stroke="#94a3b8" />
          <Tooltip contentStyle={tooltipStyle} itemStyle={tooltipItemStyle} />
          <Legend />
          {series.map((s, i) => (
            <Bar
              key={s.name}
              dataKey={s.name}
              fill={(colours && colours[i]) || COLORS[i % COLORS.length]}
              radius={stacked || i === series.length - 1 ? [4, 4, 0, 0] : [0, 0, 0, 0]}
              stackId={stacked ? 'total' : undefined}
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  )
}

/** One report chart (GET /reports/{id}/charts): title, the chart
 *  itself, and the scope caption — or the §7 sentence when there is
 *  nothing to draw, never an empty axis. */
export function ReportChartView({ chart }: { chart: ReportChart }) {
  const values = chart.values ?? []
  const pairs = chart.labels.map((label, i) => ({ label, value: values[i] ?? 0 }))
  let body: React.ReactNode
  if (chart.empty) {
    body = <p className="flex h-72 items-center justify-center px-4 text-center text-sm text-slate-500 dark:text-slate-400">{chart.empty}</p>
  } else if (chart.key === 'chart_severity') {
    const summary = { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 } as FindingsSummary
    chart.labels.forEach((label, i) => {
      const k = label.toLowerCase() as keyof FindingsSummary
      if (k in summary) (summary[k] as number) = values[i] ?? 0
    })
    summary.total = values.reduce((a, b) => a + b, 0)
    body = <SeverityDonut summary={summary} />
  } else if (chart.key === 'chart_posture') {
    const series = (chart.series ?? [])[0]
    body = (
      <GenericLineChart
        name="Posture score"
        data={chart.labels.map((date, i) => ({ date, value: series?.values[i] ?? 0 }))}
      />
    )
  } else if (chart.key === 'chart_services') {
    body = <TopServicesChart data={pairs.map((p) => ({ service: p.label, count: p.value }))} />
  } else if (chart.key === 'chart_outcome') {
    const byName = Object.fromEntries(pairs.map((p) => [p.label, p.value]))
    body = <OutcomeChart completed={byName.Completed ?? 0} failed={byName.Failed ?? 0} running={byName.Running ?? 0} />
  } else if (chart.key === 'chart_os') {
    body = <OsPieChart data={pairs.map((p) => ({ os: p.label, count: p.value }))} />
  } else if (chart.key === 'chart_ports') {
    body = <TopPortsChart data={pairs.map((p) => ({ port: parseInt(p.label, 10) || 0, count: p.value }))} />
  } else if (chart.key === 'chart_trend' || chart.key === 'chart_arp_changes' || chart.key === 'chart_runs') {
    body = <GenericGroupedBarChart labels={chart.labels} series={chart.series ?? []} colours={chart.colours} />
  } else if (chart.key === 'chart_conflicts') {
    body = <GenericGroupedBarChart labels={chart.labels} series={chart.series ?? []} colours={chart.colours} stacked />
  } else {
    body = <GenericBarChart data={pairs} colours={chart.colours} />
  }
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-700 dark:bg-slate-900">
      <h3 className="text-sm font-semibold">{chart.title}</h3>
      <div className="mt-2">{body}</div>
      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{chart.caption}</p>
    </div>
  )
}

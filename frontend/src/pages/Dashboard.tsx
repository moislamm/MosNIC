import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, asArray, getErrorMessage } from '../api/client'
import type { DashboardStats, Device, DeviceHistoryEvent, Finding, FindingsSummary, NetworkPosture, Scan, ServiceRow } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton, formatDateTime, statusColor } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { usePermissions } from '../context/AuthContext'
import { OutcomeChart, OsPieChart, SeverityDonut, TopPortsChart, TopServicesChart, TrendChart } from '../components/Charts'
import { FindingsBySourceCards, FindingsSummaryCards, SEVERITY_HEX, SeverityBadge, sourceLabel, summaryBySource, worstSeverity } from '../components/Findings'
import { PostureHistoryChart, SCORE_COLORS, SCORE_LABELS, ScoreExplainer } from '../components/Posture'

const DAY_MS = 24 * 60 * 60 * 1000

/** Hosts discovered per day, counted from devices' first_seen dates.
 *  (The backend's discovery_trend counts scans/day, not hosts, so it
 *  must not be labelled "hosts discovered".) */
function hostsDiscoveredTrend(devices: Device[]): { date: string; count: number }[] {
  const days: { date: string; count: number }[] = []
  const byDate = new Map<string, number>()
  for (const d of devices) {
    if (!d.first_seen) continue
    const day = d.first_seen.slice(0, 10)
    byDate.set(day, (byDate.get(day) ?? 0) + 1)
  }
  const today = new Date()
  for (let i = 6; i >= 0; i--) {
    const day = new Date(today)
    day.setDate(today.getDate() - i)
    const iso = day.toISOString().slice(0, 10)
    days.push({ date: iso, count: byDate.get(iso) ?? 0 })
  }
  return days
}

function scanTargets(s: Scan): string {
  if (Array.isArray(s.targets)) return s.targets.join(', ')
  return s.targets
}

/** Count items whose date falls in [startMs, endMs). Dates are real
 *  first_seen / created_at values from the API — never invented. */
function countInWindow<T>(items: T[], getDate: (x: T) => string | undefined | null, startMs: number, endMs: number): number {
  let n = 0
  for (const x of items) {
    const raw = getDate(x)
    if (!raw) continue
    const t = new Date(raw).getTime()
    if (!Number.isNaN(t) && t >= startMs && t < endMs) n++
  }
  return n
}

const ICON_PATHS: Record<string, string> = {
  devices: 'M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2',
  active: 'M9 12l2 2 4-4M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  ports: 'M8 9l3 3-3 3M13 15h3M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  services: 'M4 7h16M4 12h16M4 17h10',
  scans: 'M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 15h.01',
  alert: 'M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0zM12 9v4M12 17h.01',
}

function KpiIcon({ name, color }: { name: string; color: string }) {
  return (
    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg" style={{ backgroundColor: `${color}1f`, color }}>
      <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d={ICON_PATHS[name] || ICON_PATHS.devices} />
      </svg>
    </span>
  )
}

interface KpiProps {
  to: string
  label: string
  value: number | string
  sub?: string
  /** Real change vs the previous 24h, e.g. "+3 vs prev 24h". */
  delta?: { text: string; tone: 'good' | 'bad' | 'neutral' }
  accent: string
  icon: string
}

function KpiCard({ to, label, value, sub, delta, accent, icon }: KpiProps) {
  const toneCls =
    delta?.tone === 'good'
      ? 'text-emerald-600 dark:text-emerald-400'
      : delta?.tone === 'bad'
        ? 'text-red-600 dark:text-red-400'
        : 'text-slate-500 dark:text-slate-400'
  return (
    <Link to={to} className="block rounded-xl focus:outline-none focus:ring-2 focus:ring-teal-500" aria-label={`${label}: ${value}`}>
      <Card className="group h-full overflow-hidden p-5 transition-shadow hover:shadow-md hover:ring-1 hover:ring-teal-500/50">
        <div className="h-1 -mx-5 -mt-5 mb-4" style={{ backgroundColor: accent }} aria-hidden="true" />
        <div className="flex items-start justify-between gap-2">
          <p className="text-sm font-medium text-slate-500 dark:text-slate-400">{label}</p>
          <KpiIcon name={icon} color={accent} />
        </div>
        <p className="mt-1 text-3xl font-bold tabular-nums">{value}</p>
        {sub && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{sub}</p>}
        {delta && <p className={`mt-0.5 text-xs font-medium tabular-nums ${toneCls}`}>{delta.text}</p>}
        <p className="mt-2 text-xs font-medium text-teal-600 opacity-0 transition-opacity group-hover:opacity-100 dark:text-teal-400">
          View →
        </p>
      </Card>
    </Link>
  )
}

interface FeedItem {
  key: string
  kind: 'scan' | 'history' | 'finding'
  time: string
  title: string
  sub: string
  to: string
  dot: string
  badge: ReactNode
}

function historyBadgeColor(eventType: string): 'green' | 'red' | 'blue' | 'slate' {
  const t = (eventType || '').toLowerCase()
  if (t.includes('open') || t.includes('discover') || t.includes('new')) return 'green'
  if (t.includes('clos')) return 'red'
  if (t.includes('change') || t.includes('update')) return 'blue'
  return 'slate'
}

export default function Dashboard() {
  const navigate = useNavigate()
  const { hasPermission } = usePermissions()
  // "New Scan" is only offered to roles that can start scans.
  const canCreateScan = hasPermission('scans.create')
  const newScanAction = canCreateScan ? (
    <Link to="/scans/new">
      <Button>New Scan</Button>
    </Link>
  ) : undefined
  const [stats, setStats] = useState<DashboardStats | null>(null)
  const [devices, setDevices] = useState<Device[]>([])
  const [findingsSummary, setFindingsSummary] = useState<FindingsSummary | null>(null)
  const [services, setServices] = useState<ServiceRow[]>([])
  const [scans, setScans] = useState<Scan[]>([])
  const [topFindings, setTopFindings] = useState<Finding[]>([])
  const [posture, setPosture] = useState<NetworkPosture | null>(null)
  // Rogue device alerts (Alembic 0011, WS-A): untrusted ("unknown")
  // devices. Total from X-Total-Count on /devices?trusted=false; falls
  // back to counting the loaded device list when the header is absent.
  const [unknownCount, setUnknownCount] = useState<number | null>(null)
  const [historyFeed, setHistoryFeed] = useState<{ event: DeviceHistoryEvent; device: Device }[]>([])
  const [feedLoading, setFeedLoading] = useState(true)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    Promise.all([
      api.get<DashboardStats>('/dashboard/stats'),
      // Devices for the honest hosts-discovered trend (first_seen per day).
      api.get('/devices?skip=0&limit=500').catch(() => [] as Device[]),
      // Vulnerability totals; a failure here hides only this section,
      // never the whole dashboard.
      api.get<FindingsSummary>('/findings/summary').catch(() => null),
      api.get('/services').catch(() => [] as ServiceRow[]),
      // Full scan list (up to 500) so the 24h scan counts are real.
      api.get('/scans?skip=0&limit=500').catch(() => [] as Scan[]),
      // Latest critical + high findings for the activity feed.
      Promise.all([
        api.get('/findings?severity=critical&limit=5').catch(() => [] as Finding[]),
        api.get('/findings?severity=high&limit=5').catch(() => [] as Finding[]),
      ]).then(([c, h]) =>
        [...asArray<Finding>(c), ...asArray<Finding>(h)].sort(
          (a, b) => new Date(b.matched_at || b.created_at || 0).getTime() - new Date(a.matched_at || a.created_at || 0).getTime(),
        ),
      ),
      // Network posture score; a failure here hides only this card,
      // never the whole dashboard.
      api.get<NetworkPosture>('/posture').catch(() => null),
      // Unknown (untrusted) devices — X-Total-Count is the real total.
      api.getPage<Device>('/devices?trusted=false&limit=1').catch(() => null),
    ])
      .then(([s, d, f, svc, sc, tf, p, unk]) => {
        setStats(s)
        setDevices(asArray<Device>(d))
        setUnknownCount(unk?.total ?? asArray<Device>(d).filter((x) => x.trusted === false).length)
        setFindingsSummary(f)
        setServices(asArray<ServiceRow>(svc))
        setScans(asArray<Scan>(sc))
        setTopFindings(tf.slice(0, 5))
        setPosture(p)
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])

  // Port-change history for the activity feed: the 5 most recently seen
  // devices, 5 events each (bounded), merged newest-first.
  useEffect(() => {
    if (loading || devices.length === 0) {
      if (!loading) setFeedLoading(false)
      return
    }
    let cancelled = false
    const latestFive = [...devices]
      .sort((a, b) => new Date(b.last_seen || 0).getTime() - new Date(a.last_seen || 0).getTime())
      .slice(0, 5)
    Promise.all(
      latestFive.map((d) =>
        api
          .get(`/devices/${d.id}/history?limit=5`)
          .then((h) => asArray<DeviceHistoryEvent>(h).map((event) => ({ event, device: d })))
          .catch(() => [] as { event: DeviceHistoryEvent; device: Device }[]),
      ),
    )
      .then((chunks) => {
        if (cancelled) return
        const merged = chunks
          .flat()
          .sort((a, b) => new Date(b.event.created_at || 0).getTime() - new Date(a.event.created_at || 0).getTime())
          .slice(0, 6)
        setHistoryFeed(merged)
        setFeedLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [loading, devices])

  // Honest trend: hosts first seen per day. Only fall back to the
  // backend trend if no device carries a first_seen date at all.
  const trend = useMemo(() => hostsDiscoveredTrend(devices), [devices])
  const hasFirstSeen = devices.some((d) => d.first_seen)

  // ---- Real 24h vs previous-24h numbers (from first_seen / created_at) ----
  const now = Date.now()
  const devices24h = useMemo(() => countInWindow(devices, (d) => d.first_seen, now - DAY_MS, now), [devices, now])
  const devicesPrev24h = useMemo(() => countInWindow(devices, (d) => d.first_seen, now - 2 * DAY_MS, now - DAY_MS), [devices, now])
  const scans24h = useMemo(() => countInWindow(scans, (s) => s.created_at, now - DAY_MS, now), [scans, now])
  const scansPrev24h = useMemo(() => countInWindow(scans, (s) => s.created_at, now - 2 * DAY_MS, now - DAY_MS), [scans, now])
  const failed24h = useMemo(
    () => scans.filter((s) => (s.status || '').toLowerCase() === 'failed' && s.created_at && new Date(s.created_at).getTime() >= now - DAY_MS).length,
    [scans, now],
  )

  function delta24h(current: number, previous: number, invertGoodBad = false): { text: string; tone: 'good' | 'bad' | 'neutral' } {
    const diff = current - previous
    const signed = diff > 0 ? `+${diff}` : `${diff}`
    const text = `${signed} vs prev 24h`
    if (diff === 0) return { text: 'No change vs prev 24h', tone: 'neutral' }
    const good = invertGoodBad ? diff < 0 : diff > 0
    return { text, tone: good ? 'good' : 'bad' }
  }

  const topService = services.length ? [...services].sort((a, b) => b.count - a.count)[0] : null
  const totalScans = stats ? stats.completed_scans + stats.failed_scans + stats.running_scans : 0
  const worst = worstSeverity(findingsSummary)
  const vulnAccent = worst ? SEVERITY_HEX[worst] : '#0d9488'
  /** Per-source pen-test counts, when the summary endpoint returns
   *  them; otherwise the dashboard shows total + severity only. */
  const findingsBySource = summaryBySource(findingsSummary)

  const feed: FeedItem[] = useMemo(() => {
    const items: FeedItem[] = []
    for (const s of asArray<Scan>(stats?.recent_scans).slice(0, 5)) {
      items.push({
        key: `scan-${s.id}`,
        kind: 'scan',
        time: s.created_at || '',
        title: scanTargets(s),
        sub: `Scan · ${s.scan_type || 'scan'}${s.hosts_discovered !== undefined ? ` · ${s.hosts_discovered} host${s.hosts_discovered === 1 ? '' : 's'}` : ''}${s.ports_found !== undefined ? ` · ${s.ports_found} port${s.ports_found === 1 ? '' : 's'}` : ''}`,
        to: `/scans/${s.id}`,
        dot: '#0d9488',
        badge: <Badge color={statusColor(s.status)}>{s.status}</Badge>,
      })
    }
    for (const { event, device } of historyFeed) {
      items.push({
        key: `hist-${event.id ?? `${device.id}-${event.created_at}`}`,
        kind: 'history',
        time: event.created_at || '',
        title: event.description || event.event_type,
        sub: `${device.hostname || device.ip} · ${event.event_type}${event.port ? ` · port ${event.port}${event.protocol ? `/${event.protocol}` : ''}` : ''}`,
        to: `/devices/${device.id}`,
        dot: '#0284c7',
        badge: <Badge color={historyBadgeColor(event.event_type)}>{event.event_type}</Badge>,
      })
    }
    for (const f of topFindings) {
      items.push({
        key: `finding-${f.id}`,
        kind: 'finding',
        time: f.matched_at || f.created_at || '',
        title: f.name,
        sub: `${f.host || '—'}${f.port ? `:${f.port}` : ''} · ${f.template_id} · ${sourceLabel(f.source || 'nuclei')}`,
        to: `/vulnerabilities?search=${encodeURIComponent(f.template_id)}`,
        dot: SEVERITY_HEX[(f.severity || '').toLowerCase()] || '#64748b',
        badge: <SeverityBadge severity={f.severity} />,
      })
    }
    return items
      .sort((a, b) => new Date(b.time || 0).getTime() - new Date(a.time || 0).getTime())
      .slice(0, 10)
  }, [stats, historyFeed, topFindings])

  if (loading) {
    return (
      <div>
        <PageHeader title="Dashboard" sub="Network overview" />
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-7">
          {Array.from({ length: 7 }).map((_, i) => (
            <Skeleton key={i} className="h-28" />
          ))}
        </div>
        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-80" />
          ))}
        </div>
        <Skeleton className="mt-4 h-64" />
      </div>
    )
  }
  if (error || !stats) return <ErrorBox message={error || 'Could not load dashboard'} onRetry={() => window.location.reload()} />

  const latest = asArray<Device>(stats.latest_devices)
  const topServices = [...services].sort((a, b) => b.count - a.count).slice(0, 10)

  return (
    <div>
      <PageHeader
        title="Dashboard"
        sub="Live view of your network inventory and scanning activity"
        actions={newScanAction}
      />
      <div className="mt-4 grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-7">
        <KpiCard
          to="/inventory"
          label="Total Devices"
          value={stats.total_devices}
          sub={`${stats.active_hosts} active (${stats.total_devices ? Math.round((stats.active_hosts / stats.total_devices) * 100) : 0}% of inventory)`}
          delta={delta24h(devices24h, devicesPrev24h)}
          accent="#0d9488"
          icon="devices"
        />
        <KpiCard
          to="/inventory?status=active"
          label="Active Hosts"
          value={stats.active_hosts}
          sub={`${devices24h} first seen in last 24h`}
          accent="#16a34a"
          icon="active"
        />
        <KpiCard
          to="/ports"
          label="Open Ports"
          value={stats.total_open_ports}
          sub={stats.active_hosts ? `Avg ${(stats.total_open_ports / stats.active_hosts).toFixed(1)} per active host` : 'No active hosts yet'}
          accent="#0284c7"
          icon="ports"
        />
        <KpiCard
          to="/services"
          label="Services"
          value={stats.total_services}
          sub={topService ? `Top: ${topService.service} on ${topService.count} host${topService.count === 1 ? '' : 's'}` : 'No services discovered yet'}
          accent="#7c3aed"
          icon="services"
        />
        <KpiCard
          to="/history"
          label="Scans"
          value={totalScans}
          sub={`${scans24h} in last 24h · ${failed24h} failed`}
          delta={delta24h(scans24h, scansPrev24h)}
          accent="#d97706"
          icon="scans"
        />
        <KpiCard
          to="/vulnerabilities"
          label="Vulnerabilities"
          value={findingsSummary ? findingsSummary.total : '—'}
          sub={
            findingsSummary
              ? findingsSummary.total > 0
                ? `${findingsSummary.critical} critical · ${findingsSummary.high} high${
                    findingsBySource ? ` · ZAP ${findingsBySource.zap ?? 0} · Metasploit ${findingsBySource.metasploit ?? 0}` : ''
                  }`
                : 'No findings recorded'
              : 'Totals unavailable'
          }
          delta={
            findingsSummary && findingsSummary.total > 0
              ? { text: worst ? `Worst: ${worst}` : '', tone: worst === 'critical' || worst === 'high' ? 'bad' : 'neutral' }
              : undefined
          }
          accent={vulnAccent}
          icon="shield"
        />
        <KpiCard
          to="/inventory?trusted=false"
          label="Unknown Devices"
          value={unknownCount ?? '—'}
          sub={
            unknownCount === null
              ? 'Untrusted devices not yet reviewed'
              : unknownCount === 0
                ? 'Every known device is trusted'
                : 'Not yet marked trusted — review them'
          }
          delta={
            unknownCount !== null && unknownCount > 0
              ? { text: 'Needs review', tone: 'bad' }
              : undefined
          }
          accent="#ea580c"
          icon="alert"
        />
      </div>

      {posture && (
        <Card className="mt-4 p-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="text-sm font-medium text-slate-500 dark:text-slate-400">Security posture — network score</p>
              <p className="mt-1 flex items-baseline gap-2">
                <span className="text-4xl font-bold tabular-nums" style={{ color: SCORE_COLORS[posture.band] }}>
                  {posture.score}
                </span>
                <span className="text-lg text-slate-500">/ 100 · {SCORE_LABELS[posture.band]}</span>
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Mean of {posture.device_count} device score{posture.device_count === 1 ? '' : 's'}
                {posture.devices.length > 0 && posture.devices[0].score < 100
                  ? ` · lowest: ${posture.devices[0].ip} (${posture.devices[0].score})`
                  : ' · no issues found yet'}
              </p>
              <div className="mt-2">
                <ScoreExplainer />
              </div>
            </div>
            <div className="w-full max-w-md">
              <p className="mb-1 text-xs font-medium text-slate-500 dark:text-slate-400">Score history (recorded when scans complete)</p>
              <PostureHistoryChart history={posture.history} />
            </div>
          </div>
          <Link to="/topology" className="mt-2 inline-block text-sm font-medium text-teal-600 hover:underline dark:text-teal-400">
            View topology map →
          </Link>
        </Card>
      )}

      {findingsSummary && (
        <Card className="mt-4">
          <CardHeader
            title="Vulnerabilities"
            sub="Findings by severity — click a count to open the filtered list"
            actions={
              <Link to="/vulnerabilities" className="text-sm font-medium text-teal-600 hover:underline">
                View all findings
              </Link>
            }
          />
          <div className="space-y-3 p-5">
            {findingsSummary.total > 0 ? (
              <>
                <FindingsSummaryCards summary={findingsSummary} />
                <FindingsBySourceCards summary={findingsSummary} />
              </>
            ) : (
              <EmptyState
                title="No vulnerabilities found yet"
                sub="No findings have been recorded. Run a scan with “Include vulnerability scan (Nuclei)” enabled, or add the ZAP website check or Metasploit exploit checks."
                action={newScanAction}
              />
            )}
          </div>
        </Card>
      )}

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader title="Hosts discovered" sub="New devices first seen per day (last 7 days)" />
          <div className="p-4">
            {hasFirstSeen ? (
              <TrendChart data={trend} />
            ) : (
              <EmptyState title="No discovery data yet" sub="Run a scan to populate the trend." />
            )}
          </div>
        </Card>
        <Card>
          <CardHeader title="Top open ports" sub="Most frequently seen open ports — click a bar to filter Port Explorer" />
          <div className="p-4">
            {stats.top_ports.length ? (
              <TopPortsChart data={stats.top_ports.slice(0, 10)} onSelect={(port) => navigate(`/ports?port=${port}`)} />
            ) : (
              <EmptyState title="No open ports recorded" sub="Run a scan to discover open ports." />
            )}
          </div>
        </Card>
        <Card>
          <CardHeader title="OS distribution" sub="Detected operating systems — click a slice to filter Inventory" />
          <div className="p-4">
            {stats.os_distribution.length ? (
              <OsPieChart data={stats.os_distribution} onSelect={(os) => navigate(`/inventory?os=${encodeURIComponent(os)}`)} />
            ) : (
              <EmptyState title="No OS data yet" sub="Enable OS detection in a scan profile." />
            )}
          </div>
        </Card>
        <Card>
          <CardHeader title="Scan outcomes" sub="Completed vs failed vs running" />
          <div className="p-4">
            {stats.completed_scans + stats.failed_scans + stats.running_scans > 0 ? (
              <OutcomeChart completed={stats.completed_scans} failed={stats.failed_scans} running={stats.running_scans} />
            ) : (
              <EmptyState title="No scans yet" sub="Start your first scan to see outcomes here." />
            )}
          </div>
        </Card>
        <Card>
          <CardHeader title="Findings by severity" sub="All findings — Nuclei, ZAP and Metasploit. Click a slice to open that severity" />
          <div className="p-4">
            {findingsSummary && findingsSummary.total > 0 ? (
              <SeverityDonut summary={findingsSummary} onSelect={(sev) => navigate(`/vulnerabilities?severity=${sev}`)} />
            ) : (
              <EmptyState
                title="No vulnerabilities found yet"
                sub="No findings have been recorded. Run a scan with “Include vulnerability scan (Nuclei)” enabled, or add the ZAP website check or Metasploit exploit checks."
                action={newScanAction}
              />
            )}
          </div>
        </Card>
        <Card>
          <CardHeader title="Top services" sub="Services by host count — click a bar to open Service Discovery filtered to it" />
          <div className="p-4">
            {topServices.length ? (
              <TopServicesChart data={topServices} onSelect={(service) => navigate(`/services?service=${encodeURIComponent(service)}`)} />
            ) : (
              <EmptyState title="No services discovered yet" sub="Run a scan with service detection enabled." />
            )}
          </div>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Recent activity"
            sub="Latest scans, port changes and critical/high findings"
            actions={<Link to="/history" className="text-sm font-medium text-teal-600 hover:underline">View all scans</Link>}
          />
          {feedLoading ? (
            <div className="space-y-3 p-5">
              {Array.from({ length: 5 }).map((_, i) => (
                <Skeleton key={i} className="h-10" />
              ))}
            </div>
          ) : feed.length ? (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {feed.map((item) => (
                <li key={item.key} className="flex items-start gap-3 px-5 py-3 text-sm">
                  <span className="mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full" style={{ backgroundColor: item.dot }} aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <Link to={item.to} className="block truncate font-medium hover:text-teal-600">
                      {item.title}
                    </Link>
                    <p className="truncate text-xs text-slate-500 dark:text-slate-400">{item.sub}</p>
                  </div>
                  <span className="flex shrink-0 flex-col items-end gap-1">
                    {item.badge}
                    <span className="text-xs text-slate-500">{formatDateTime(item.time)}</span>
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState
              title="No recent activity yet"
              sub="Scans, port changes and new findings will appear here once activity is recorded."
              action={newScanAction}
            />
          )}
        </Card>
        <Card>
          <CardHeader title="Latest devices" actions={<Link to="/inventory" className="text-sm font-medium text-teal-600 hover:underline">View inventory</Link>} />
          {latest.length ? (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {latest.slice(0, 5).map((d) => (
                <li key={String(d.id)} className="flex items-center justify-between gap-3 px-5 py-3 text-sm">
                  <Link to={`/devices/${d.id}`} className="min-w-0 truncate font-medium hover:text-teal-600">
                    {d.hostname || d.ip}
                    <span className="ml-2 text-xs text-slate-500">{d.ip}</span>
                  </Link>
                  <span className="flex shrink-0 items-center gap-2">
                    <span className="text-xs text-slate-500">{d.os_name || 'Unknown OS'}</span>
                    <Badge color={statusColor(d.status)}>{d.status}</Badge>
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState title="No devices discovered yet" sub="Run a scan to populate the inventory." />
          )}
        </Card>
      </div>
    </div>
  )
}

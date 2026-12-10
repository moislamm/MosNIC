import { useCallback, useEffect, useState } from 'react'
import { api, getDockerStats, getErrorMessage } from '../api/client'
import type { DockerContainer, DockerStatsResponse, HealthStatus, ServiceHealthValue } from '../api/types'
import { Badge, Button, Card, CardHeader, EmptyState, ErrorBox, Skeleton, formatDuration, statusColor } from '../components/ui'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'
import { usePoll } from '../components/usePoll'

/** Normalise any service health value to a display label.
 *  Backend may return strings ('up'/'down') or objects ({ok: true},
 *  {status: 'ok'}, {healthy: true}, {connected: true}). */
function serviceState(v: ServiceHealthValue): string {
  if (typeof v === 'string') {
    const s = v.toLowerCase()
    if (['up', 'ok', 'healthy', 'connected', 'running'].includes(s)) return 'healthy'
    if (['down', 'offline', 'unhealthy', 'error', 'failed'].includes(s)) return 'unhealthy'
    return v
  }
  if (v && typeof v === 'object') {
    if (typeof v.ok === 'boolean') return v.ok ? 'healthy' : 'unhealthy'
    if (typeof v.healthy === 'boolean') return v.healthy ? 'healthy' : 'unhealthy'
    if (typeof v.connected === 'boolean') return v.connected ? 'healthy' : 'unhealthy'
    if (typeof v.status === 'string') return serviceState(v.status)
  }
  return 'unknown'
}

function formatBytes(bytes?: number | null): string | null {
  if (bytes === undefined || bytes === null) return null
  const gb = bytes / 1024 ** 3
  return gb >= 10 ? `${gb.toFixed(0)} GB` : `${gb.toFixed(1)} GB`
}

function formatMiB(bytes?: number | null): string {
  if (bytes === undefined || bytes === null) return '—'
  const mib = bytes / 1024 ** 2
  return mib >= 1024 ? `${(mib / 1024).toFixed(2)} GiB` : `${mib.toFixed(0)} MiB`
}

function percentValue(v: number | { percent?: number | null; usage?: number | null; used_percent?: number | null } | null | undefined): number | null {
  if (v === undefined || v === null) return null
  if (typeof v === 'number') return v
  return v.percent ?? v.usage ?? v.used_percent ?? null
}

/** Container state -> badge colour. Docker states: created, running,
 *  paused, restarting, removing, exited, dead. */
function containerColor(state?: string | null): 'green' | 'red' | 'amber' | 'slate' | 'blue' {
  const s = (state || '').toLowerCase()
  if (s === 'running') return 'green'
  if (s === 'exited' || s === 'dead') return 'red'
  if (s === 'restarting' || s === 'paused') return 'amber'
  if (s === 'created') return 'slate'
  return 'blue'
}

export default function SystemHealth() {
  const [health, setHealth] = useState<HealthStatus | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  // Docker containers (GET /system/docker, MosNIC stack only). A
  // missing socket is an honest empty state, never a page error.
  const [docker, setDocker] = useState<DockerStatsResponse | null>(null)
  const [dockerError, setDockerError] = useState('')

  const load = useCallback(() => {
    setLoading(true)
    return api
      .get<HealthStatus>('/system/health')
      .then(setHealth)
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
  }, [])

  const loadDocker = useCallback(() => {
    return getDockerStats()
      .then((d) => {
        setDocker(d)
        setDockerError('')
      })
      .catch((e) => setDockerError(getErrorMessage(e)))
  }, [])

  useEffect(() => {
    void load()
    void loadDocker()
  }, [load, loadDocker])
  usePoll(() => Promise.all([load(), loadDocker()]), 15000)

  if (loading) {
    return (
      <div>
        <PageHeader title="System Health" sub="Service status and statistics"
          actions={<HelpGuideLink guideId="system-health" />}
        />
        <Skeleton className="h-64" />
      </div>
    )
  }
  if (error || !health) return <ErrorBox message={error || 'Could not load health status'} onRetry={load} />

  const services: Record<string, string> = {}
  if (health.services) {
    for (const [k, v] of Object.entries(health.services)) services[k] = serviceState(v)
  }
  if (health.database !== undefined) services.database = serviceState(health.database)
  if (health.redis !== undefined) services.redis = serviceState(health.redis)
  if (health.celery !== undefined) services.celery = serviceState(health.celery)

  const healthyCount = Object.values(services).filter((s) => s === 'healthy').length
  const hasUptime = health.uptime_seconds !== undefined && health.uptime_seconds !== null
  const disk = health.disk
  const diskFree = disk ? formatBytes(disk.free_bytes ?? (disk.free_gb !== undefined ? disk.free_gb * 1024 ** 3 : undefined)) : null
  const diskTotal = disk ? formatBytes(disk.total_bytes ?? (disk.total_gb !== undefined ? disk.total_gb * 1024 ** 3 : undefined)) : null
  const diskFreePercent = disk?.free_percent ?? (disk?.used_percent !== undefined ? 100 - disk.used_percent : undefined)
  const cpu = percentValue(health.cpu_percent ?? health.cpu)
  const memory = percentValue(health.memory_percent ?? health.memory)
  const containers: DockerContainer[] = docker?.containers || []
  const runningContainers = containers.filter((c) => (c.state || '').toLowerCase() === 'running').length

  return (
    <div>
      <PageHeader
        title="System Health"
        sub="Live status of MosNIC services — refreshes every 15 seconds"
        actions={<><HelpGuideLink guideId="system-health" />{<Button variant="secondary" onClick={() => { load(); loadDocker() }}>Refresh now</Button>}</>}
      />
      <div className="grid gap-4 md:grid-cols-3">
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Overall status</p>
          <p className="mt-2"><Badge color={statusColor(health.status)}>{health.status}</Badge></p>
          {health.version && <p className="mt-2 text-xs text-slate-500">Version {health.version}</p>}
        </Card>
        {/* Uptime is only shown when the backend actually returns
            uptime_seconds — no placeholder row otherwise. */}
        {hasUptime && (
          <Card className="p-5">
            <p className="text-sm text-slate-500 dark:text-slate-400">Uptime</p>
            <p className="mt-1 text-2xl font-bold tabular-nums">{formatDuration(health.uptime_seconds)}</p>
          </Card>
        )}
        <Card className="p-5">
          <p className="text-sm text-slate-500 dark:text-slate-400">Services monitored</p>
          <p className="mt-1 text-2xl font-bold tabular-nums">{Object.keys(services).length}</p>
          <p className="mt-2 text-xs text-slate-500">{healthyCount} healthy</p>
        </Card>
        {disk && (diskFree || diskTotal) && (
          <Card className="p-5">
            <p className="text-sm text-slate-500 dark:text-slate-400">Disk</p>
            <p className="mt-1 text-2xl font-bold tabular-nums">
              {diskFree ?? '—'} free{diskTotal ? ` of ${diskTotal}` : ''}
            </p>
            {diskFreePercent !== undefined && (
              <p className="mt-2 text-xs text-slate-500">{diskFreePercent}% free</p>
            )}
          </Card>
        )}
        {cpu !== null && (
          <Card className="p-5">
            <p className="text-sm text-slate-500 dark:text-slate-400">CPU usage</p>
            <p className="mt-1 text-2xl font-bold tabular-nums">{cpu.toFixed(1)}%</p>
          </Card>
        )}
        {memory !== null && (
          <Card className="p-5">
            <p className="text-sm text-slate-500 dark:text-slate-400">Memory usage</p>
            <p className="mt-1 text-2xl font-bold tabular-nums">{memory.toFixed(1)}%</p>
          </Card>
        )}
      </div>
      <Card className="mt-4">
        <CardHeader title="Services" sub="Backend components" />
        {Object.keys(services).length ? (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {Object.entries(services).map(([name, state]) => (
              <li key={name} className="flex items-center justify-between px-5 py-3 text-sm">
                <span className="font-medium capitalize">{name}</span>
                <Badge color={statusColor(state)}>{state}</Badge>
              </li>
            ))}
          </ul>
        ) : (
          <EmptyState title="No service details yet" sub="The backend did not return per-service status. Refresh the page — if it stays empty, the backend is not reporting service health." />
        )}
      </Card>
      <Card className="mt-4">
        <CardHeader
          title="Containers"
          sub={docker?.available
            ? `MosNIC stack — ${runningContainers} of ${containers.length} running`
            : 'MosNIC stack containers (Docker API)'}
        />
        {dockerError ? (
          <div className="px-5 py-4"><ErrorBox message={dockerError} onRetry={loadDocker} /></div>
        ) : !docker ? (
          <div className="px-5 py-4"><Skeleton className="h-32" /></div>
        ) : !docker.available ? (
          <EmptyState
            title="Docker stats unavailable"
            sub={docker.error || 'The backend could not reach the Docker socket, so no container stats are available. The socket mount is added in docker-compose.yml — it takes effect after the next deploy.'}
          />
        ) : containers.length === 0 ? (
          <EmptyState title="No MosNIC containers found" sub="The Docker daemon answered but reported no mosnic-* or nnic-zap containers." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  <th className="px-5 py-3">Container</th>
                  <th className="px-5 py-3">Image</th>
                  <th className="px-5 py-3">State</th>
                  <th className="px-5 py-3">Uptime</th>
                  <th className="px-5 py-3">CPU</th>
                  <th className="px-5 py-3">Memory</th>
                  <th className="px-5 py-3">Restarts</th>
                </tr>
              </thead>
              <tbody>
                {containers.map((c) => (
                  <tr key={c.id || c.name} className="border-b border-slate-100 last:border-0 dark:border-slate-800">
                    <td className="px-5 py-3 font-mono text-xs font-medium">{c.name}</td>
                    <td className="px-5 py-3 font-mono text-xs text-slate-500">{c.image || '—'}</td>
                    <td className="px-5 py-3">
                      <Badge color={containerColor(c.state)}>{c.state || 'unknown'}</Badge>
                      {c.status && <span className="ml-2 text-xs text-slate-500">{c.status}</span>}
                    </td>
                    <td className="px-5 py-3 tabular-nums">{c.uptime_seconds !== null && c.uptime_seconds !== undefined ? formatDuration(c.uptime_seconds) : '—'}</td>
                    <td className="px-5 py-3 tabular-nums">{c.cpu_percent !== null && c.cpu_percent !== undefined ? `${c.cpu_percent.toFixed(1)}%` : '—'}</td>
                    <td className="px-5 py-3 tabular-nums">
                      {c.memory_usage_bytes !== null && c.memory_usage_bytes !== undefined
                        ? `${formatMiB(c.memory_usage_bytes)}${c.memory_limit_bytes ? ` / ${formatMiB(c.memory_limit_bytes)}` : ''}${c.memory_percent !== null && c.memory_percent !== undefined ? ` (${c.memory_percent.toFixed(1)}%)` : ''}`
                        : '—'}
                    </td>
                    <td className="px-5 py-3 tabular-nums">{c.restart_count !== null && c.restart_count !== undefined ? c.restart_count : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="px-5 py-3 text-xs text-slate-500 dark:text-slate-400">
              Read-only Docker API data, refreshed every 15 seconds. Only MosNIC project containers are shown — other containers on this host are never listed.
            </p>
          </div>
        )}
      </Card>
      <Card className="mt-4 p-5">
        <h2 className="mb-2 text-base font-semibold">API endpoints</h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          Health endpoint: <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-xs dark:bg-slate-800">GET /api/health</code> ·{' '}
          Interactive docs: <a className="font-medium text-teal-600 hover:underline" href="/docs" target="_blank" rel="noreferrer">/docs</a>
        </p>
      </Card>
    </div>
  )
}

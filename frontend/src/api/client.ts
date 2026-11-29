import type {
  ApiKey,
  ApiKeyCreated,
  AppVersionInfo,
  AssetClass,
  BulkClassifyResult,
  BulkLifecycleResult,
  ClassificationSettings,
  Device,
  ExposureCheck,
  Finding,
  NotificationSetting,
  PermissionCatalogueGroup,
  PurgeParams,
  PurgeResult,
  ReportBranding,
  ReportDelivery,
  ReportItem,
  Role,
  RoleCreate,
  RoleUpdate,
  Scan,
  ScanListUploadResult,
  ScanProfile,
  ScanResolveResult,
  Schedule,
  ScheduledReport,
  ScheduledReportCreate,
  TagInfo,
  UpdateCheckResult,
  UpgradeHistoryEntry,
  UpgradeSnapshot,
  VulnUpdateStatus,
  WatchlistRefreshResult,
  WatchlistStatus,
  Webhook,
  WebhookCreated,
  WebhookDelivery,
  UpgradeStatus,
  UpgraderDirectStatus,
} from './types'

const baseURL = import.meta.env.VITE_API_URL ? `${import.meta.env.VITE_API_URL}/api/v1` : '/api/v1'
const TOKEN_KEY = 'mosnic_token'

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}
export function setToken(t: string | null) {
  if (t) localStorage.setItem(TOKEN_KEY, t)
  else localStorage.removeItem(TOKEN_KEY)
}

function headers(extra?: Record<string, string>): Record<string, string> {
  const h: Record<string, string> = { ...(extra || {}) }
  const token = getToken()
  if (token) h.Authorization = `Bearer ${token}`
  return h
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function handle<T>(res: Response): Promise<T> {
  if (res.status === 401) {
    setToken(null)
    if (!window.location.pathname.startsWith('/login') && !window.location.pathname.startsWith('/setup')) {
      window.location.href = '/login'
    }
  }
  if (res.status === 204) return undefined as T
  const text = await res.text()
  let data: unknown = text
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = text
  }
  if (!res.ok) {
    // FastAPI 422 validation errors return detail as a LIST of objects
    // ({loc, msg, type}); String() on that gives "[object Object]".
    // Render each error readably instead.
    const detail = data && typeof data === 'object' && 'detail' in data ? (data as Record<string, unknown>).detail : undefined
    let message: string
    if (Array.isArray(detail)) {
      message = detail
        .map((d) => {
          if (d && typeof d === 'object' && 'msg' in d) {
            const loc = Array.isArray((d as Record<string, unknown>).loc)
              ? ((d as Record<string, unknown>).loc as unknown[]).join('.')
              : ''
            return loc ? `${loc}: ${String((d as Record<string, unknown>).msg)}` : String((d as Record<string, unknown>).msg)
          }
          return typeof d === 'string' ? d : JSON.stringify(d)
        })
        .join('; ')
    } else if (typeof detail === 'string' && detail) {
      message = detail
    } else if (detail && typeof detail === 'object') {
      message = JSON.stringify(detail)
    } else if (typeof data === 'string' && data) {
      message = data
    } else {
      message = `Request failed (${res.status})`
    }
    throw new ApiError(res.status, message)
  }
  return data as T
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${baseURL}${path}`, { ...init, headers: headers(init?.headers as Record<string, string> | undefined) })
  return handle<T>(res)
}

/** POST with no body (archive / restore endpoints). */
function postNoBody<T>(path: string): Promise<T> {
  return request<T>(path, { method: 'POST' })
}

/** POST with a JSON body (bulk / purge endpoints). */
function postJson<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
}

export const api = {
  get: <T>(path: string) => request<T>(path),
  post: <T>(path: string, body?: unknown) =>
    request<T>(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
  postForm: <T>(path: string, form: URLSearchParams) =>
    request<T>(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: form.toString(),
    }),
  put: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }),
  patch: <T>(path: string, body?: unknown) =>
    request<T>(path, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body ?? {}) }),
  del: <T>(path: string) => request<T>(path, { method: 'DELETE' }),
  /**
   * Paginated GET: returns the list items plus the X-Total-Count header
   * (null when the backend does not send it — callers fall back to the
   * fetch-one-extra-row trick, as ScanHistory does).
   */
  getPage: async <T>(path: string): Promise<{ items: T[]; total: number | null }> => {
    const res = await fetch(`${baseURL}${path}`, { headers: headers() })
    const raw = res.headers.get('x-total-count')
    const total = raw === null ? null : Number(raw)
    const data = await handle<T>(res)
    return { items: asArray<T>(data), total: Number.isFinite(total) ? total : null }
  },
  /** Download a file (reports). Returns blob + filename from Content-Disposition. */
  download: async (path: string): Promise<{ blob: Blob; filename: string }> => {
    const res = await fetch(`${baseURL}${path}`, { headers: headers() })
    if (!res.ok) {
      const t = await res.text()
      throw new ApiError(res.status, t || `Download failed (${res.status})`)
    }
    const blob = await res.blob()
    const cd = res.headers.get('content-disposition') || ''
    const m = /filename[^;=\n]*=(?:['"]?)([^'"\n;]+)/i.exec(cd)
    const filename = m ? m[1].trim() : path.split('/').pop() || 'download'
    return { blob, filename }
  },

  /* ---------- Lifecycle: archive / restore / delete / bulk / purge ----------
   * Backend contract (archive/delete/purge work): every list endpoint
   * accepts ?archived=true (archived only; default is active only).
   * Per item: POST /{entity}/{id}/archive and /restore return the updated
   * object; DELETE /{entity}/{id} returns {status: "deleted"}.
   * Bulk: POST /{entity}/bulk-archive | /bulk-delete {ids} ->
   * {archived|deleted, ids, skipped}. Purge (admin only):
   * POST /{entity}/purge {older_than_days?, status?, severity?,
   * archived_only?} -> {deleted: N}. Entity path bases: scans, reports,
   * devices, findings, schedules, profiles, notifications/settings.
   * Server-side guards the UI also reflects: running/pending scans
   * cannot be deleted (cancel first); builtin profiles cannot be deleted.
   */
  // Scans
  archiveScan: (id: string | number) => postNoBody<Scan>(`/scans/${id}/archive`),
  restoreScan: (id: string | number) => postNoBody<Scan>(`/scans/${id}/restore`),
  deleteScan: (id: string | number) => request<{ status: string }>(`/scans/${id}`, { method: 'DELETE' }),
  bulkArchiveScans: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/scans/bulk-archive', { ids }),
  bulkDeleteScans: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/scans/bulk-delete', { ids }),
  purgeScans: (params: PurgeParams) => postJson<PurgeResult>('/scans/purge', params),
  // Reports
  archiveReport: (id: string | number) => postNoBody<ReportItem>(`/reports/${id}/archive`),
  restoreReport: (id: string | number) => postNoBody<ReportItem>(`/reports/${id}/restore`),
  deleteReport: (id: string | number) => request<{ status: string }>(`/reports/${id}`, { method: 'DELETE' }),
  bulkArchiveReports: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/reports/bulk-archive', { ids }),
  bulkDeleteReports: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/reports/bulk-delete', { ids }),
  purgeReports: (params: PurgeParams) => postJson<PurgeResult>('/reports/purge', params),
  // Devices
  archiveDevice: (id: string | number) => postNoBody<Device>(`/devices/${id}/archive`),
  restoreDevice: (id: string | number) => postNoBody<Device>(`/devices/${id}/restore`),
  deleteDevice: (id: string | number) => request<{ status: string }>(`/devices/${id}`, { method: 'DELETE' }),
  bulkArchiveDevices: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/devices/bulk-archive', { ids }),
  bulkDeleteDevices: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/devices/bulk-delete', { ids }),
  purgeDevices: (params: PurgeParams) => postJson<PurgeResult>('/devices/purge', params),
  // Rogue device alerts (Alembic 0011): trust marks a device known.
  trustDevice: (id: string | number) => postNoBody<Device>(`/devices/${id}/trust`),
  /** A3: one-off MAC -> manufacturer backfill for devices with a MAC but no vendor yet. */
  backfillVendors: () =>
    postNoBody<{ updated: number; already_had_vendor: number; unknown_oui: number; oui_prefixes: number | null }>('/devices/backfill-vendors'),
  untrustDevice: (id: string | number) => postNoBody<Device>(`/devices/${id}/untrust`),
  bulkTrustDevices: (ids: (string | number)[]) =>
    postJson<{ trusted: number; ids: (string | number)[]; skipped: { id: string; reason: string }[] }>('/devices/bulk-trust', { ids }),
  /* ---------- Asset classification + tagging (A10, Alembic 0023) ----------
   * GET /asset-classes (+ device_count), POST (superadmin only),
   * PUT /asset-classes/{id} rename, DELETE (custom classes only).
   * GET /tags (+ device_count), POST, PATCH /tags/{id} rename,
   * POST /tags/{id}/merge {into_tag_id}, DELETE /tags/{id}.
   * POST /devices/bulk-classify {ids, asset_class?, clear_asset_class?,
   * add_tags?, remove_tags?, set_tags?} -> {classified, ids, skipped}.
   * GET /scans/resolve-targets?tag=&asset_class= -> {targets, device_count}.
   * GET /classification/settings -> {auto_classification_mode}.
   * Device PATCH accepts asset_class / asset_class_id /
   * clear_asset_class + tags (see devices.py).
   */
  getAssetClasses: () => request<AssetClass[]>('/asset-classes'),
  createAssetClass: (name: string, description?: string) =>
    postJson<AssetClass>('/asset-classes', { name, description: description || null }),
  updateAssetClass: (id: string, body: { name?: string; description?: string | null }) =>
    request<AssetClass>(`/asset-classes/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteAssetClass: (id: string) => request<{ status: string }>(`/asset-classes/${id}`, { method: 'DELETE' }),
  getTags: () => request<TagInfo[]>('/tags'),
  createTag: (name: string) => postJson<TagInfo>('/tags', { name }),
  renameTag: (id: string, name: string) =>
    request<TagInfo>(`/tags/${id}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) }),
  mergeTag: (id: string, into_tag_id: string) =>
    postJson<TagInfo>(`/tags/${id}/merge`, { into_tag_id }),
  deleteTag: (id: string) => request<{ status: string; unlinked: number }>(`/tags/${id}`, { method: 'DELETE' }),
  bulkClassifyDevices: (body: { ids: (string | number)[]; asset_class?: string | null; asset_class_id?: string | null; clear_asset_class?: boolean; add_tags?: string[]; remove_tags?: string[]; set_tags?: string[] }) =>
    postJson<BulkClassifyResult>('/devices/bulk-classify', body),
  resolveScanTargets: (params: { tag?: string; asset_class?: string }) => {
    const q = new URLSearchParams()
    if (params.tag) q.set('tag', params.tag)
    if (params.asset_class) q.set('asset_class', params.asset_class)
    return request<ScanResolveResult>(`/scans/resolve-targets?${q.toString()}`)
  },
  getClassificationSettings: () => request<ClassificationSettings>('/classification/settings'),
  // Findings
  archiveFinding: (id: string | number) => postNoBody<Finding>(`/findings/${id}/archive`),
  restoreFinding: (id: string | number) => postNoBody<Finding>(`/findings/${id}/restore`),
  deleteFinding: (id: string | number) => request<{ status: string }>(`/findings/${id}`, { method: 'DELETE' }),
  bulkArchiveFindings: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/findings/bulk-archive', { ids }),
  bulkDeleteFindings: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/findings/bulk-delete', { ids }),
  purgeFindings: (params: PurgeParams) => postJson<PurgeResult>('/findings/purge', params),
  // Schedules
  archiveSchedule: (id: string | number) => postNoBody<Schedule>(`/schedules/${id}/archive`),
  restoreSchedule: (id: string | number) => postNoBody<Schedule>(`/schedules/${id}/restore`),
  deleteSchedule: (id: string | number) => request<{ status: string }>(`/schedules/${id}`, { method: 'DELETE' }),
  bulkArchiveSchedules: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/schedules/bulk-archive', { ids }),
  bulkDeleteSchedules: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/schedules/bulk-delete', { ids }),
  // Profiles
  archiveProfile: (id: string | number) => postNoBody<ScanProfile>(`/profiles/${id}/archive`),
  restoreProfile: (id: string | number) => postNoBody<ScanProfile>(`/profiles/${id}/restore`),
  deleteProfile: (id: string | number) => request<{ status: string }>(`/profiles/${id}`, { method: 'DELETE' }),
  bulkArchiveProfiles: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/profiles/bulk-archive', { ids }),
  bulkDeleteProfiles: (ids: (string | number)[]) => postJson<BulkLifecycleResult>('/profiles/bulk-delete', { ids }),
  // Notification settings
  archiveNotificationSetting: (id: string | number) => postNoBody<NotificationSetting>(`/notifications/settings/${id}/archive`),
  restoreNotificationSetting: (id: string | number) => postNoBody<NotificationSetting>(`/notifications/settings/${id}/restore`),
  deleteNotificationSetting: (id: string | number) => request<{ status: string }>(`/notifications/settings/${id}`, { method: 'DELETE' }),
  bulkArchiveNotificationSettings: (ids: (string | number)[]) =>
    postJson<BulkLifecycleResult>('/notifications/settings/bulk-archive', { ids }),
  bulkDeleteNotificationSettings: (ids: (string | number)[]) =>
    postJson<BulkLifecycleResult>('/notifications/settings/bulk-delete', { ids }),
  purgeNotificationSettings: (params: PurgeParams) => postJson<PurgeResult>('/notifications/settings/purge', params),
  // Audit logs: purge only (no per-row delete, no archive).
  // older_than_days is required by the backend.
  purgeLogs: (olderThanDays: number) => postJson<PurgeResult>('/logs/purge', { older_than_days: olderThanDays }),

  /* ---------- Roles (RBAC) ----------
   * GET /roles -> [{id, name, description, is_builtin, permissions, user_count}]
   * GET /roles/permissions -> [{group, permissions: [{key, label, description}]}]
   * POST /roles {name, description, permissions, clone_from?}
   * PUT /roles/{id} {name?, description?, permissions?} (builtins editable
   *   except is_builtin; they cannot be deleted)
   * DELETE /roles/{id} — custom only; 409 when users are assigned
   * POST /roles/{id}/clone {name}
   */
  listRoles: () => request<Role[]>('/roles'),
  getPermissionCatalogue: () => request<PermissionCatalogueGroup[]>('/roles/permissions'),
  createRole: (body: RoleCreate) => request<Role>('/roles', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  updateRole: (id: string | number, body: RoleUpdate) =>
    request<Role>(`/roles/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteRole: (id: string | number) => request<{ status: string }>(`/roles/${id}`, { method: 'DELETE' }),
  cloneRole: (id: string | number, name: string) =>
    request<Role>(`/roles/${id}/clone`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name }) }),

  /* ---------- External exposure (WS-D) ----------
   * GET /exposure -> latest stored check + current public IP.
   * POST /exposure/check {ports?} -> runs a check against your own
   * public IP only (the backend 400s any other IP/host). No ports =
   * check the ports MosNIC already knows are open on the LAN. */
  getExposure: () => request<ExposureCheck>('/exposure'),
  runExposureCheck: (ports?: number[]) =>
    postJson<ExposureCheck>('/exposure/check', ports ? { ports } : {}),

  /* ---------- Safe upgrades (WS-3) ----------
   * Backend contract (workstream 1; UPGRADER_CONTRACT.md does not
   * exist yet — these follow the endpoint list in the WS-3 brief):
   *   GET  /upgrades/version   -> AppVersionInfo
   *   POST /upgrades/check     -> UpdateCheckResult
   *   GET  /upgrades/status    -> UpgradeStatus
   *   POST /upgrades/upgrade   {confirm: true, target_version?, bundle_id?} -> UpgradeStatus
   *   POST /upgrades/rollback  {confirm: true, snapshot_id} -> UpgradeStatus
   *   GET  /upgrades/snapshots -> UpgradeSnapshot[]
   *   POST /upgrades/snapshots -> UpgradeSnapshot
   *   GET  /upgrades/history   -> UpgradeHistoryEntry[]
   * There is NO verify endpoint in that list, so the UI does not call
   * one (the per-row Verify button stays disabled with the reason
   * stated until workstream 1 adds it). */
  getVersion: () => request<AppVersionInfo>('/upgrades/version'),
  checkForUpdates: () => postNoBody<UpdateCheckResult>('/upgrades/check'),
  getUpgradeStatus: () => request<UpgradeStatus>('/upgrades/status'),
  startUpgrade: (targetVersion?: string, bundleId?: string) =>
    // Pass 2 (2026-11-28): the backend requires confirm: true and a
    // bundle (bundle_id or bundle_path) — the old call sent only
    // {target_version} and 400d on every upgrade attempt.
    postJson<UpgradeStatus>('/upgrades/upgrade', { confirm: true, ...(targetVersion ? { target_version: targetVersion } : {}), ...(bundleId ? { bundle_id: bundleId } : {}) }),
  listSnapshots: () => request<UpgradeSnapshot[]>('/upgrades/snapshots'),
  takeSnapshot: () => postNoBody<UpgradeSnapshot>('/upgrades/snapshots'),
  listUpgradeHistory: () => request<UpgradeHistoryEntry[]>('/upgrades/history'),
  rollbackToSnapshot: (snapshotId: string | number) =>
    // Pass 2 (2026-11-28): the backend requires confirm: true — the
    // old call sent only {snapshot_id} and 400d on every rollback.
    postJson<UpgradeStatus>('/upgrades/rollback', { confirm: true, snapshot_id: snapshotId }),

  /* ---------- Scheduled emailed reports + webhooks + API keys (WS-C) ----------
   * GET /scheduled-reports -> ScheduledReport[]
   * POST /scheduled-reports {name, report_type, tier, schedule_type,
   *   day_of_week|day_of_month, recipients, format} -> ScheduledReport
   * PUT /scheduled-reports/{id} (partial) / DELETE /scheduled-reports/{id}
   * POST /scheduled-reports/{id}/send-now -> {status: sent|failed, ...}
   * GET /scheduled-reports/{id}/deliveries -> ReportDelivery[]
   * POST /api-keys {name, scopes?, expires_at?} -> ApiKeyCreated (the
   *   full key appears ONLY here — show it once, it can never be fetched
   *   again). GET /api-keys -> ApiKey[] (prefix only). DELETE revokes.
   * GET /webhooks -> Webhook[] (secret_prefix only)
   * POST /webhooks {name, url, events} -> WebhookCreated (the secret
   *   appears ONLY here). PUT / DELETE /webhooks/{id}.
   * POST /webhooks/{id}/test -> real test event, real HTTP status.
   * GET /webhooks/{id}/deliveries -> WebhookDelivery[] */
  listScheduledReports: () => request<ScheduledReport[]>('/scheduled-reports'),
  createScheduledReport: (body: ScheduledReportCreate) =>
    postJson<ScheduledReport>('/scheduled-reports', body),
  updateScheduledReport: (id: string | number, body: Partial<ScheduledReportCreate> & { enabled?: boolean }) =>
    request<ScheduledReport>(`/scheduled-reports/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteScheduledReport: (id: string | number) => request<{ status: string }>(`/scheduled-reports/${id}`, { method: 'DELETE' }),
  sendScheduledReportNow: (id: string | number) =>
    postNoBody<{ status: string; error?: string; delivery_id?: string; report_id?: string }>(`/scheduled-reports/${id}/send-now`),
  listReportDeliveries: (id: string | number) => request<ReportDelivery[]>(`/scheduled-reports/${id}/deliveries`),
  listApiKeys: () => request<ApiKey[]>('/api-keys'),
  createApiKey: (body: { name: string; scopes?: string[]; expires_at?: string | null }) =>
    postJson<ApiKeyCreated>('/api-keys', body),
  revokeApiKey: (id: string | number) => request<{ status: string }>(`/api-keys/${id}`, { method: 'DELETE' }),
  listWebhooks: () => request<Webhook[]>('/webhooks'),
  createWebhook: (body: { name: string; url: string; events: string[]; enabled?: boolean }) =>
    postJson<WebhookCreated>('/webhooks', body),
  updateWebhook: (id: string | number, body: Partial<{ name: string; url: string; events: string[]; enabled: boolean }>) =>
    request<Webhook>(`/webhooks/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteWebhook: (id: string | number) => request<{ status: string }>(`/webhooks/${id}`, { method: 'DELETE' }),
  testWebhook: (id: string | number) =>
    postNoBody<{ status: string; status_code?: number; event?: string }>(`/webhooks/${id}/test`),
  listWebhookDeliveries: (id: string | number) => request<WebhookDelivery[]>(`/webhooks/${id}/deliveries`),
}

/** Direct-upgrader calls (nginx /upgrader/ route, workstream 2).
 *  Used ONLY when the backend API is unreachable — the Updates page
 *  switches to this path so rollback stays possible while the main
 *  app is down. Plain fetch (not `request`): the shared handler
 *  redirects to /login on 401, which would be wrong here — a failed
 *  upgrader call must surface as an error on the page, never a
 *  redirect away from the rollback UI. */
async function upgraderRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, { ...init, headers: headers(init?.headers as Record<string, string> | undefined) })
  const text = await res.text()
  let data: unknown = text
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = text
  }
  if (!res.ok) {
    const detail = data && typeof data === 'object' && 'detail' in data ? (data as Record<string, unknown>).detail : undefined
    const message =
      typeof detail === 'string' && detail ? detail : typeof data === 'string' && data ? data : `Upgrader request failed (${res.status})`
    throw new ApiError(res.status, message)
  }
  return data as T
}

export function getUpgraderStatus(): Promise<UpgraderDirectStatus> {
  return upgraderRequest<UpgraderDirectStatus>('/upgrader/status')
}

export function rollbackViaUpgrader(snapshotId?: string | number): Promise<UpgraderDirectStatus> {
  return upgraderRequest<UpgraderDirectStatus>('/upgrader/rollback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(snapshotId === undefined ? {} : { snapshot_id: snapshotId }),
  })
}

export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function getErrorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message
  return err instanceof Error ? err.message : 'Unknown error'
}

/** Normalise list responses: array, {items}, {results} or {data}. */
export function asArray<T>(data: unknown): T[] {
  if (Array.isArray(data)) return data as T[]
  if (data && typeof data === 'object') {
    const d = data as Record<string, unknown>
    if (Array.isArray(d.items)) return d.items as T[]
    if (Array.isArray(d.results)) return d.results as T[]
    if (Array.isArray(d.data)) return d.data as T[]
  }
  return []
}

export function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') q.set(k, String(v))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

/** WebSocket URL for live scan events (same-origin /ws proxied in dev). */
export function wsUrl(path: string): string {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const host = import.meta.env.DEV ? 'localhost:8001' : window.location.host
  return `${proto}//${host}${path}`
}

/* ---------- Health + Inventory workstream (2026-11-28), appended ----------
 * GET /system/docker — per-container status + stats (MosNIC stack
 * only; available=false when the Docker socket is not mounted).
 * GET /devices/groups — group counts under the Inventory filters. */
export function getDockerStats(): Promise<import('./types').DockerStatsResponse> {
  return request<import('./types').DockerStatsResponse>('/system/docker')
}

export function getDeviceGroups(
  groupBy: string,
  params?: Record<string, string | number | boolean | undefined | null>,
): Promise<import('./types').DeviceGroupsResponse> {
  return request<import('./types').DeviceGroupsResponse>(
    `/devices/groups${buildQuery({ group_by: groupBy, ...(params || {}) })}`,
  )
}

/* ---------- Saved inventory views (A6, Alembic 0020) ---------- */
export function listInventoryViews(): Promise<import('./types').InventoryView[]> {
  return request<import('./types').InventoryView[]>('/inventory/views')
}

export function saveInventoryView(payload: {
  name: string
  filters: Record<string, unknown>
  columns?: string[] | null
  density: string
  page_size: number
}): Promise<import('./types').InventoryView> {
  return request<import('./types').InventoryView>('/inventory/views', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
}

export function deleteInventoryView(id: string): Promise<{ status: string; id: string }> {
  return request<{ status: string; id: string }>(`/inventory/views/${id}`, { method: 'DELETE' })
}

/* ---------- Scan-list upload + external watchlist (2026-11-28) ----------
 * POST /scans/targets/upload takes multipart form data (a File, not
 * JSON), so it uses raw fetch + the shared handle() instead of the
 * JSON helpers above. No Content-Type header is set: the browser
 * supplies the multipart boundary. Refresh / status use the JSON
 * helpers; saving the URL / file path goes through PUT /settings
 * (superadmin-only for those keys, enforced server-side). */

/** Upload a .txt/.csv scan list; validates server-side, creates nothing. */
export async function uploadScanList(file: File): Promise<ScanListUploadResult> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${baseURL}/scans/targets/upload`, {
    method: 'POST',
    headers: headers(),
    body: form,
  })
  return handle<ScanListUploadResult>(res)
}

/** GET /vuln-updates/status — nightly vulnerability-data updater state. */
export function getVulnUpdateStatus(): Promise<VulnUpdateStatus> {
  return api.get<VulnUpdateStatus>('/vuln-updates/status')
}

/** POST /vuln-updates/refresh — run the updater now (superadmin-only).
 *  Defers when a scan is RUNNING rather than interrupting it. */
export function triggerVulnUpdate(): Promise<{ status: string; detail?: string }> {
  return api.post<{ status: string; detail?: string }>('/vuln-updates/refresh')
}

/** POST /vuln-updates/msf-check — check Docker Hub for a newer
 *  Metasploit image and update to it via the upgrader when one
 *  exists (UPGRADER_CONTRACT.md §12). Superadmin-only. Defers when
 *  a scan is RUNNING. The outcome lands in msf_last_check on the
 *  status payload — re-read the status after queueing. */
export function triggerMsfCheck(): Promise<{ status: string; detail?: string }> {
  return api.post<{ status: string; detail?: string }>('/vuln-updates/msf-check')
}

/** Save the optional NVD API key (PUT /settings). Pass '' to keep the
 *  stored key, or the masked placeholder to leave it unchanged. */
export function saveNvdApiKey(key: string): Promise<Record<string, unknown>> {
  return api.put<Record<string, unknown>>('/settings', { nvd_api_key: key })
}

/** GET /watchlist — configured sources + last-fetch metadata + cached targets. */
export function getWatchlist(): Promise<WatchlistStatus> {
  return api.get<WatchlistStatus>('/watchlist')
}

/** POST /watchlist/refresh — re-fetch + validate. A fetch failure
 *  rejects (the backend answers 502), so callers must show it loudly. */
export function refreshWatchlist(source?: string): Promise<WatchlistRefreshResult> {
  return api.post<WatchlistRefreshResult>('/watchlist/refresh', {
    source: source ?? 'auto',
  })
}

/** Save the watchlist URL and/or backend-local file path (PUT /settings). */
export function saveWatchlistConfig(url: string, filePath: string): Promise<Record<string, unknown>> {
  return api.put<Record<string, unknown>>('/settings', {
    watchlist_url: url,
    watchlist_file_path: filePath,
  })
}

/** GET /branding — effective report branding (anyone who can view reports). */
export function getBranding(): Promise<ReportBranding> {
  return api.get<ReportBranding>('/branding')
}

/** PUT /branding — change report branding (superadmin only).
 *  Keys: branding_org_name, branding_header_text, branding_footer_text,
 *  branding_accent_color, branding_sections. The logo is managed by the
 *  upload/delete endpoints, not here. */
export function updateBranding(body: Record<string, unknown>): Promise<ReportBranding> {
  return api.put<ReportBranding>('/branding', body)
}

/** POST /branding/logo — upload a logo (PNG/JPG/SVG, 1 MB cap, superadmin).
 *  Uses raw fetch + FormData like the scan-list upload (no Content-Type
 *  header — the browser supplies the multipart boundary). */
export async function uploadBrandingLogo(file: File): Promise<ReportBranding> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${baseURL}/branding/logo`, {
    method: 'POST',
    headers: headers(),
    body: form,
  })
  return handle<ReportBranding>(res)
}

/** DELETE /branding/logo — remove the logo (superadmin). */
export function deleteBrandingLogo(): Promise<ReportBranding> {
  return api.del<ReportBranding>('/branding/logo')
}

/** POST /branding/reset — restore the stock MosNIC branding (superadmin). */
export function resetBranding(): Promise<ReportBranding> {
  return api.post<ReportBranding>('/branding/reset')
}

/** GET /branding/logo as a blob URL for an <img> (auth header needed,
 *  so it cannot be a plain src). Returns null when no logo is set. */
export async function getBrandingLogoUrl(): Promise<string | null> {
  try {
    const { blob } = await api.download('/branding/logo')
    return URL.createObjectURL(blob)
  } catch {
    return null
  }
}

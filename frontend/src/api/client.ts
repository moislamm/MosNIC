import type {
  ApiKey,
  ApiKeyCreated,
  AppVersionInfo,
  ArpConflict,
  ArpEntry,
  ArpPurgeIn,
  ArpPurgeOut,
  ArpSource,
  ArpSourceInput,
  ArpSyncRun,
  ArpTestResult,
  AssetClass,
  BulkClassifyResult,
  BulkLifecycleResult,
  ClassificationSettings,
  ConfigDriftAssignment,
  ConfigDriftCredential,
  ConfigDriftDevice,
  ConfigDriftFamily,
  ConfigDriftFinding,
  ConfigDriftGolden,
  ConfigDriftRun,
  Device,
  DeviceConfigBaseline,
  DeviceConfigRow,
  EngineGraph,
  EngineResult,
  EngineRun,
  EngineValidateResult,
  ExposureCheck,
  Finding,
  IocLookupResult,
  IocStatus,
  NotificationSetting,
  PatchDevice,
  PatchSummary,
  PermissionCatalogueGroup,
  PurgeParams,
  PurgeResult,
  ReportBranding,
  ReportBrandingTemplate,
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
  SuggestionReview,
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
  SyslogDelivery,
  SyslogDestination,
  SyslogIngestAlert,
  SyslogIngestOverview,
  SyslogIngestReview,
  SyslogIngestRollup,
  SyslogIngestSource,
  SyslogIngestStatus,
  SyslogStatus,
  UpgradeStatus,
  UpgraderDirectStatus,
  ValidateTargetsResponse,
} from './types'

const baseURL = import.meta.env.VITE_API_URL ? `${import.meta.env.VITE_API_URL}/api/v1` : '/api/v1'
const TOKEN_KEY = 'mosnic_token'

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}
export function setToken(t: string | null) {
  if (t) localStorage.setItem(TOKEN_KEY, t)
  else localStorage.removeItem(TOKEN_KEY)
  // A new (or cleared) session must never see the previous user's
  // cached settings / in-flight dedup entries (1.35.3).
  clearApiCache()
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

/* ---------- GET dedup + short TTL cache (1.35.3) ----------
 * Bootstrap fans out: Layout, AuthContext, Dashboard and the page
 * itself all ask for /settings, /my-settings and /engines within
 * the same tick. Identical GETs that are already in flight share
 * one fetch, and those three slow-changing payloads are then
 * reused for 30 s. Any write to them (PUT /settings also flips
 * engine toggles, so it drops /engines too) invalidates the cache
 * when it settles, so a save is never masked by a stale read.
 * Requests carrying an AbortSignal (global search) are never
 * deduped — aborting one caller must not abort another. */
const TTL_MS = 30_000
const TTL_PATHS = new Set(['/settings', '/my-settings', '/engines'])
const inFlightGets = new Map<string, Promise<unknown>>()
const ttlCache = new Map<string, { at: number; value: unknown }>()

export function clearApiCache(): void {
  inFlightGets.clear()
  ttlCache.clear()
}

function pathOnly(path: string): string {
  return path.split('?')[0]
}

function invalidateForWrite(path: string): void {
  const p = pathOnly(path)
  const drop = (target: string) => {
    for (const key of [...ttlCache.keys()]) {
      if (key.endsWith(`\0${target}`) || key.includes(`\0${target}?`)) ttlCache.delete(key)
    }
  }
  if (p === '/settings' || p.startsWith('/settings/')) {
    drop('/settings')
    drop('/engines')
  } else if (p === '/my-settings' || p.startsWith('/my-settings/')) {
    drop('/my-settings')
  } else if (p === '/engines' || p.startsWith('/engines/')) {
    drop('/engines')
  }
}

function clone<T>(value: T): T {
  try {
    return structuredClone(value)
  } catch {
    return value
  }
}

async function rawRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${baseURL}${path}`, { ...init, headers: headers(init?.headers as Record<string, string> | undefined) })
  return handle<T>(res)
}

function request<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method || 'GET').toUpperCase()
  if (method !== 'GET') {
    return rawRequest<T>(path, init).finally(() => invalidateForWrite(path))
  }
  if (init?.signal || init?.body) return rawRequest<T>(path, init)
  const key = `${getToken() || ''}\0${path}`
  const cacheable = TTL_PATHS.has(pathOnly(path))
  if (cacheable) {
    const hit = ttlCache.get(key)
    if (hit && Date.now() - hit.at < TTL_MS) return Promise.resolve(clone(hit.value) as T)
    if (hit) ttlCache.delete(key)
  }
  const pending = inFlightGets.get(key)
  if (pending) return cacheable ? (pending as Promise<T>).then((v) => clone(v)) : (pending as Promise<T>)
  const promise = rawRequest<T>(path, init)
    .then((value) => {
      if (cacheable) ttlCache.set(key, { at: Date.now(), value: clone(value) })
      return value
    })
    .finally(() => {
      if (inFlightGets.get(key) === promise) inFlightGets.delete(key)
    })
  inFlightGets.set(key, promise as Promise<unknown>)
  return cacheable ? promise.then((v) => clone(v)) : promise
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
  getPage: <T>(path: string): Promise<{ items: T[]; total: number | null }> => {
    const key = `${getToken() || ''}\0page:${path}`
    const pending = inFlightGets.get(key)
    if (pending) return pending as Promise<{ items: T[]; total: number | null }>
    const promise = (async () => {
      const res = await fetch(`${baseURL}${path}`, { headers: headers() })
      const raw = res.headers.get('x-total-count')
      const total = raw === null ? null : Number(raw)
      const data = await handle<T>(res)
      return { items: asArray<T>(data), total: Number.isFinite(total) ? total : null }
    })().finally(() => {
      if (inFlightGets.get(key) === promise) inFlightGets.delete(key)
    })
    inFlightGets.set(key, promise as Promise<unknown>)
    return promise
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
  /** 1.10.5: review list for the auto-classifier's suggestions —
   *  unclassified devices with a suggestion, the derived device
   *  type, and the agree-rule flag. Read-only; applying goes
   *  through bulkClassifyDevices (grouped by class). */
  getSuggestionReview: () => request<SuggestionReview[]>('/devices/suggestions/review'),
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
  /* ---------- Syslog / SIEM streaming (1.12.0) ----------
   * GET /syslog/destinations -> SyslogDestination[] (status attached)
   * POST /syslog/destinations {name, host, port, protocol, format,
   *   facility, tls_verify, tls_ca_cert?, channels, categories} ->
   *   SyslogDestination. PUT / DELETE /syslog/destinations/{id}.
   * POST /syslog/destinations/{id}/test -> real test event, real
   *   outcome (502 on failure). GET /{id}/deliveries -> SyslogDelivery[]
   * GET /syslog/status -> global state + per-destination status. */
  listSyslogDestinations: () => request<SyslogDestination[]>('/syslog/destinations'),
  createSyslogDestination: (body: { name: string; host: string; port?: number; protocol?: string; format?: string; facility?: number; tls_verify?: string; tls_ca_cert?: string | null; channels?: string[]; categories?: string[]; enabled?: boolean }) =>
    postJson<SyslogDestination>('/syslog/destinations', body),
  updateSyslogDestination: (id: string | number, body: Partial<{ name: string; host: string; port: number; protocol: string; format: string; facility: number; tls_verify: string; tls_ca_cert: string | null; channels: string[]; categories: string[]; enabled: boolean }>) =>
    request<SyslogDestination>(`/syslog/destinations/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteSyslogDestination: (id: string | number) => request<{ status: string }>(`/syslog/destinations/${id}`, { method: 'DELETE' }),
  testSyslogDestination: (id: string | number) =>
    postNoBody<{ status: string; event?: string; bytes?: number }>(`/syslog/destinations/${id}/test`),
  listSyslogDeliveries: (id: string | number) => request<SyslogDelivery[]>(`/syslog/destinations/${id}/deliveries`),
  getSyslogStatus: () => request<SyslogStatus>('/syslog/status'),

  /* ---------- Syslog ingest (1.18.0, INBOUND) ----------
   * GET /syslog-ingest/status -> receiver heartbeat + sources +
   * disk guard + last aggregation. GET /syslog-ingest/overview ->
   * rate series + top talkers + actions + dst ports + ownership
   * split (nothing here is DNS-resolved — see dns_note).
   * Sources CRUD + test + resume; rollups list/export/bulk-delete;
   * alerts list/acknowledge/delete; review list/resolve; resolve
   * one IP / top talkers (click-to-resolve, on demand only);
   * aggregate-now / purge-now / reclassify / reload / import / graph
   * /ca (the CA certificate — the private key is never served). */
  getSyslogIngestStatus: () => request<SyslogIngestStatus>('/syslog-ingest/status'),
  getSyslogIngestOverview: (hours = 24) => request<SyslogIngestOverview>(`/syslog-ingest/overview?hours=${hours}`),
  listSyslogIngestSources: () => request<SyslogIngestSource[]>('/syslog-ingest/sources'),
  createSyslogIngestSource: (body: Record<string, unknown>) => postJson<SyslogIngestSource>('/syslog-ingest/sources', body),
  updateSyslogIngestSource: (id: string, body: Record<string, unknown>) =>
    request<SyslogIngestSource>(`/syslog-ingest/sources/${id}`, { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }),
  deleteSyslogIngestSource: (id: string) => request<{ status: string; deleted_rollups?: number }>(`/syslog-ingest/sources/${id}`, { method: 'DELETE' }),
  testSyslogIngestSource: (id: string) => postNoBody<{ status: string; detail?: string }>(`/syslog-ingest/sources/${id}/test`),
  resumeSyslogIngestSource: (id: string) => postNoBody<{ status: string }>(`/syslog-ingest/sources/${id}/resume`),
  listSyslogIngestRollups: (params: Record<string, string | number | undefined>) => {
    const q = Object.entries(params).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&')
    return request<SyslogIngestRollup[]>(`/syslog-ingest/rollups${q ? `?${q}` : ''}`)
  },
  /** 1.19.0: same list, but via getPage so the caller gets the
   *  server total (X-Total-Count). The plain `request` helper returns
   *  only the parsed body — it does NOT expose the header, so the
   *  Events tab cannot learn the filtered total from it. */
  listSyslogIngestRollupsPage: (params: Record<string, string | number | undefined>) => {
    const q = Object.entries(params).filter(([, v]) => v !== undefined && v !== '').map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&')
    return api.getPage<SyslogIngestRollup>(`/syslog-ingest/rollups${q ? `?${q}` : ''}`)
  },
  listSyslogIngestAlerts: () => request<SyslogIngestAlert[]>('/syslog-ingest/alerts'),
  acknowledgeSyslogIngestAlert: (id: string) => postNoBody<{ status: string }>(`/syslog-ingest/alerts/${id}/acknowledge`),
  deleteSyslogIngestAlert: (id: string) => request<{ status: string }>(`/syslog-ingest/alerts/${id}`, { method: 'DELETE' }),
  listSyslogIngestReviews: () => request<SyslogIngestReview[]>('/syslog-ingest/review'),
  resolveSyslogIngestReview: (id: string, body: { decision: 'accepted' | 'dismissed'; note?: string }) => postJson<{ status: string }>(`/syslog-ingest/review/${id}/resolve`, body),
  resolveSyslogIngestIp: (ip: string) => postJson<{ ip: string; reverse_dns?: string | null; asn?: string | null; note?: string }>('/syslog-ingest/resolve', { ip }),
  resolveSyslogIngestTop: (limit = 20) => postJson<{ resolved: unknown[] }>('/syslog-ingest/resolve-top', { limit }),
  aggregateSyslogIngestNow: () => postNoBody<{ status: string; task_id?: string | null; note?: string | null; processed?: number }>('/syslog-ingest/aggregate-now'),
  purgeSyslogIngestNow: () => postNoBody<{ status: string; purged?: number }>('/syslog-ingest/purge-now'),
  reclassifySyslogIngest: () => postNoBody<{ status: string; reclassified?: number }>('/syslog-ingest/reclassify'),
  reloadSyslogIngest: () => postNoBody<{ status: string; operation_id?: string }>('/syslog-ingest/reload'),
  exportSyslogIngestRollups: (params: Record<string, string | number | undefined>, format: 'csv' | 'json') => {
    const q = Object.entries({ ...params, format }).filter(([, v]) => v !== undefined && String(v) !== '').map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`).join('&')
    return api.download(`/syslog-ingest/rollups/export${q ? `?${q}` : ''}`)
  },
  getSyslogIngestGraph: (hours = 24) => request<{ nodes: unknown[]; links: unknown[]; truncated?: boolean }>(`/syslog-ingest/graph?hours=${hours}`),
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

/* ---------- Global search (1.17.0) ---------- */
/** One debounced request per keystroke; `signal` aborts the
 *  in-flight request when the next keystroke lands. */
export function searchGlobal(q: string, signal?: AbortSignal): Promise<import('./types').SearchResponse> {
  return request<import('./types').SearchResponse>(`/search${buildQuery({ q })}`, { signal })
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

/* ---------- Inventory columns (1.17.12) ---------- */

/** GET /inventory/columns — the server-side column registry with the
 *  caller's availability folded in, plus the default column list. */
export function getInventoryColumns(): Promise<{
  columns: import('./types').ColumnDefinition[]
  default_columns: string[]
}> {
  return request<{
    columns: import('./types').ColumnDefinition[]
    default_columns: string[]
  }>('/inventory/columns')
}

/** GET /devices/aggregates — one batched aggregate per device id
 *  (findings / resolved names / subdomains for the Inventory columns). */
export function getDeviceAggregates(ids: (string | number)[]): Promise<import('./types').DeviceAggregate[]> {
  return request<import('./types').DeviceAggregate[]>(
    `/devices/aggregates?ids=${ids.map(String).join(',')}`,
  )
}

/* ---------- Scan-list upload + external watchlist (2026-11-28) ----------
 * POST /scans/targets/upload takes multipart form data (a File, not
 * JSON), so it uses raw fetch + the shared handle() instead of the
 * JSON helpers above. No Content-Type header is set: the browser
 * supplies the multipart boundary. Refresh / status use the JSON
 * helpers; saving the URL / file path goes through PUT /settings
 * (superadmin-only for those keys, enforced server-side). */

/** Upload a .txt/.csv scan list; validates server-side, creates nothing.
 *  With `engine` the lines are validated with that engine's own rules
 *  (1.17.4; `mode` for Gobuster dns/dir) — a line accepted here is
 *  accepted by that engine's run form. */
export async function uploadScanList(
  file: File,
  engine?: string,
  mode?: string,
): Promise<ScanListUploadResult> {
  const form = new FormData()
  form.append('file', file)
  const qs = new URLSearchParams()
  if (engine) qs.set('engine', engine)
  if (mode) qs.set('mode', mode)
  const res = await fetch(
    `${baseURL}/scans/targets/upload${qs.toString() ? `?${qs}` : ''}`,
    {
      method: 'POST',
      headers: headers(),
      body: form,
    },
  )
  return handle<ScanListUploadResult>(res)
}

/** POST /{slug}-runs/validate — dry-run target validation for a table
 *  engine (1.17.4). Same contract as the scan-engine validate: any
 *  authenticated role, no run created. Returns accepted + rejected
 *  lines with per-line reasons — the shape the engine page's
 *  watchlist "Add selected" consumes. `options` carries the form's
 *  current options (Gobuster mode). */
export function validateEngineTargets(
  slug: string,
  targets: string[],
  options?: Record<string, unknown>,
): Promise<EngineValidateResult> {
  return api.post<EngineValidateResult>(`${tableRunsBase(slug)}/validate`, {
    targets,
    options: options ?? {},
  })
}

/** PUT /dashboard/custom-widgets/order — reorder the caller's own
 *  custom widgets (1.17.4 drag-and-drop). ids must list each custom
 *  widget exactly once; a partial or foreign list is a 400. */
export function reorderCustomWidgets(ids: string[]): Promise<{ ids: string[] }> {
  return api.put<{ ids: string[] }>('/dashboard/custom-widgets/order', { ids })
}

/** GET /vuln-updates/status — nightly vulnerability-data updater state. */
export function getVulnUpdateStatus(): Promise<VulnUpdateStatus> {
  return api.get<VulnUpdateStatus>('/vuln-updates/status')
}

/** Patch and update tracking (1.28.0) — GET /api/v1/patch/*.
 *  Shapes follow the authenticated-deep-scan brief §5 / patch-tracking
 *  brief §5: summary counts by state, a paginated device list
 *  (skip/limit + total in the body), per-device detail, and a
 *  per-product advisory refresh. All calls are read-tolerant:
 *  a backend that has not landed the endpoints yet answers 404 and
 *  the caller shows the honest "not available yet" state. */
export function getPatchSummary(): Promise<PatchSummary> {
  return api.get<PatchSummary>('/patch/summary')
}

/** GET /patch/devices returns {devices, total} — NOT a bare array
 *  and NOT {items}/{results}/{data}, so api.getPage's asArray()
 *  unwraps it to [] and /patches always showed "No version data
 *  yet" even though the summary counts were right (1.28.1 bug 4).
 *  Unwrap the {devices} body here, at the call site — do NOT teach
 *  the shared asArray() about {devices}, per the Roles.tsx 1.10.6
 *  precedent: asArray is generic and another endpoint may one day
 *  return {devices} meaning something else. The body total is used
 *  (the endpoint also sends X-Total-Count, but api.get does not
 *  expose headers); asArray stays only as a safety net for an
 *  unexpected shape. Return shape is unchanged ({items, total}), so
 *  the Inventory patch-state join keeps working. */
export async function listPatchDevices(params: {
  state?: string
  product?: string
  search?: string
  vendor?: string
  asset_class?: string
  skip?: number
  limit?: number
}): Promise<{ items: PatchDevice[]; total: number | null }> {
  const d = await api.get<{ devices?: PatchDevice[]; total?: number } & Record<string, unknown>>(
    `/patch/devices${buildQuery(params)}`,
  )
  const items = Array.isArray(d.devices) ? d.devices : asArray<PatchDevice>(d)
  const total = typeof d.total === 'number' && Number.isFinite(d.total) ? d.total : null
  return { items, total }
}

export function getPatchDevice(deviceId: string | number): Promise<PatchDevice> {
  return api.get<PatchDevice>(`/patch/devices/${encodeURIComponent(String(deviceId))}`)
}

/** Config drift (1.29.0) — the drift page, Settings section and
 *  HostDetail card all read through these. List endpoints return a
 *  bare array + X-Total-Count, so getPage unwraps them. */
export function listConfigDriftFindings(params: {
  device_id?: string
  severity?: string
  status?: string
  from?: string
  to?: string
  skip?: number
  limit?: number
}): Promise<{ items: ConfigDriftFinding[]; total: number | null }> {
  return api.getPage<ConfigDriftFinding>(`/config-drift${buildQuery(params)}`)
}

export function getConfigDriftFinding(findingId: string): Promise<ConfigDriftFinding> {
  return api.get<ConfigDriftFinding>(`/config-drift/${encodeURIComponent(findingId)}`)
}

export function listConfigDriftDevices(params: { skip?: number; limit?: number } = {}): Promise<{ items: ConfigDriftDevice[]; total: number | null }> {
  return api.getPage<ConfigDriftDevice>(`/config-drift/devices${buildQuery(params)}`)
}

export function listConfigDriftRuns(params: { skip?: number; limit?: number } = {}): Promise<{ items: ConfigDriftRun[]; total: number | null }> {
  return api.getPage<ConfigDriftRun>(`/config-drift/runs${buildQuery(params)}`)
}

export function listConfigDriftFamilies(): Promise<ConfigDriftFamily[]> {
  return api.get<ConfigDriftFamily[]>('/config-drift/families')
}

export function runConfigDrift(deviceId?: string): Promise<ConfigDriftRun> {
  return api.post<ConfigDriftRun>('/config-drift/run', deviceId ? { device_id: deviceId } : {})
}

export function cancelConfigDriftRun(runId: string): Promise<{ status: string }> {
  return api.post<{ status: string }>(`/config-drift/runs/${encodeURIComponent(runId)}/cancel`)
}

export function approveDriftFinding(findingId: string, note?: string): Promise<{ status: string }> {
  return api.post<{ status: string }>(`/config-drift/${encodeURIComponent(findingId)}/approve-baseline`, note ? { note } : {})
}

export function dismissDriftFinding(findingId: string, reason: string): Promise<{ status: string }> {
  return api.post<{ status: string }>(`/config-drift/${encodeURIComponent(findingId)}/dismiss`, { reason })
}

export function getConfigDriftGolden(): Promise<ConfigDriftGolden> {
  return api.get<ConfigDriftGolden>('/config-drift/golden')
}

export function approveConfigDriftGolden(role: string, deviceId: string): Promise<{ device_id: string; role: string }> {
  return api.put<{ device_id: string; role: string }>(`/config-drift/golden/${encodeURIComponent(role)}`, { device_id: deviceId })
}

export function listConfigDriftCredentials(): Promise<ConfigDriftCredential[]> {
  return api.get<ConfigDriftCredential[]>('/config-drift/credentials')
}

export function saveConfigDriftCredential(payload: {
  id?: string
  name: string
  kind: string
  family?: string | null
  scope?: string | null
  username?: string | null
  secret?: string
}): Promise<ConfigDriftCredential> {
  if (payload.id) {
    const { id, ...rest } = payload
    return api.put<ConfigDriftCredential>(`/config-drift/credentials/${encodeURIComponent(id)}`, rest)
  }
  return api.post<ConfigDriftCredential>('/config-drift/credentials', payload)
}

export function deleteConfigDriftCredential(id: string): Promise<{ status: string }> {
  return api.del<{ status: string }>(`/config-drift/credentials/${encodeURIComponent(id)}`)
}

export function listConfigDriftAssignments(): Promise<ConfigDriftAssignment[]> {
  return api.get<ConfigDriftAssignment[]>('/config-drift/assignments')
}

/** Set (or clear — family null / "none") one device's collector
 *  pick (Q13). The pick is the only thing that decides collection;
 *  the suggestion never creates a row. */
export function setConfigDriftAssignment(deviceId: string, family: string | null): Promise<ConfigDriftAssignment> {
  return api.put<ConfigDriftAssignment>(`/config-drift/assignments/${encodeURIComponent(deviceId)}`, { collector_family: family })
}

/** GET /devices/{id}/config returns {history, total, baselines} —
 *  NOT a bare array, so getPage would unwrap it to []. Unwrap the
 *  {history} body here, at the call site (the listPatchDevices
 *  precedent). */
export async function getDeviceConfigHistory(deviceId: string, params: { skip?: number; limit?: number } = {}): Promise<{ items: DeviceConfigRow[]; total: number | null; baselines: DeviceConfigBaseline[] }> {
  const d = await api.get<{ history?: DeviceConfigRow[]; total?: number; baselines?: DeviceConfigBaseline[] } & Record<string, unknown>>(
    `/devices/${encodeURIComponent(deviceId)}/config${buildQuery(params)}`,
  )
  const items = Array.isArray(d.history) ? d.history : asArray<DeviceConfigRow>(d)
  const total = typeof d.total === 'number' && Number.isFinite(d.total) ? d.total : null
  return { items, total, baselines: Array.isArray(d.baselines) ? d.baselines : [] }
}

export function getDeviceConfig(deviceId: string, configId: string, reveal = false): Promise<DeviceConfigRow> {
  return api.get<DeviceConfigRow>(`/devices/${encodeURIComponent(deviceId)}/config/${encodeURIComponent(configId)}${reveal ? '?reveal=true' : ''}`)
}

/** POST /patch/refresh — refresh advisories for the named products
 *  (empty list = all products in the map). Returns the per-product
 *  outcome; rate-limited server-side. */
export function refreshPatchAdvisories(products?: string[]): Promise<{ products?: Record<string, string> | null; results?: Record<string, string> | null; [key: string]: unknown }> {
  return api.post<{ products?: Record<string, string> | null; results?: Record<string, string> | null; [key: string]: unknown }>('/patch/refresh', {
    products: products ?? [],
  })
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

/** GET /ioc/status — threat-intelligence feed state: whether the
 *  feeds are enabled, how old the cache is, and one row per feed
 *  (last fetched, count, status). */
export function getIocStatus(): Promise<IocStatus> {
  return api.get<IocStatus>('/ioc/status')
}

/** GET /ioc/lookup — check one IP or domain against the local
 *  threat-feed cache. Pass exactly one of `ip` / `domain`. A private
 *  address answers found:false with a note, never an error. */
export function lookupIoc(query: { ip?: string; domain?: string }): Promise<IocLookupResult> {
  return api.get<IocLookupResult>(`/ioc/lookup${buildQuery(query)}`)
}

/** POST /ioc/rotate-token — replace the blocklist token and return
 *  the new one. The caller shows it once (with a copy button) and
 *  never stores it — not in state that survives the page, and never
 *  in localStorage. */
export function rotateIocToken(): Promise<{ token: string }> {
  return api.post<{ token: string }>('/ioc/rotate-token')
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

/* ---------- Report branding templates (1.26.0) ---------- */

/** GET /branding/templates — every template, Default first. */
export function listBrandingTemplates(): Promise<ReportBrandingTemplate[]> {
  return api.get<ReportBrandingTemplate[]>('/branding/templates')
}

/** GET /branding/templates/{id} — one template. */
export function getBrandingTemplate(id: string): Promise<ReportBrandingTemplate> {
  return api.get<ReportBrandingTemplate>(`/branding/templates/${id}`)
}

/** POST /branding/templates — create (settings.edit; max 3 in v1). */
export function createBrandingTemplate(
  body: Record<string, unknown>,
): Promise<ReportBrandingTemplate> {
  return api.post<ReportBrandingTemplate>('/branding/templates', body)
}

/** PUT /branding/templates/{id} — edit (settings.edit). */
export function updateBrandingTemplate(
  id: string,
  body: Record<string, unknown>,
): Promise<ReportBrandingTemplate> {
  return api.put<ReportBrandingTemplate>(`/branding/templates/${id}`, body)
}

/** DELETE /branding/templates/{id} — delete (settings.edit; guarded). */
export function deleteBrandingTemplate(id: string): Promise<{ status: string; id: string }> {
  return api.del<{ status: string; id: string }>(`/branding/templates/${id}`)
}

/** POST /branding/templates/{id}/duplicate — save as copy (settings.edit). */
export function duplicateBrandingTemplate(id: string): Promise<ReportBrandingTemplate> {
  return api.post<ReportBrandingTemplate>(`/branding/templates/${id}/duplicate`)
}

/** POST /branding/templates/{id}/reassign — move its reports (settings.edit). */
export function reassignBrandingTemplate(
  id: string,
  targetTemplateId: string,
): Promise<{ reassigned: number; from: string; to: string }> {
  return api.post<{ reassigned: number; from: string; to: string }>(
    `/branding/templates/${id}/reassign`,
    { target_template_id: targetTemplateId },
  )
}

/** POST /branding/templates/{id}/logo — upload that template's logo (settings.edit). */
export async function uploadTemplateLogo(
  id: string,
  file: File,
): Promise<ReportBrandingTemplate> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${baseURL}/branding/templates/${id}/logo`, {
    method: 'POST',
    headers: headers(),
    body: form,
  })
  return handle<ReportBrandingTemplate>(res)
}

/** DELETE /branding/templates/{id}/logo — remove it (settings.edit). */
export function deleteTemplateLogo(id: string): Promise<ReportBrandingTemplate> {
  return api.del<ReportBrandingTemplate>(`/branding/templates/${id}/logo`)
}

/** GET /branding/templates/{id}/logo as a blob URL for an <img>. */
export async function getTemplateLogoUrl(id: string): Promise<string | null> {
  try {
    const { blob } = await api.download(`/branding/templates/${id}/logo`)
    return URL.createObjectURL(blob)
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------
// 1.10.0 engines (backend/app/api/v1/_engine_factory.py +
// _scan_engine_factory.py).
//
// Route shapes differ between the two factories — do not unify them:
//   table-engines (harvester/amass/whatweb/nikto/gobuster/ffuf/snmp):
//     base /{slug}; runs under /{slug}/runs, import at /{slug}/import,
//     wordlists at /{slug}/wordlists (gobuster/ffuf only).
//   scan-engines (masscan/zmap, rows are Scan):
//     base /{slug}-runs; create takes {targets, ports, rate, banners,
//     exclude}; topology at /{slug}-runs/{id}/topology; handoff takes
//     a JSON body {host?}.
// ---------------------------------------------------------------------

/** Engine slugs, in nav order. */
export const ENGINE_SLUGS = [
  'harvester',
  'masscan',
  'amass',
  'whatweb',
  'nikto',
  'gobuster',
  'ffuf',
  'snmp',
  'zmap',
  'prowler',
  'massdns',
  'subfinder',
] as const

export type EngineSlug = (typeof ENGINE_SLUGS)[number]

/** True for the two scan-table engines (rows are Scan, not EngineRun). */
export function isScanEngine(slug: string): boolean {
  return slug === 'masscan' || slug === 'zmap'
}

/** Wordlist entry (GET /{gobuster|ffuf}/wordlists). */
export interface WordlistInfo {
  name: string
  lines: number
  size: number
  builtin: boolean
}

/** Run-endpoint base for a table engine: /{slug}/runs. */
function tableRunsBase(slug: string): string {
  return `/${slug}/runs`
}

/** Run-endpoint base for a scan engine: /{slug}-runs. */
function scanRunsBase(slug: string): string {
  return `/${slug}-runs`
}

export function listEngineRuns(slug: string, params?: { archived?: boolean; limit?: number; skip?: number; owner?: string; from?: string; to?: string; extra?: Record<string, string> }): Promise<EngineRun[]> {
  // buildQuery already starts with '?' — do not add another one
  // (the old `?${q}` sent "??limit=…" and the backend silently
  // dropped every param, so limit/skip/archived never applied).
  const q = buildQuery({ archived: params?.archived, limit: params?.limit, skip: params?.skip, owner: params?.owner, from: params?.from, to: params?.to, ...(params?.extra ?? {}) })
  return api.get<EngineRun[]>(`${tableRunsBase(slug)}${q}`)
}

export function getEngineRun(slug: string, id: string | number): Promise<EngineRun> {
  return api.get<EngineRun>(`${tableRunsBase(slug)}/${id}`)
}

export function createEngineRun(
  slug: string,
  body: { target: string; options?: Record<string, unknown>; communities?: string[] },
): Promise<EngineRun> {
  // SNMP communities travel as `communities` in the create payload —
  // the backend forwards them only as the transient Celery task arg
  // (never stored in the run row).
  return api.post<EngineRun>(tableRunsBase(slug), body)
}

export function cancelEngineRun(slug: string, id: string | number): Promise<{ status: string; id: string }> {
  return api.post<{ status: string; id: string }>(`${tableRunsBase(slug)}/${id}/cancel`)
}

export function archiveEngineRun(slug: string, id: string | number): Promise<EngineRun> {
  return api.post<EngineRun>(`${tableRunsBase(slug)}/${id}/archive`)
}

export function restoreEngineRun(slug: string, id: string | number): Promise<EngineRun> {
  return api.post<EngineRun>(`${tableRunsBase(slug)}/${id}/restore`)
}

export function deleteEngineRun(slug: string, id: string | number): Promise<{ status: string }> {
  return api.del<{ status: string }>(`${tableRunsBase(slug)}/${id}`)
}

/** Bulk delete table-engine runs (1.10.1): POST /{slug}/runs/bulk-delete
 *  {ids, confirmation: "DELETE"} -> {deleted, ids, skipped, scope}.
 *  Superadmin-only on top of {slug}.delete; pending/running runs in
 *  the selection are skipped, never deleted mid-flight. */
export function bulkDeleteEngineRuns(slug: string, ids: (string | number)[]): Promise<BulkLifecycleResult> {
  return api.post<BulkLifecycleResult>(`${tableRunsBase(slug)}/bulk-delete`, {
    ids,
    confirmation: 'DELETE',
  })
}

/** Server-side paginated results for a table-engine run: the rows
 *  for this page plus the X-Total-Count total (null when the backend
 *  omits the header — callers fall back the way Inventory does).
 *  Same {items, total} shape api.getPage already returns everywhere
 *  else; renamed to rows here so the call site reads plainly. */
export async function listEngineResults(
  slug: string,
  id: string | number,
  params?: { kind?: string; source?: string; search?: string; limit?: number; skip?: number },
): Promise<{ rows: EngineResult[]; total: number | null }> {
  // buildQuery already starts with '?' — see listEngineRuns.
  const q = buildQuery({ kind: params?.kind, source: params?.source, search: params?.search, limit: params?.limit, skip: params?.skip })
  const { items, total } = await api.getPage<EngineResult>(`${tableRunsBase(slug)}/${id}/results${q}`)
  return { rows: items, total }
}

/** Traceroute compare (1.34.0): GET /traceroute/runs/{id}/compare?with={id}.
 *  The diff object shape is the backend's; the results view renders
 *  it flexibly (see compareDiffLines in pages/engines/traceroute.ts). */
export function compareTracerouteRuns(
  id: string | number,
  withId: string | number,
): Promise<unknown> {
  return api.get<unknown>(
    `/traceroute/runs/${encodeURIComponent(String(id))}/compare?with=${encodeURIComponent(String(withId))}`,
  )
}

export function getEngineGraph(slug: string, id: string | number, limit?: number): Promise<EngineGraph> {
  const q = limit ? `?limit=${limit}` : ''
  return api.get<EngineGraph>(`${tableRunsBase(slug)}/${id}/graph${q}`)
}

export function exportEngineRun(slug: string, id: string | number, format: 'csv' | 'json'): Promise<{ blob: Blob; filename: string }> {
  return api.download(`${tableRunsBase(slug)}/${id}/export?format=${format}`)
}

export async function importEngineFile(slug: string, file: File, params?: Record<string, string>): Promise<EngineRun> {
  const form = new FormData()
  form.append('file', file)
  const q = params ? `?${new URLSearchParams(params).toString()}` : ''
  const res = await fetch(`${baseURL}/${slug}/import${q}`, {
    method: 'POST',
    headers: headers(),
    body: form,
  })
  return handle<EngineRun>(res)
}

/** Syslog ingest import (1.18.0): POST /syslog-ingest/import with a
 *  multipart `file` + ?source_id=. Parsed with the same parsers as
 *  live ingestion, aggregated with imported=true. Max 50 MB. */
export async function importSyslogIngestFile(sourceId: string, file: File): Promise<{ source_id: string; filename: string; lines: number; rollups: number; parse_failures: number }> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${baseURL}/syslog-ingest/import?source_id=${encodeURIComponent(sourceId)}`, {
    method: 'POST',
    headers: headers(),
    body: form,
  })
  return handle<{ source_id: string; filename: string; lines: number; rollups: number; parse_failures: number }>(res)
}

/** Harvester / Amass handoff: one-click Nmap scan of a discovered
 *  host's resolved IPs. Returns the created scan id + targets. */
export function scanEngineHost(slug: string, runId: string | number, host: string): Promise<{ scan_id: string; targets: string[] }> {
  return api.post<{ scan_id: string; targets: string[] }>(`${tableRunsBase(slug)}/${runId}/hosts/${encodeURIComponent(host)}/scan`)
}

/** Harvester / Amass handoff: add resolved hosts to the inventory
 *  (untrusted; rogue notification suppressed — see the backend). */
export function addEngineToInventory(slug: string, runId: string | number): Promise<{ added: number; note?: string }> {
  return api.post<{ added: number; note?: string }>(`${tableRunsBase(slug)}/${runId}/add-to-inventory`)
}

/** Subfinder handoff: resolve this run's subdomains with massdns
 *  (bulk). Returns the created massdns run id + host count. */
export function resolveSubfinderWithMassdns(runId: string | number): Promise<{ massdns_run_id: string; hosts: number }> {
  return api.post<{ massdns_run_id: string; hosts: number }>(`/subfinder/runs/${runId}/resolve-with-massdns`)
}

// --- Engine registry + credentials vault (1.14.0) ---

/** One row of GET /engines: the toggle state the nav hides on. */
export interface EngineInfo {
  slug: string
  label: string
  version: string
  kind: string
  group: string
  enabled: boolean
}

/** GET /engines — every registered engine + its Settings toggle. */
export function listEngines(): Promise<EngineInfo[]> {
  return api.get<EngineInfo[]>('/engines')
}

/** One engine credential (GET /engine-credentials): the secret is
 *  always the masked placeholder — it is never returned. */
export interface EngineCredential {
  id: string
  name: string
  kind: 'prowler_aws' | 'prowler_azure' | 'prowler_gcp' | 'subfinder' | 'ssh_password' | 'firewall_api' | 'firewall_paloalto' | 'firewall_fortios' | 'firewall_asa' | 'firewall_ftd' | 'firewall_srx' | 'firewall_checkpoint' | 'firewall_sophos' | 'firewall_sonicwall' | 'firewall_watchguard' | 'firewall_meraki' | 'firewall_pfsense' | 'snmp_v1v2c' | 'snmp_v3' | 'wmi' | 'netexec' | 'bloodhound'
  provider: string
  identifiers: Record<string, string>
  secret: string | null
  fingerprint: string | null
  /** 1.30.1 D4: global (no ref), device (scope_ref = Device id),
   *  group (scope_ref = Tag id), engine (scope_ref_text = slug). */
  scope: string
  scope_ref: string | null
  scope_ref_text: string | null
  last_used_at: string | null
  last_used_ok: boolean | null
  created_by: string | null
  created_at: string | null
}

/** One BloodHound domain (GET /bloodhound/domains, MosNIC 1.33.0):
 *  a domain MosNIC may collect, its domain controller, and the last
 *  collect. Domains are managed from the BloodHound page. */
export interface BloodHoundDomain {
  id: string | number
  domain: string
  dc_host: string | null
  dc_ip: string | null
  scope_default: string | null
  schedule: string | null
  credential_set_id: string | null
  last_collect_at: string | null
  last_object_count: number | null
}

export interface BloodHoundDomainInput {
  domain: string
  dc_host?: string | null
  dc_ip?: string | null
  scope_default?: string | null
  schedule?: string | null
  credential_set_id?: string | null
}

export function listBloodHoundDomains(): Promise<BloodHoundDomain[]> {
  return api.get<BloodHoundDomain[]>('/bloodhound/domains')
}

export function createBloodHoundDomain(body: BloodHoundDomainInput): Promise<BloodHoundDomain> {
  return api.post<BloodHoundDomain>('/bloodhound/domains', body)
}

export function updateBloodHoundDomain(
  id: string | number,
  body: Partial<BloodHoundDomainInput>,
): Promise<BloodHoundDomain> {
  return api.patch<BloodHoundDomain>(`/bloodhound/domains/${encodeURIComponent(String(id))}`, body)
}

export function deleteBloodHoundDomain(id: string | number): Promise<{ status: string }> {
  return api.del<{ status: string }>(`/bloodhound/domains/${encodeURIComponent(String(id))}`)
}

export function listEngineCredentials(): Promise<EngineCredential[]> {
  return api.get<EngineCredential[]>('/engine-credentials')
}

export function createEngineCredential(payload: {
  name: string
  kind: string
  provider?: string
  identifiers?: Record<string, string>
  secret: string
  session_token?: string
  scope?: string
  scope_ref?: string | null
  scope_ref_text?: string | null
}): Promise<EngineCredential> {
  return api.post<EngineCredential>('/engine-credentials', payload)
}

export function updateEngineCredential(id: string, payload: {
  name?: string
  identifiers?: Record<string, string>
  secret?: string
  session_token?: string
  scope?: string
  scope_ref?: string | null
  scope_ref_text?: string | null
}): Promise<EngineCredential> {
  return api.put<EngineCredential>(`/engine-credentials/${id}`, payload)
}

export function deleteEngineCredential(id: string): Promise<{ status: string; id: string }> {
  return api.del<{ status: string; id: string }>(`/engine-credentials/${id}`)
}

/** Start the scanner-queue probe for a credential; poll the row's
 *  last_used_at/last_used_ok for the pass/fail result. */
export function testEngineCredential(id: string): Promise<{ status: string; credential_id: string; task_id: string | null }> {
  return api.post<{ status: string; credential_id: string; task_id: string | null }>(`/engine-credentials/${id}/test`)
}

// --- Scan-table engines (masscan / zmap): rows are Scan. ---

export function listScanEngineRuns(slug: string, params?: { archived?: boolean; limit?: number; skip?: number; owner?: string; from?: string; to?: string }): Promise<Scan[]> {
  // buildQuery already starts with '?' — see listEngineRuns.
  const q = buildQuery({ archived: params?.archived, limit: params?.limit, skip: params?.skip, owner: params?.owner, from: params?.from, to: params?.to })
  return api.get<Scan[]>(`${scanRunsBase(slug)}${q}`)
}

export function getScanEngineRun(slug: string, id: string | number): Promise<Scan> {
  return api.get<Scan>(`${scanRunsBase(slug)}/${id}`)
}

export function createScanEngineRun(
  slug: string,
  body: { targets: string[]; ports?: string; rate?: number | string; banners?: boolean; exclude?: string[] },
): Promise<Scan> {
  // rate is a positive number with NO upper bound (user instruction);
  // the backend validates it is positive and refuses oversized public
  // ranges (1024-host cap on target expansion).
  return api.post<Scan>(scanRunsBase(slug), body)
}

/** POST /{slug}-runs/validate — dry-run target resolution for a
 *  scan engine (masscan/zmap, 1.10.1). Same response shape as
 *  POST /scans/validate (ValidateTargetsResponse): per-entry
 *  resolved IPs + host count, total_hosts, allowed, errors.
 *  Sends no packets; any authenticated role may call it. The run
 *  form's Resolve button builds its preview from this. */
export function validateScanEngineTargets(
  slug: string,
  targets: string[],
  exclude?: string[],
): Promise<ValidateTargetsResponse> {
  return api.post<ValidateTargetsResponse>(`${scanRunsBase(slug)}/validate`, {
    targets,
    exclude: exclude?.length ? exclude : undefined,
  })
}

export function cancelScanEngineRun(slug: string, id: string | number): Promise<{ status: string; id: string }> {
  return api.post<{ status: string; id: string }>(`${scanRunsBase(slug)}/${id}/cancel`)
}

export function restartScanEngineRun(slug: string, id: string | number): Promise<Scan> {
  return api.post<Scan>(`${scanRunsBase(slug)}/${id}/restart`)
}

export function archiveScanEngineRun(slug: string, id: string | number): Promise<Scan> {
  return api.post<Scan>(`${scanRunsBase(slug)}/${id}/archive`)
}

export function restoreScanEngineRun(slug: string, id: string | number): Promise<Scan> {
  return api.post<Scan>(`${scanRunsBase(slug)}/${id}/restore`)
}

export function deleteScanEngineRun(slug: string, id: string | number): Promise<{ status: string }> {
  return api.del<{ status: string }>(`${scanRunsBase(slug)}/${id}`)
}

/** Bulk delete scan-engine runs (1.10.1): POST /{slug}-runs/bulk-delete
 *  {ids, confirmation: "DELETE"} -> {deleted, ids, skipped, scope}.
 *  Superadmin-only on top of {slug}.delete; pending/running runs are
 *  skipped. Only the scan row itself is removed — devices, ports and
 *  other scans are untouched. */
export function bulkDeleteScanEngineRuns(slug: string, ids: (string | number)[]): Promise<BulkLifecycleResult> {
  return api.post<BulkLifecycleResult>(`${scanRunsBase(slug)}/bulk-delete`, {
    ids,
    confirmation: 'DELETE',
  })
}

export function exportScanEngineRun(slug: string, id: string | number, format: 'csv' | 'json'): Promise<{ blob: Blob; filename: string }> {
  return api.download(`${scanRunsBase(slug)}/${id}/export?format=${format}`)
}

export async function importScanEngineFile(slug: string, file: File): Promise<Scan> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${baseURL}/${slug}-runs/import`, {
    method: 'POST',
    headers: headers(),
    body: form,
  })
  return handle<Scan>(res)
}

/** Masscan / ZMap handoff: one-click Nmap service-detection scan of
 *  the run's found host:port pairs (or one host's pairs). Body
 *  {host?} — omitted scans the whole run (union of ports, with an
 *  honest note). */
export function handoffScanEngine(slug: string, runId: string | number, host?: string): Promise<{ scan_id: string; targets: string[]; ports?: number[]; note?: string }> {
  return api.post<{ scan_id: string; targets: string[]; ports?: number[]; note?: string }>(`${scanRunsBase(slug)}/${runId}/handoff-nmap`, { host: host || null })
}

/** Masscan / ZMap topology (host + port nodes, open-port edges). */
export function getScanEngineTopology(slug: string, id: string | number): Promise<EngineGraph> {
  return api.get<EngineGraph>(`${scanRunsBase(slug)}/${id}/topology`)
}

// Wordlists (Gobuster / ffuf): list, upload, download.
export function listWordlists(slug: string): Promise<WordlistInfo[]> {
  return api.get<WordlistInfo[]>(`/${slug}/wordlists`)
}

export async function uploadWordlist(slug: string, file: File): Promise<{ name: string; lines: number; size: number }> {
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(`${baseURL}/${slug}/wordlists`, {
    method: 'POST',
    headers: headers(),
    body: form,
  })
  return handle<{ name: string; lines: number; size: number }>(res)
}

export function downloadWordlist(slug: string, name: string): Promise<{ blob: Blob; filename: string }> {
  return api.download(`/${slug}/wordlists/${encodeURIComponent(name)}`)
}

/* ---------- ARP sync (1.10.7, mac-arp-sync-brief.md) ----------
 * Router prefix /api/v1/arp-sources. Secrets are masked as "********"
 * on read; sending that value back on update keeps the stored secret.
 * Runs are newest first, paginated with the usual limit/skip params.
 * POST /{id}/sync-now returns 409 when a sync is already running
 * for that source. */

export function listArpSources(): Promise<ArpSource[]> {
  return api.get<ArpSource[]>('/arp-sources')
}

export function getArpSource(id: string | number): Promise<ArpSource> {
  return api.get<ArpSource>(`/arp-sources/${id}`)
}

export function createArpSource(body: ArpSourceInput): Promise<ArpSource> {
  return api.post<ArpSource>('/arp-sources', body)
}

export function updateArpSource(id: string | number, body: Partial<ArpSourceInput>): Promise<ArpSource> {
  return api.put<ArpSource>(`/arp-sources/${id}`, body)
}

export function deleteArpSource(id: string | number): Promise<{ status: string }> {
  return api.del<{ status: string }>(`/arp-sources/${id}`)
}

/** Test a source: tries the configured method, reports what it would
 *  return (rows + endpoint form for OPNsense). Writes nothing. */
export function testArpSource(id: string | number): Promise<ArpTestResult> {
  return api.post<ArpTestResult>(`/arp-sources/${id}/test`)
}

/** Run a sync now for one source; returns the run row. 409 when a
 *  sync is already running for this source. */
export function syncArpSourceNow(id: string | number): Promise<ArpSyncRun> {
  return api.post<ArpSyncRun>(`/arp-sources/${id}/sync-now`)
}

/** Run a sync now for every enabled source; returns the run rows. */
export function syncAllArpSources(): Promise<ArpSyncRun[]> {
  return api.post<ArpSyncRun[]>('/arp-sources/sync-all')
}

/** Recent sync runs, newest first. Without source_id, runs for all
 *  sources. Paginated with limit/skip (same convention as the engine
 *  run lists). */
export function listArpRuns(params?: { source_id?: string | number; limit?: number; skip?: number }): Promise<ArpSyncRun[]> {
  const q = new URLSearchParams()
  if (params?.source_id !== undefined && params.source_id !== '') q.set('source_id', String(params.source_id))
  if (params?.limit !== undefined) q.set('limit', String(params.limit))
  if (params?.skip !== undefined) q.set('skip', String(params.skip))
  const suffix = q.toString() ? `?${q.toString()}` : ''
  return api.get<ArpSyncRun[]>(`/arp-sources/runs${suffix}`)
}

/** Recent sync runs with a page total (1.17.11, brief §5.2): the
 *  runs list gained server-side ?status and ?started_from/?started_to
 *  filters, and the page needs X-Total-Count for pagination. */
export function listArpRunsPage(params?: {
  source_id?: string | number
  status?: string
  started_from?: string
  started_to?: string
  limit?: number
  skip?: number
}): Promise<{ items: ArpSyncRun[]; total: number | null }> {
  const q = new URLSearchParams()
  if (params?.source_id) q.set('source_id', String(params.source_id))
  if (params?.status) q.set('status', params.status)
  if (params?.started_from) q.set('started_from', params.started_from)
  if (params?.started_to) q.set('started_to', params.started_to)
  if (params?.limit !== undefined) q.set('limit', String(params.limit))
  if (params?.skip !== undefined) q.set('skip', String(params.skip))
  const suffix = q.toString() ? `?${q.toString()}` : ''
  return api.getPage<ArpSyncRun>(`/arp-sources/runs${suffix}`)
}

/** The entries list (1.17.11, brief §5.1): server-side filters,
 *  newest last_seen_at first, paginated with a page total. */
export function listArpEntries(params?: {
  source_id?: string | number
  q?: string
  mac?: string
  ip?: string
  device_id?: string | number
  interface?: string
  conflict_status?: string
  date_from?: string
  date_to?: string
  limit?: number
  skip?: number
}): Promise<{ items: ArpEntry[]; total: number | null }> {
  const q = new URLSearchParams()
  if (params?.source_id) q.set('source_id', String(params.source_id))
  if (params?.q) q.set('q', params.q)
  if (params?.mac) q.set('mac', params.mac)
  if (params?.ip) q.set('ip', params.ip)
  if (params?.device_id) q.set('device_id', String(params.device_id))
  if (params?.interface) q.set('interface', params.interface)
  if (params?.conflict_status) q.set('conflict_status', params.conflict_status)
  if (params?.date_from) q.set('date_from', params.date_from)
  if (params?.date_to) q.set('date_to', params.date_to)
  if (params?.limit !== undefined) q.set('limit', String(params.limit))
  if (params?.skip !== undefined) q.set('skip', String(params.skip))
  const suffix = q.toString() ? `?${q.toString()}` : ''
  return api.getPage<ArpEntry>(`/arp-sources/entries${suffix}`)
}

/** Distinct interface labels for the entries filter dropdown
 *  (GET /arp-sources/interfaces, 1.16.0). */
export function listArpInterfaces(sourceId?: string | number): Promise<string[]> {
  const suffix = sourceId ? `?source_id=${encodeURIComponent(String(sourceId))}` : ''
  return api.get<string[]>(`/arp-sources/interfaces${suffix}`)
}

/** The live retention value (1.17.11, brief §3.5): sync runs kept
 *  per source. Read here, not from /settings — junior holds
 *  arpsync.view but not settings.view. */
export function getArpRetention(): Promise<{ arp_runs_keep_last: number }> {
  return api.get<{ arp_runs_keep_last: number }>('/arp-sources/retention')
}

/** Scoped purge of ARP entries (1.17.11, brief §4): gated by
 *  purge.run; an unscoped payload is a 400. */
export function purgeArpEntries(body: ArpPurgeIn): Promise<ArpPurgeOut> {
  return api.post<ArpPurgeOut>('/arp-sources/entries/purge', body)
}

/** Scoped purge of sync runs (1.17.11, brief §4): gated by
 *  purge.run; an unscoped payload is a 400. */
export function purgeArpRuns(body: ArpPurgeIn): Promise<ArpPurgeOut> {
  return api.post<ArpPurgeOut>('/arp-sources/runs/purge', body)
}

/** MAC conflicts awaiting a human decision (stored MAC vs the MAC a
 *  source reported for the same IP). Optional source filter (1.17.11). */
export function listArpConflicts(sourceId?: string | number): Promise<ArpConflict[]> {
  const suffix = sourceId ? `?source_id=${encodeURIComponent(String(sourceId))}` : ''
  return api.get<ArpConflict[]>(`/arp-sources/conflicts${suffix}`)
}

/** Resolve one conflict: 'accept' replaces the stored MAC with the
 *  new one; 'keep' keeps the stored MAC and clears the conflict. */
export function resolveArpConflict(
  entryId: string | number,
  action: 'accept' | 'keep',
): Promise<{ status?: string; message?: string | null }> {
  return api.post<{ status?: string; message?: string | null }>(
    `/arp-sources/conflicts/${encodeURIComponent(String(entryId))}/resolve`,
    { action },
  )
}

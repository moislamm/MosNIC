/**
 * Frontend types aligned to the REAL backend API shapes
 * (backend/app/schemas.py + api/v1/*.py, verified 2026-11-28).
 *
 * DeviceOut: ip / os_name / mac_vendor / os_confidence / status 'active'|'inactive'
 * PortOut:   service_name / service_product / service_version
 * /services: {service, count} per row
 * ReportOut: title (not name)
 * /system/health: services map values may be strings ('up'/'down') or
 *   objects ({ok: true}); uptime_seconds / cpu / memory may be absent.
 */

export interface DashboardStats {
  total_devices: number
  active_hosts: number
  total_open_ports: number
  total_services: number
  completed_scans: number
  running_scans: number
  failed_scans: number
  recent_scans: Scan[]
  top_ports: { port: number; count: number }[]
  os_distribution: { os: string; count: number }[]
  /** NOTE: backend counts scans/day here, NOT hosts discovered. The
   *  Dashboard computes hosts-discovered-per-day itself from devices. */
  discovery_trend: { date: string; count: number }[]
  latest_devices: Device[]
}

export interface Scan {
  id: string | number
  /** Not returned by the backend (ScanOut has no name); kept optional
   *  because other pages display s.name when present. */
  name?: string
  /** Lifecycle (backend archive contract): archived scans are hidden
   *  from the default list and shown under the Archived tab. Missing
   *  fields mean "not archived" (older rows / pre-contract data). */
  archived?: boolean
  archived_at?: string | null
  /** Backend returns a list; older code treated it as a string. */
  targets: string | string[]
  /** True when any of the scan's targets is a public address
   *  (backend may report it; the UI shows no public badge any more —
   *  public checks were removed 2026-11-29). */
  has_public_targets?: boolean | null
  /** Stored public-target confirmation, echoed by the backend.
   *  INERT since 2026-11-29 (public checks removed). */
  public_confirmed?: boolean | null
  scan_type?: string
  profile_id?: string | number | null
  profile_name?: string
  status: string
  stage?: string
  /** Plain-language progress note the runner sets while a stage runs
   *  (e.g. "Nuclei: scanning 3 target(s)"). Absent when idle. */
  progress_note?: string | null
  /** Nuclei stage on (ScanOut echoes it; also implied by scan_type vuln). */
  vulnerability_scan?: boolean
  /** Default-credential stage on (ScanOut echoes it). On by default for
   *  vulnerability scans, off otherwise (backend resolves it). */
  default_creds_check?: boolean
  /** Pen-test stages (ScanOut echoes them; all default to off). */
  zap_scan?: boolean
  /** Seed discovery toggles (Alembic 0022, A9): SNMP / CDP / LLDP /
   *  WMI probing on this scan's discovered hosts. All default off. */
  snmp_discovery?: boolean
  cdp_discovery?: boolean
  lldp_discovery?: boolean
  wmi_discovery?: boolean
  metasploit_checks?: boolean
  /** Metasploit tier: 'check' (safe probe) | 'prove' (safe exploit to
   *  confirm) | 'full' (full exploitation incl. sessions). */
  metasploit_mode?: MetasploitMode | null
  /** True only when the user explicitly confirmed a 'prove'/'full' run. */
  metasploit_confirmed?: boolean
  /** The target named in that confirmation (ScanOut echoes it). */
  metasploit_confirm_target?: string | null
  hosts_discovered?: number
  ports_found?: number
  elapsed_seconds?: number
  created_at?: string
  started_at?: string
  finished_at?: string
  error?: string | null
}

export interface ScanCreate {
  targets: string[]
  /** Addresses to leave out of the scan (same formats as targets). */
  exclude?: string[]
  /** Accepted and ignored by the backend since 2026-11-29
   *  (public checks removed); kept for compatibility. */
  public_confirmed?: boolean
  scan_type: string
  profile_id?: string | number | null
  ports?: string
  timing?: string
  os_detection?: boolean
  service_detection?: boolean
  udp_scan?: boolean
  /** Run Nuclei vulnerability checks as part of the scan. Implied when
   *  scan_type is 'vulnerability' (and by the 'vuln' NSE scan type). */
  vulnerability_scan?: boolean
  /** Run the default-credential check (max 3 attempts per service, on
   *  services this scan discovered open). On by default for
   *  vulnerability scans, off otherwise — the backend resolves an
   *  omitted value; sending it explicitly always wins. */
  default_creds_check?: boolean
  /** Run OWASP ZAP (passive + baseline active scan) against discovered
   *  web services. Real backend field (ScanCreate.zap_scan). */
  zap_scan?: boolean
  /** Seed discovery (Alembic 0022, A9): probe SNMP / CDP / LLDP / WMI
   *  on this scan's discovered hosts. All default off; CDP/LLDP read
   *  neighbour tables over SNMP, WMI needs credentials in Settings. */
  snmp_discovery?: boolean
  cdp_discovery?: boolean
  lldp_discovery?: boolean
  wmi_discovery?: boolean
  /** Run Metasploit safe exploitation checks against scanned LAN hosts.
   *  Opt-in, off by default. Real backend field. */
  metasploit_checks?: boolean
  /** Metasploit tier (only meaningful when metasploit_checks is true):
   *  'check' = probe only, changes nothing; 'prove' = safe exploit to
   *  confirm the weakness; 'full' = full exploitation incl. sessions. */
  metasploit_mode?: MetasploitMode
  /** Must be true when metasploit_mode is 'prove' or 'full': the user
   *  explicitly confirmed the tier against the named targets. */
  metasploit_confirmed?: boolean
  /** REQUIRED with metasploit_confirmed for 'prove'/'full' (real
   *  backend: schemas._metasploit_gate 422s without it): the target
   *  the user confirmed — must name one of the scan's targets (exact
   *  match, or an IP inside a target CIDR). */
  metasploit_confirm_target?: string
  name?: string
}

/** Metasploit tier for a scan. 'check' needs no confirmation;
 *  'prove' and 'full' do (see metasploit_confirmed). */
export type MetasploitMode = 'check' | 'prove' | 'full'

export const METASPLOIT_MODES: MetasploitMode[] = ['check', 'prove', 'full']

/** Severity of a Nuclei finding, worst first. */
export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export const SEVERITY_ORDER: FindingSeverity[] = ['critical', 'high', 'medium', 'low', 'info']

/** Where a finding came from. Nuclei is the only source the backend
 *  produces today; 'zap'/'metasploit' arrive with the pen-test contract.
 *  Rows without a source are Nuclei findings (pre-contract data).
 *  'default-creds' rows are written by the default-credential stage
 *  (scanner/default_creds.py, WS-D). ('nse' rows exist server-side too
 *  but have no frontend filter yet — pre-existing gap, out of scope.) */
export type FindingSource = 'nuclei' | 'zap' | 'metasploit' | 'default-creds'

export const FINDING_SOURCES: FindingSource[] = ['nuclei', 'zap', 'metasploit', 'default-creds']

export const SOURCE_LABELS: Record<FindingSource, string> = {
  nuclei: 'Nuclei',
  zap: 'ZAP',
  metasploit: 'Metasploit',
  'default-creds': 'Default credentials',
}

/** One row from GET /findings (FindingOut, exact contract fields). */
export interface Finding {
  id: string | number
  scan_id?: string | number | null
  device_id?: string | number | null
  host?: string | null
  port?: number | null
  protocol?: string | null
  /** Real backend field (FindingOut.source, default 'nuclei').
   *  Rows without a source are treated as 'nuclei'. */
  source?: string | null
  template_id: string
  name: string
  severity: FindingSeverity
  description?: string | null
  matched_at?: string | null
  reference?: string | null
  remediation?: string | null
  /** Plain-language summary of what the finding means / what was
   *  proven (real backend field, FindingOut.plain_summary; REQUIRED
   *  for zap/metasploit rows). Falls back to null — callers then
   *  render `description` plus a proven/not-proven badge. */
  plain_summary?: string | null
  /** --- Enriched vulnerability fields (backend enrichment work, in
   *  progress — NOT yet returned by the API at time of writing, so
   *  every one is optional). A finding with no CVE has no CVSS score;
   *  the UI must say "No CVE — tool severity only", never show a
   *  made-up score. Field names are exactly as specified by the
   *  backend contract: cvss_score (float|null), cvss_severity
   *  (string|null), cve_ids (string list), affected_software
   *  (string|null), remediation_links (URL list). */
  cvss_score?: number | null
  cvss_severity?: string | null
  cve_ids?: string[] | null
  /** CISA KEV (1.7.0): true when any of the finding's CVEs is in the
   *  cached Known Exploited Vulnerabilities feed. */
  kev_exploited?: boolean | null
  affected_software?: string | null
  remediation_links?: string[] | null
  /** Producing module (real backend field): msf module path for
   *  Metasploit, ZAP pluginId for ZAP; Nuclei rows leave it null
   *  (template_id already holds the template id). */
  module?: string | null
  /** Metasploit session that PROVED this finding (real backend field;
   *  null for nuclei/zap and for unproven checks). A non-null
   *  session_id is the proof signal — see findingProven(). */
  session_id?: number | null
  created_at?: string
  /** Lifecycle (backend archive contract); missing means not archived. */
  archived?: boolean
  archived_at?: string | null
}

/** GET /findings/summary — counts by severity (optionally scoped to a
 *  scan_id or device_id). */
export interface FindingsSummary {
  critical: number
  high: number
  medium: number
  low: number
  info: number
  total: number
  /** Per-source counts (real backend field, /findings/summary
   *  `by_source`: {"nuclei": n, "zap": n, "metasploit": n}). The UI
   *  also accepts `sources` or flat nuclei/zap/metasploit keys, so
   *  older responses still work; see summaryBySource(). */
  by_source?: Partial<Record<FindingSource, number>> | null
  sources?: Partial<Record<FindingSource, number>> | null
  nuclei?: number
  zap?: number
  metasploit?: number
  /** Findings carrying a CVE id (reference/description match). */
  with_cve?: number
  /** Top hosts by finding count (at most 10), for the host filter cards. */
  by_host?: { host: string; device_id: string | null; count: number }[]
}

export interface Device {
  id: string | number
  ip: string
  hostname?: string | null
  mac_address?: string | null
  mac_vendor?: string | null
  os_name?: string | null
  os_confidence?: number | null
  status: string // 'active' | 'inactive' | 'unknown'
  /** Rogue device alerts (Alembic 0011): false until an admin or
   *  network admin marks the device trusted. Newly discovered devices
   *  start untrusted ("unknown device"). */
  trusted?: boolean
  /** Device type (A6, Alembic 0020): e.g. server / workstation /
   *  network / printer / iot / mobile / vm / other; null = Unclassified. */
  device_type?: string | null
  /** Asset classification (A10, Alembic 0023): one class per device
   *  (null = Unclassified), set by hand ('manual') or by the
   *  auto-classifier on scan ingest ('auto'). suggested_* is the
   *  classifier's suggestion in suggest-only mode (the default) —
   *  the class it would have picked, without changing the device. */
  asset_class_id?: string | null
  asset_class?: string | null
  classification_source?: 'auto' | 'manual' | string | null
  classification_confidence?: number | null
  suggested_asset_class_id?: string | null
  suggested_asset_class?: string | null
  suggested_confidence?: number | null
  suggested_at?: string | null
  classified_at?: string | null
  /** Seed discovery data (Alembic 0022, A9): SNMP sysDescr/sysName and
   *  WMI operating system / hostname, as read by the seed-discovery
   *  stage. Absent = never discovered via that protocol. */
  snmp_sysdescr?: string | null
  snmp_sysname?: string | null
  snmp_sysobjectid?: string | null
  wmi_os_name?: string | null
  wmi_hostname?: string | null
  /** Added by the backend (DeviceOut.open_ports); absent until then. */
  open_ports?: number | null
  last_seen?: string
  first_seen?: string
  notes?: string | null
  tags?: string[]
  /** Lifecycle (backend archive contract); missing means not archived. */
  archived?: boolean
  archived_at?: string | null
}

export interface DevicePort {
  id?: string | number
  device_id?: string | number
  port: number
  protocol: string
  state: string
  service_name?: string | null
  service_product?: string | null
  service_version?: string | null
  banner?: string | null
  first_seen?: string
  last_seen?: string
}

/** One observed CDP/LLDP neighbour (Alembic 0022, A9). neighbour_ip
 *  may be null (some advertisements carry only a name);
 *  neighbour_device_id is set when the neighbour IP matches a known
 *  device, so the UI can link to it. */
export interface DeviceNeighbour {
  id: string | number
  device_id: string | number
  neighbour_ip?: string | null
  neighbour_name?: string | null
  neighbour_port?: string | null
  local_port?: string | null
  protocol: string // 'cdp' | 'lldp'
  scan_id?: string | number | null
  discovered_at?: string | null
  neighbour_device_id?: string | number | null
}

/** One row from GET /ports (PortOut). No host count is returned; the
 *  Port Explorer derives host lists client-side from the devices list. */
export interface PortRow {
  id?: string | number
  device_id?: string | number
  port: number
  protocol: string
  state: string
  service_name?: string | null
  service_product?: string | null
  service_version?: string | null
  banner?: string | null
}

/** One row from GET /ports/summary: one per (port, protocol, service_name),
 *  count = number of devices with it open, hosts = their IPs. */
export interface PortSummaryRow {
  port: number
  protocol: string
  service_name?: string | null
  count: number
  hosts: string[]
}

/** One host inside a GET /ports/by-port group. */
export interface PortGroupHost {
  device_id: string
  ip: string
  hostname?: string | null
  state: string
  service_product?: string | null
  service_version?: string | null
}

/** One group from GET /ports/by-port: one per (port, protocol,
 *  service_name). host_count is the full distinct-device count even
 *  when hosts is capped by hosts_limit. */
export interface PortGroup {
  port: number
  protocol: string
  service_name?: string | null
  host_count: number
  hosts: PortGroupHost[]
}

export interface PortGroupsResponse {
  groups: PortGroup[]
  total_groups: number
}

export interface DeviceHistoryEvent {
  id?: string | number
  event_type: string
  description: string
  created_at?: string
  port?: number | null
  protocol?: string | null
  old_value?: string | null
  new_value?: string | null
}

/** One row from GET /services: {service, count}. */
export interface ServiceRow {
  service: string
  count: number
}

/** --- WS-B: topology + posture (GET /topology, GET /posture, GET /devices/{id}/posture) --- */

export interface TopologyNode {
  id: string | number
  ip: string
  hostname?: string | null
  os_name?: string | null
  /** OS-detection confidence (0-100), when the backend has it. */
  os_confidence?: number | null
  /** Vendor from the MAC OUI, when known. */
  mac_vendor?: string | null
  /** Inferred device type (backend heuristic — see
   *  backend/app/services/device_type.py). Labelled "inferred" in
   *  the UI, never presented as a scanned fact. */
  device_type?: DeviceType | string | null
  /** Asset class + tags (A10, Alembic 0023) — the device's assigned
   *  class (null = Unclassified) and its free-form tags. */
  asset_class?: string | null
  classification_source?: 'auto' | 'manual' | string | null
  tags?: string[]
  status: string
  subnet: string
  open_ports: number
  score: number
  band: 'good' | 'fair' | 'poor' | 'critical'
}

/** Device types the backend classifier returns (plus 'unknown'). */
export type DeviceType =
  | 'server'
  | 'switch_router'
  | 'printer'
  | 'workstation'
  | 'mobile'
  | 'iot'
  | 'unknown'

export const DEVICE_TYPE_LABELS: Record<DeviceType, string> = {
  server: 'Server',
  switch_router: 'Switch / router',
  printer: 'Printer',
  workstation: 'Workstation',
  mobile: 'Mobile',
  iot: 'IoT',
  unknown: 'Unknown',
}

export interface TopologyEdge {
  from: string | number
  to: string | number
  kind: 'subnet' | 'service'
  label: string
}

export interface TopologyResponse {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  edge_meaning: string
}

export interface PostureBreakdownItem {
  points: number
  reason: string
}

export interface PostureHistoryRow {
  score: number
  computed_at?: string | null
  breakdown: PostureBreakdownItem[]
}

export interface NetworkPosture {
  score: number
  band: 'good' | 'fair' | 'poor' | 'critical'
  device_count: number
  devices: {
    device_id: string
    ip: string
    hostname?: string | null
    os_name?: string | null
    status: string
    score: number
    band: 'good' | 'fair' | 'poor' | 'critical'
    breakdown: PostureBreakdownItem[]
  }[]
  history: PostureHistoryRow[]
  note: string
}

export interface DevicePosture {
  device_id: string
  ip: string
  hostname?: string | null
  score: number
  band: 'good' | 'fair' | 'poor' | 'critical'
  breakdown: PostureBreakdownItem[]
  history: PostureHistoryRow[]
  note: string
}

export interface ScanProfile {
  id: string | number
  name: string
  description?: string | null
  scan_type: string
  ports?: string | null
  timing?: string | null
  os_detection?: boolean
  service_detection?: boolean
  udp_scan?: boolean
  /** Seed discovery defaults (Alembic 0022, A9): scans from this
   *  profile inherit these toggles unless set explicitly. */
  snmp_discovery?: boolean
  cdp_discovery?: boolean
  lldp_discovery?: boolean
  wmi_discovery?: boolean
  is_builtin?: boolean
  /** Lifecycle (backend archive contract); missing means not archived. */
  archived?: boolean
  archived_at?: string | null
}

export interface Schedule {
  id: string | number
  name: string
  targets: string
  profile_id?: string | number | null
  profile_name?: string | null
  schedule_type: string
  cron_expression?: string | null
  interval_minutes?: number | null
  /** A2: local run time "HH:MM" + IANA timezone for daily/weekly/
   *  monthly/once schedules (default Europe/London). */
  run_time?: string | null
  timezone?: string | null
  /** A2: next_run rendered in the schedule's timezone (ISO with offset). */
  next_run_local?: string | null
  enabled: boolean
  next_run?: string | null
  last_run?: string | null
  last_status?: string | null
  /** Seed discovery toggles (Alembic 0022, A9): copied onto every scan
   *  this schedule creates. All default off. */
  snmp_discovery?: boolean
  cdp_discovery?: boolean
  lldp_discovery?: boolean
  wmi_discovery?: boolean
  /** Stored public-target confirmation. INERT since 2026-11-29
   *  (public checks removed). */
  public_confirmed?: boolean | null
  /** Lifecycle (backend archive contract); missing means not archived. */
  archived?: boolean
  archived_at?: string | null
}

export interface ReportItem {
  id: string | number
  title: string
  report_type: string
  scan_id?: string | number | null
  /** Added by the reports rework (backend agent, in progress): one device
   *  the report is scoped to, or null for whole-inventory reports. */
  device_id?: string | number | null
  /** Detail tier: 'executive' | 'senior' | 'junior'. */
  tier?: string | null
  /** Date range the report covers (port-changes / date-scoped reports). */
  date_from?: string | null
  date_to?: string | null
  /** Section keys included in the report. */
  sections?: string[] | null
  /** Minimum finding severity included ('critical'|'high'|'medium'|'all'). */
  min_severity?: string | null
  format?: string | null
  status: string
  created_at?: string
  /** Lifecycle (backend archive contract); missing means not archived. */
  archived?: boolean
  archived_at?: string | null
}

export interface AppUser {
  id: string | number
  username: string
  email?: string | null
  /** Role name (string) on the old backend; the new backend returns the
   *  role object here (see `role_obj`) and the name as `role`. */
  role: string
  /** Role object (new backend): {id, name, description, is_builtin}. */
  role_obj?: Role | null
  /** Role id (new backend); used when changing a user's role. */
  role_id?: string | number | null
  is_active?: boolean
  created_at?: string
  /** TOTP two-factor (Alembic 0015): whether the user has it enabled. */
  totp_enabled?: boolean
}

/** A role from GET /api/v1/roles (also the `role` object on /auth/me). */
export interface Role {
  id: string | number
  name: string
  description?: string | null
  is_builtin?: boolean
  permissions: string[]
  user_count?: number
}

/** One permission entry from GET /api/v1/roles/permissions. */
export interface PermissionCatalogueEntry {
  key: string
  label: string
  description?: string | null
}

/** One group from GET /api/v1/roles/permissions. */
export interface PermissionCatalogueGroup {
  group: string
  permissions: PermissionCatalogueEntry[]
}

export interface RoleCreate {
  name: string
  description?: string
  permissions: string[]
  clone_from?: string | number
}

export interface RoleUpdate {
  name?: string
  description?: string
  permissions?: string[]
}

export interface LogEntry {
  id?: string | number
  timestamp?: string
  level: string
  component?: string | null
  message: string
}

export interface Settings {
  max_concurrent_scans?: number | string
  scan_retention_days?: number | string
  allowed_target_networks?: string
  default_timing?: string
  notifications_enabled?: boolean | string
  /** "true"/"false". INERT since 2026-11-29 (public checks
   *  removed): accepted and stored, gates nothing. */
  allow_public_targets?: boolean | string
  /** Max hosts a single scan may cover (default "1024"). */
  max_scan_hosts?: number | string
  /** DNS search domain for PQDN targets ("" = system search domains). */
  dns_search_domain?: string
  /** DNS server for name-target lookups ("" = system resolver). */
  dns_server?: string
  [key: string]: unknown
}

/** POST /scans/validate — the authoritative answer on a target list. */
export type TargetClassification = 'private' | 'public' | 'cgnat' | 'blocked'
export type TargetKind = 'cidr' | 'ip' | 'range' | 'hostname' | 'pqdn' | 'fqdn' | 'domain' | 'wildcard'

export interface ValidateTargetEntry {
  input: string
  kind: TargetKind
  classification: TargetClassification
  resolved: string[]
  hosts: number
  /** Per-entry reason when the entry is blocked/invalid (if the
   *  backend supplies one). */
  error?: string | null
  /** Name targets: the DNS names that resolved (apex + subdomains
   *  for domain/wildcard), the names tried that did not resolve,
   *  and notes (e.g. apex did not resolve, CT lookup failed). */
  expanded_names?: string[]
  failed_names?: string[]
  notes?: string[]
}

export interface ValidateTargetsResponse {
  entries: ValidateTargetEntry[]
  total_hosts: number
  allowed: boolean
  errors: string[]
  /** Always false since 2026-11-29 (public checks removed);
   *  kept in the contract for compatibility. */
  requires_public_confirmation: boolean
  out_of_scope: string[]
}

/** One row from GET /target-presets (create/update/delete need
 *  network_admin or admin; any authenticated user may list). */
export interface TargetPreset {
  id: string | number
  name: string
  targets: string[] | string
  description?: string | null
  created_at?: string | null
}

export interface NotificationSetting {
  id?: string | number
  channel: string
  event_type: string
  enabled: boolean
  config?: Record<string, unknown> | null
  /** Lifecycle (backend archive contract); missing means not archived. */
  archived?: boolean
  archived_at?: string | null
}

/** Result of a bulk archive/delete call:
 *  POST /{entity}/bulk-archive | /bulk-delete {ids} ->
 *  {archived|deleted, ids, skipped}. `ids` are the ids actually acted
 *  on; `skipped` counts ids the server refused (e.g. a running scan).
 *  Filter-mode calls (Round 2, workstream A1) also return
 *  `scope: "filter"`, `matched` (rows the filter matched, including
 *  skipped ones) and the `filter` that was applied; ids-mode calls
 *  return `scope: "ids"`. */
export interface BulkLifecycleResult {
  archived?: number
  deleted?: number
  ids?: (string | number)[]
  skipped?: number | { id: string; reason: string }[]
  scope?: 'ids' | 'filter'
  matched?: number
  filter?: Record<string, string | number | boolean | undefined | null>
}

/** Result of a purge call: POST /{entity}/purge -> {deleted: N}. */
export interface PurgeResult {
  deleted: number
}

/** Optional filters for a purge call. `older_than_days` is required for
 *  /logs/purge and optional everywhere else; omitting every filter
 *  purges everything in that entity (the UI then demands a typed
 *  PURGE confirmation). */
export interface PurgeParams {
  older_than_days?: number
  status?: string
  archived_only?: boolean
  severity?: string
}

/** A service health value: a plain string ('up'/'down'), or an object
 *  such as {ok: true}, {status: 'ok'}, {healthy: true} or {connected: true}. */
export type ServiceHealthValue =
  | string
  | { ok?: boolean; status?: string; healthy?: boolean; connected?: boolean; [key: string]: unknown }
  | null
  | undefined

export interface DiskInfo {
  total_bytes?: number
  used_bytes?: number
  free_bytes?: number
  free_percent?: number
  total_gb?: number
  free_gb?: number
  used_percent?: number
}

/** Vulnerability-data updater (1.7.0): nightly refresh of Nuclei
 *  templates, Metasploit module cache, CVE/CVSS cache and the CISA
 *  KEV feed. GET /vuln-updates/status. Every nested block is the
 *  last run's per-step summary (or null when that step never ran);
 *  all fields are optional — read tolerantly, like the rest of
 *  this file. */
export interface VulnUpdateStep {
  status?: string | null
  error?: string | null
  /** When this step itself finished (1.8.0) — the per-source
   *  "last updated" time, not the whole run's finish time. */
  completed_at?: string | null
  [key: string]: unknown
}

export interface VulnUpdateRun {
  started_at?: string | null
  finished_at?: string | null
  trigger?: string | null
  triggered_by?: string | null
  status?: string | null
  error?: string | null
  nuclei?: (VulnUpdateStep & {
    before?: { count?: number | null; newest_mtime?: string | null }
    after?: { count?: number | null; newest_mtime?: string | null }
    nuclei_version?: string | null
    nmap?: { version?: string | null; nse_script_count?: number | null }
  }) | null
  metasploit?: (VulnUpdateStep & {
    before?: { version?: string | null; module_total?: number | null }
    after?: { version?: string | null; module_total?: number | null }
    rpc_ok_after?: boolean | null
    reloaded?: boolean | null
    image?: { pinned?: string | null; newest_tag?: string | null; update_available?: boolean | null }
    /** Automatic image update outcome (UPGRADER_CONTRACT.md §12),
     *  written by maybe_update_msf_image — nightly runs and manual
     *  msf-checks both land here. */
    update?: {
      checked_at?: string | null
      running_tag?: string | null
      newest_tag?: string | null
      update_available?: boolean | null
      action?: string | null
      operation_id?: string | null
      snapshot_id?: string | null
      error?: string | null
    } | null
    note?: string | null
  }) | null
  cve_cache?: (VulnUpdateStep & {
    distinct_cves?: number | null
    fetched?: number | null
    already_cached?: number | null
    cache_entries?: number | null
    cache_scored?: number | null
    rate_limited?: boolean | null
  }) | null
  kev?: (VulnUpdateStep & {
    count?: number | null
    fetched_at?: string | null
  }) | null
}

/** One row of the Updates page's "Data & engine updates" table
 *  (1.8.0): a recorded last-updated time, version/count, and status
 *  for one data source or engine. Status is one of: current /
 *  update_available / partial / failed / never_run. `note` explains
 *  how the source updates (e.g. "image rebuild only"); `error` is
 *  the failing step's error when status is "failed". */
export interface DataSourceStatus {
  key?: string | null
  label?: string | null
  last_updated?: string | null
  detail?: string | null
  status?: string | null
  note?: string | null
  error?: string | null
}

export interface VulnUpdateStatus {
  schedule?: string | null
  schedule_note?: string | null
  nvd_api_key_configured?: boolean | null
  running?: boolean | null
  last_run?: VulnUpdateRun | null
  /** Last Metasploit image check (nightly or manual msf-check):
   *  when it ran, the running + newest tags, and what was done —
   *  "already_latest" / "updated_to X" / "deferred" / "failed" /
   *  "check_failed". Null when no image check has run yet. */
  msf_last_check?: {
    checked_at?: string | null
    running_tag?: string | null
    newest_tag?: string | null
    action?: string | null
    operation_id?: string | null
    snapshot_id?: string | null
    error?: string | null
  } | null
  notes?: string[] | null
  /** "Data & engine updates" table (1.8.0): one row per data source
   *  / engine, each a recorded fact from the backend. Absent on
   *  older backends — the page then shows an honest empty state. */
  sources?: DataSourceStatus[] | null
}

/** POST /vuln-updates/msf-check response (queued; the check runs
 *  on the worker and the outcome lands in msf_last_check). */
export interface MsfCheckResult {
  status: string
  detail?: string | null
}

export interface HealthStatus {
  status: string
  database?: ServiceHealthValue
  redis?: ServiceHealthValue
  celery?: ServiceHealthValue
  services?: Record<string, ServiceHealthValue>
  /** Added by the backend; absent on older responses. */
  uptime_seconds?: number | null
  disk?: DiskInfo | null
  cpu_percent?: number | null
  memory_percent?: number | null
  cpu?: { percent?: number | null; usage?: number | null } | number | null
  memory?: { percent?: number | null; used_percent?: number | null } | number | null
  version?: string
}

export interface LiveScanEvent {
  scan_id: string | number
  status: string
  stage?: string
  hosts_discovered?: number
  ports_found?: number
  elapsed_seconds?: number
  live_output?: string
}

/** WS-C: a scheduled emailed report (GET /scheduled-reports).
 *  Weekly: day_of_week 0=Mon..6=Sun, sent ~08:00 UTC. Monthly:
 *  day_of_month 1..31 (clamped to the month's last day). */
export interface ScheduledReport {
  id: string | number
  name: string
  report_type: string
  tier: string
  schedule_type: 'weekly' | 'monthly'
  day_of_week?: number | null
  day_of_month?: number | null
  recipients: string[]
  format: string
  sections?: string[] | null
  enabled: boolean
  last_run?: string | null
  last_status?: string | null
  created_by?: string | null
  created_at?: string
}

export interface ScheduledReportCreate {
  name: string
  report_type: string
  tier: string
  schedule_type: 'weekly' | 'monthly'
  day_of_week?: number | null
  day_of_month?: number | null
  recipients: string[]
  format: string
  sections?: string[] | null
}

/** One attempted send of a scheduled report. */
export interface ReportDelivery {
  id: string | number
  scheduled_report_id: string | number
  report_id?: string | number | null
  sent_at?: string | null
  status: 'sent' | 'failed'
  error?: string | null
  recipients: string[]
}

/** WS-C: an API key (GET /api-keys). The full key is NEVER returned
 *  here — only the prefix, shown so the owner can tell keys apart. */
export interface ApiKey {
  id: string | number
  name: string
  prefix: string
  scopes: string[]
  expires_at?: string | null
  last_used_at?: string | null
  created_at?: string
  revoked: boolean
}

/** POST /api-keys response: the ONLY place the full key appears. */
export interface ApiKeyCreated extends ApiKey {
  api_key: string
}

/** WS-C: a webhook subscription (GET /webhooks). The secret is NEVER
 *  returned — only secret_prefix (first 4 chars + '…'). */
export interface Webhook {
  id: string | number
  name: string
  url: string
  events: string[]
  secret_prefix: string
  enabled: boolean
  created_at?: string
}

/** POST /webhooks response: the ONLY place the full secret appears. */
export interface WebhookCreated extends Webhook {
  secret: string
}

export interface WebhookDelivery {
  id: string | number
  webhook_id: string | number
  event: string
  status_code?: number | null
  response?: string | null
  attempts: number
  created_at?: string
}

/** Events a webhook can subscribe to (backend WEBHOOK_EVENTS). */
export const WEBHOOK_EVENTS = ['scan_completed', 'rogue_device', 'critical_finding', 'pentest_finding'] as const

/** One entry from GET /timeline (WS-A). `type` is one of new_device,
 *  port_opened, port_closed, host_lost, service_changed, os_changed,
 *  new_finding, scan_created, scan_completed, scan_failed. `severity`
 *  is a real value only for findings; history/scan entries carry an
 *  honest label (new_device/host_lost "medium", port_closed "low",
 *  scan_failed "high") or null. */
export interface TimelineEntry {
  id: string | number
  timestamp?: string | null
  type: string
  title: string
  detail?: string | null
  device_id?: string | number | null
  scan_id?: string | number | null
  severity?: string | null
}

/** GET /timeline response: the page of entries plus a period summary
 *  (counts by type in the filtered range). The summary + date filter
 *  is the "state in a period" view — it does NOT reconstruct a
 *  point-in-time inventory snapshot, and the UI says so. */
export interface TimelineResponse {
  entries: TimelineEntry[]
  summary: {
    counts: Record<string, number>
    total: number
    from?: string | null
    to?: string | null
  }
  total: number
}

export const TIMELINE_TYPES = [
  'new_device',
  'port_opened',
  'port_closed',
  'host_lost',
  'service_changed',
  'os_changed',
  'new_finding',
  'scan_created',
  'scan_completed',
  'scan_failed',
] as const

export const TIMELINE_TYPE_LABELS: Record<string, string> = {
  new_device: 'New device',
  port_opened: 'Port opened',
  port_closed: 'Port closed',
  host_lost: 'Host lost',
  service_changed: 'Service changed',
  os_changed: 'OS changed',
  new_finding: 'New finding',
  scan_created: 'Scan started',
  scan_completed: 'Scan completed',
  scan_failed: 'Scan failed',
}

/** External exposure check (WS-D: GET /exposure, POST /exposure/check).
 *  One result per checked port: reachable = the port answered from
 *  inside the network via the internet connection; known_on_lan =
 *  MosNIC already knows the port open on a LAN device; risky = a
 *  service that must never face the internet (Telnet/SMB/RDP/...). */
export interface ExposurePortResult {
  port: number
  protocol: string
  reachable: boolean
  known_on_lan: boolean
  risky: boolean
  service?: string | null
}

export interface ExposureCheck {
  public_ip: string | null
  checked_at?: string | null
  results: ExposurePortResult[]
  warnings: string[]
  caveat: string
  has_check: boolean
}

/* ---------- Safe upgrades (WS-3 frontend) ----------
 * Contract: UPGRADER_CONTRACT.md does NOT exist yet (2026-11-28) —
 * these shapes follow the endpoint list in the workstream brief and
 * are deliberately tolerant (every field optional / alternates) so a
 * small drift in workstream 1's real payloads does not crash the page.
 * Fields the backend may name differently are read with fallbacks in
 * Updates.tsx (see field() helpers there). No fake data: every field
 * absent from the response renders as "—" or an honest empty state. */

export interface AppVersionInfo {
  version?: string | null
  /** Short Alembic revision of the running DB (head). */
  alembic_revision?: string | null
  alembic_head?: string | null
  deployed_at?: string | null
  deployed_date?: string | null
  image_digest?: string | null
  digest?: string | null
  disk_free_bytes?: number | null
  disk_total_bytes?: number | null
  disk?: DiskInfo | null
}

export interface UpdateCheckResult {
  update_available?: boolean | null
  available?: boolean | null
  current_version?: string | null
  latest_version?: string | null
  version?: string | null
  // Pass 2 (2026-11-28): the backend's check returns these — the
  // page used to read latest_version/version only, so it never saw
  // an available update (available_version was ignored).
  available_version?: string | null
  bundle_path?: string | null
  release_notes?: string | null
  notes?: string | null
  checked_at?: string | null
}

export interface UpgradeStepInfo {
  name?: string | null
  step?: string | null
  status?: string | null
  detail?: string | null
}

export interface UpgradeStatus {
  status?: string | null
  state?: string | null
  /** Current step key or plain name. */
  step?: string | null
  current_step?: string | null
  steps?: (string | UpgradeStepInfo)[] | null
  /** Log lines (array) or one block of text. */
  log_lines?: string[] | null
  logs?: string[] | string | null
  output?: string | string[] | null
  from_version?: string | null
  to_version?: string | null
  target_version?: string | null
  error?: string | null
  message?: string | null
  /** Automatic-rollback outcome after a failed upgrade. */
  rollback_status?: string | null
  rolled_back_to?: string | null
  rollback_error?: string | null
  started_at?: string | null
  finished_at?: string | null
  duration_seconds?: number | null
}

export interface UpgradeSnapshot {
  id: string | number
  created_at?: string | null
  version?: string | null
  size_bytes?: number | null
  size?: number | null
  verified?: boolean | null
  created_by?: string | null
  created_by_username?: string | null
}

export interface UpgradeHistoryEntry {
  id?: string | number
  created_at?: string | null
  started_at?: string | null
  finished_at?: string | null
  user?: string | null
  created_by?: string | null
  username?: string | null
  from_version?: string | null
  to_version?: string | null
  result?: string | null
  status?: string | null
  duration_seconds?: number | null
  duration?: number | null
}

/** Direct-upgrader (nginx /upgrader/) status shape — workstream 2's
 *  route; read defensively, only the fields below are used. */
export interface UpgraderDirectStatus {
  status?: string | null
  version?: string | null
  current_version?: string | null
  running?: boolean | null
  snapshots?: UpgradeSnapshot[] | null
  error?: string | null
  message?: string | null
}

/* ---------- Health + Inventory workstream (2026-11-28) ----------
 * GET /system/docker: per-container status + one-shot stats for the
 * MosNIC stack only (mosnic-* + nnic-zap). available=false + error
 * when the Docker socket is not mounted / the daemon is unreachable.
 * GET /devices/groups: group counts under the same filters as
 * GET /devices. */

/** One row from GET /system/docker (backend/app/services/docker_stats.py). */
export interface DockerContainer {
  id: string
  name: string
  image?: string | null
  state?: string | null
  status?: string | null
  started_at?: string | null
  uptime_seconds?: number | null
  restart_count?: number | null
  cpu_percent?: number | null
  memory_usage_bytes?: number | null
  memory_limit_bytes?: number | null
  memory_percent?: number | null
}

export interface DockerStatsResponse {
  available: boolean
  socket_present: boolean
  containers: DockerContainer[]
  error?: string | null
}

/** Group-by keys for the Inventory grouped view (A6: + type, trusted;
 *  A10: + class, tag). */
export type InventoryGroupBy = 'subnet' | 'type' | 'vendor' | 'os' | 'status' | 'trusted' | 'class' | 'tag'

/** --- Asset classification + tagging (A10, Alembic 0023) --- */

/** One asset class: a device has at most one. Built-ins (the 8 seeded
 *  classes) can be renamed but not deleted. */
export interface AssetClass {
  id: string
  name: string
  description?: string | null
  is_builtin: boolean
  device_count?: number
}

/** One free-form tag, with how many devices carry it. */
export interface TagInfo {
  id: string
  name: string
  device_count: number
}

/** GET /scans/resolve-targets: the IPs a tag/class selector resolves to. */
export interface ScanResolveResult {
  tag?: string | null
  asset_class?: string | null
  targets: string[]
  device_count: number
}

/** POST /devices/bulk-classify result. */
export interface BulkClassifyResult {
  classified: number
  ids: (string | number)[]
  skipped: { id: string; reason: string }[]
}

/** GET /classification/settings: how scan ingest treats the
 *  auto-classifier — 'suggest' (default: record a suggestion only)
 *  or 'apply' (set the class, never overriding a manual class). */
export interface ClassificationSettings {
  auto_classification_mode: 'suggest' | 'apply'
}

export interface DeviceGroup {
  key: string
  label: string
  count: number
  /** Second-level breakdown (A6, only when subgroup_by was sent):
   *  subgroups sum to this group's count. */
  subgroups?: DeviceGroup[]
}

export interface DeviceGroupsResponse {
  group_by: InventoryGroupBy
  subgroup_by?: InventoryGroupBy
  groups: DeviceGroup[]
  total: number
}

/** A saved inventory view (A6, Alembic 0020): one user's named
 *  filter set + display preferences. `filters` uses GET /devices
 *  query keys (search/status/os_name/vendor/subnet/trusted/
 *  device_type/group_by/group/subgroup_by/subgroup/sort/archived). */
export interface InventoryView {
  id: string
  name: string
  filters: Record<string, unknown>
  columns?: string[] | null
  density: string
  page_size: number
  created_at?: string | null
  updated_at?: string | null
}

/** Column keys the Inventory column chooser offers (A6). "type" is
 *  the device_type column; "tags" is the A10 tagging plug point;
 *  "class" is the A10 asset-class column. */
export type InventoryColumnKey =
  | 'ip' | 'hostname' | 'type' | 'class' | 'os' | 'mac' | 'status' | 'open_ports'
  | 'score' | 'last_seen' | 'tags' | 'trusted'

/** Suggested device-type labels for the Edit modal (A6). */
export const DEVICE_TYPES = ['server', 'workstation', 'network', 'printer', 'iot', 'mobile', 'vm', 'other'] as const

/* ---------- Scan-list upload + external watchlist (2026-11-28) ----------
 * POST /scans/targets/upload and POST /watchlist/refresh share the
 * TargetListResult shape: accepted targets (passed the same scope
 * rules as typed targets), rejected lines with per-line reasons,
 * total_hosts counting accepted targets only. A failed watchlist
 * fetch is a 502 from the backend, never an empty success. */

/** One rejected line from an uploaded list / watchlist. */
export interface WatchlistRejectedLine {
  line: number
  input: string
  reason: string
}

export interface TargetListResult {
  accepted: string[]
  rejected: WatchlistRejectedLine[]
  total_hosts: number
  requires_public_confirmation: boolean
  allowed: boolean
  errors: string[]
  over_limit: boolean
}

/** POST /scans/targets/upload response. */
export interface ScanListUploadResult extends TargetListResult {
  filename: string
  lines_read: number
}

/** POST /watchlist/refresh response. */
export interface WatchlistRefreshResult extends TargetListResult {
  source: string
  fetched_at: string | null
  lines_read: number
  success: boolean
}

/** GET /watchlist response: configured sources + last-fetch metadata
 *  + the cached last validated accepted targets (no re-fetch on read). */
export interface WatchlistStatus {
  url: string
  file_path: string
  last_source: string
  last_fetched: string | null
  last_accepted: number
  last_rejected: number
  last_error: string
  targets: string[]
}

/** GET/PUT /branding — report branding / customisation (Round 2 A7).
 *  `sections` maps a report type to the sections shown by default for
 *  that type (an explicit per-report `sections` list still wins).
 *  `logo_pdf_supported` is false for SVG logos: they show on screen
 *  but reportlab cannot embed them in a PDF. */
export interface ReportBranding {
  org_name: string
  header_text: string
  footer_text: string
  accent_color: string
  sections: Record<string, string[]>
  logo: string
  logo_url: string | null
  logo_pdf_supported: boolean
}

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
  /** NOTE: the backend counts devices first_seen/day here (1.13.0) —
   *  this is the series the "Hosts discovered" chart plots. */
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
  /** Name targets (1.10.1): the IPs the typed targets resolved to
   *  at creation time (CIDR/range verbatim, names replaced by
   *  their resolved IPs). Returned by the masscan/ZMap run
   *  endpoints (_scan_out); null on rows created before the
   *  expansion was stored. */
  expanded_targets?: string[] | null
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
  nuclei_full_mode?: boolean
  nuclei_full_confirmed?: boolean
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
  /** Per-user visibility (1.21.0): who ran the scan, and their
   *  display name ("—" for NULL, "deleted user" where the id no
   *  longer resolves). */
  created_by?: string | null
  owner_username?: string | null
  started_at?: string
  finished_at?: string
  error?: string | null
  /** Ports scanned ("1-1024" / "22"), echoed by the backend
   *  _scan_out for masscan/ZMap runs; needed for the running-run
   *  duration estimate (absent on older scan rows). */
  ports?: string | null
  /** Masscan / ZMap (Alembic 0027, 1.10.0): rate used, whether
   *  banners were grabbed (masscan only), and the raw tool output
   *  (JSON) stored on the row for export. */
  masscan_rate?: number | null
  masscan_banners?: boolean
  masscan_output?: string | null
}

/** 1.10.0 engine runs (backend/app/models.py generic run tables):
 *  one run per theHarvester / Amass / WhatWeb / Nikto / Gobuster /
 *  ffuf / SNMP invocation. Masscan and ZMap reuse Scan instead. */
export interface EngineRun {
  id: string
  target: string
  options?: Record<string, unknown>
  status: string
  stage?: string | null
  /** Plain-language progress note the runner sets while a step runs. */
  progress_note?: string | null
  error?: string | null
  emails_found?: number
  hosts_found?: number
  ips_found?: number
  results_count?: number
  archived?: boolean
  archived_at?: string | null
  created_by?: string | null
  /** Per-user visibility (1.21.0): the owner's display name
   *  ("—" for NULL, "deleted user" where the id no longer resolves). */
  owner_username?: string | null
  created_at?: string
  started_at?: string | null
  ended_at?: string | null
  elapsed_seconds?: number | null
}

export interface EngineResult {
  id?: string | number
  run_id?: string
  kind: string
  value: string
  source?: string | null
  /** Per-result detail (resolved IPs, plugin values, status codes,
   *  OIDs, ports...). SNMP community strings are NEVER in here —
   *  only a sha256 fingerprint. */
  extra?: Record<string, unknown> | null
  created_at?: string
}

/** Engine graph (backend/app/services/engine_graph.py): nodes carry
 *  the backend's colour/radius; edges carry from/to (not
 *  source/target) — EnginePage maps them onto ForceGraph's shape. */
export interface EngineGraphNode {
  id: string
  kind: string
  label: string
  sublabel?: string | null
  source?: string | null
  device_type: string
  color: string
  radius: number
}

export interface EngineGraphEdge {
  id: string
  from: string
  to: string
  kind: string
  label: string
}

export interface EngineGraph {
  nodes: EngineGraphNode[]
  edges: EngineGraphEdge[]
  total_nodes: number
  total_edges: number
  truncated: boolean
  edge_meaning?: string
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
  nuclei_full_mode?: boolean
  nuclei_full_confirmed?: boolean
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
 *  but have no frontend filter yet — pre-existing gap, out of scope.)
 *  'misp-ioc' rows are written by the nightly threat-intelligence
 *  step (1.23.0): an address in MosNIC's own data that a public
 *  threat feed lists as known bad. */
export type FindingSource = 'nuclei' | 'zap' | 'metasploit' | 'default-creds' | 'misp-ioc'

export const FINDING_SOURCES: FindingSource[] = ['nuclei', 'zap', 'metasploit', 'default-creds', 'misp-ioc']

export const SOURCE_LABELS: Record<FindingSource, string> = {
  nuclei: 'Nuclei',
  zap: 'ZAP',
  metasploit: 'Metasploit',
  'default-creds': 'Default credentials',
  'misp-ioc': 'Known bad addresses',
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
  full_mode?: boolean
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
  full_mode?: number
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
  /** Patch status (1.28.0): the device's worst patch state
   *  (vulnerable-kev / vulnerable / ok / unknown / not-covered),
   *  computed by the backend from the version signals it holds.
   *  Absent = not judged (no signals or the backend has not
   *  landed the field yet) — never read as "up to date". */
  patch_state?: string | null
  /** Inventory columns (1.17.12, §6.2): the latest ARP entry for the
   *  device's IP, bulk-joined by GET /devices — null when no entry
   *  has ever synced for this IP. */
  arp_source?: string | null
  arp_last_seen?: string | null
  arp_interface?: string | null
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
  /** 1.29.0 Config drift: open drift findings for the device + worst
   *  open severity (null = none open). Present only for
   *  config_drift.view holders; omitted otherwise. Display-only —
   *  drift never feeds the posture score. */
  drift_open?: number
  drift_worst?: string | null
  // 1.35.11 flexible display enrichment (bounded server aggregates).
  type?: string
  mac_address?: string | null
  vendor?: string | null
  manufacturer?: string | null
  first_seen?: string | null
  last_seen?: string | null
  last_discovery_at?: string | null
  discovery_status?: string | null
  site?: string | null
  site_source?: string | null
  ports?: { port: number; protocol?: string; service_name?: string | null;
            service_product?: string | null; service_version?: string | null }[]
  ports_truncated?: boolean
  services?: string[]
  services_truncated?: boolean
  interface_count?: number
  vlans?: number[]
  sources?: string[]
  scans?: { id: string; scan_type?: string | null; status?: string | null;
            profile?: string | null; started_at?: string | null;
            completed_at?: string | null; observed_at?: string | null }[]
  latest_scan_id?: string | null
  latest_scan_type?: string | null
  latest_scan_profile?: string | null
  latest_scan_at?: string | null
  vulnerability_count?: number
  vulnerability_counts?: Record<string, number>
  vulnerability_worst?: string | null
  cve_ids?: string[]
  cve_ids_truncated?: boolean
  kev_available?: boolean
  kev_count?: number
  kev_cve_ids?: string[]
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
  kind: 'subnet' | 'service' | 'neighbour' | 'flow' | string
  label: string
}

export interface TopologyDisplayFacet {
  values: { value: string; count: number }[]
  total_values: number
  truncated: boolean
}

export interface TopologyResponse {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  edge_meaning: string
  view?: string
  display?: {
    facets: Record<string, TopologyDisplayFacet>
    totals: { devices: number; edges: number; vulnerable_devices: number;
              kev_devices: number; kev_available: boolean }
    caps: Record<string, number>
    truncated: Record<string, boolean>
  }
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
  /** Engine scope (1.10.1): the engine slug + run id this report
   *  covers, or null for a non-engine report. */
  engine?: string | null
  engine_run_id?: string | number | null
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
  /** Branding template (1.26.0): the template this report was
   *  generated with (the Default when none was picked). */
  template_id?: string | null
  /** Per-user visibility (1.21.0): who generated the report, and
   *  their display name ("—" for NULL, "deleted user" where the id
   *  no longer resolves). */
  created_by?: string | null
  owner_username?: string | null
  /** Lifecycle (backend archive contract); missing means not archived. */
  archived?: boolean
  archived_at?: string | null
}

/** Report charts (1.17.16): GET /api/v1/reports/{id}/charts. One
 *  entry per chart section the report's resolved sections include,
 *  in render order. `values` is null for grouped/stacked charts
 *  (read `series` instead); `empty` is the §7 sentence when there is
 *  nothing to draw, and the renderers show it instead of a chart. */
export interface ReportChartSeries {
  name: string
  values: number[]
}

export interface ReportChart {
  key: string
  title: string
  kind: 'bar' | 'pie' | 'donut' | 'line' | 'grouped' | 'stacked'
  labels: string[]
  values: number[] | null
  series: ReportChartSeries[] | null
  colours: string[]
  caption: string
  empty: string | null
}

/** Global search (1.17.0): GET /api/v1/search?q=. One response with
 *  all six groups in fixed order; a group with no matches (or no
 *  permission) is absent, never empty. `total` is the full match
 *  count for the kind; `results` is capped at 5 per data kind. */
export interface SearchResultItem {
  title: string
  subtitle?: string
  /** Route to open. For a setting result this is the settings page;
   *  combine with `anchor` as `#section-<anchor>`. */
  to: string
  /** Settings only: the section/card id (without the `section-` prefix). */
  anchor?: string
}

export interface SearchGroup {
  kind: 'page' | 'setting' | 'device' | 'scan' | 'finding' | 'report'
  label: string
  total: number
  results: SearchResultItem[]
  /** Data kinds only, and only when total > 5. */
  show_all?: { label: string; to: string }
}

export interface SearchResponse {
  query: string
  groups: SearchGroup[]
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
  /** Last successful login (1.20.0): ISO 8601 UTC, or null if the user has never logged in. */
  last_login_at?: string | null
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
  /** Patch advisories step (1.28.0): the nightly refresh_patch_advisories
   *  step. Per-product outcome lives in `products` when the backend
   *  records it; all fields optional — read tolerantly. */
  patch?: (VulnUpdateStep & {
    products?: string[] | null
    products_refreshed?: number | null
    products_covered?: number | null
    advisories_cached?: number | null
    devices_judged?: number | null
    outcomes?: Record<string, string> | null
  }) | null
  /** SSH collector step (1.28.0): the last SSH run's outcome as
   *  recorded by the nightly status payload, when the backend
   *  exposes it. The Updates page falls back to the engine run
   *  list when this is absent. */
  ssh?: (VulnUpdateStep & {
    hosts_collected?: number | null
    failures?: number | null
    hosts_failed?: number | null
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
  /** Patch advisories (1.28.0): the top-level patch block the
   *  status payload carries when the backend exposes it — products
   *  covered, advisories cached, last/next refresh, NVD spacing.
   *  All fields optional; the Updates page reads tolerantly and
   *  falls back to last_run.patch when this block is absent. */
  patch?: {
    products_covered?: string[] | null
    products_refreshed?: string[] | null
    advisories_cached?: number | null
    last_refresh?: string | null
    next_refresh?: string | null
    nvd_spacing_seconds?: number | null
    nvd_spacing_with_key_seconds?: number | null
    enabled?: boolean | null
    status?: string | null
    error?: string | null
    [key: string]: unknown
  } | null
}

/** Patch and update tracking (1.28.0) — GET /api/v1/patch/*. The
 *  five states, worst first: vulnerable-kev > vulnerable > ok >
 *  unknown > not-covered. "ok" means "no known vulnerabilities for
 *  this version" — never "up to date". */
export type PatchState = 'vulnerable-kev' | 'vulnerable' | 'ok' | 'unknown' | 'not-covered'

export const PATCH_STATES: PatchState[] = ['vulnerable-kev', 'vulnerable', 'ok', 'unknown', 'not-covered']

export const PATCH_STATE_LABELS: Record<PatchState, string> = {
  'vulnerable-kev': 'Vulnerable (known exploited)',
  vulnerable: 'Vulnerable',
  ok: 'No known vulnerabilities',
  unknown: 'Unknown',
  'not-covered': 'Not covered',
}

/** 1.29.0 Config drift states (worst open drift severity per device,
 *  plus 'none' for no open drift finding). Mirrors PATCH_STATES. */
export type DriftState = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'none'

export const DRIFT_STATES: DriftState[] = ['critical', 'high', 'medium', 'low', 'info', 'none']

export const DRIFT_STATE_LABELS: Record<DriftState, string> = {
  critical: 'Critical drift',
  high: 'High drift',
  medium: 'Medium drift',
  low: 'Low drift',
  info: 'Info drift',
  none: 'No drift',
}

export const PATCH_STATE_DESCRIPTIONS: Record<PatchState, string> = {
  'vulnerable-kev': 'A CVE in the CISA known-exploited list affects this version.',
  vulnerable: 'A High or Critical CVE affects this version.',
  ok: 'No known vulnerabilities for this version.',
  unknown: 'No version collected, or the version could not be read.',
  'not-covered': 'This product is outside the versions MosNIC tracks.',
}

/** Where one version signal came from — a collector proved it
 *  (wmi / ssh) or a scan guessed at it (snmp / nmap / whatweb). */
export type PatchSource = 'wmi' | 'ssh' | 'snmp' | 'nmap' | 'whatweb'

export const PATCH_SOURCE_LABELS: Record<string, string> = {
  wmi: 'WMI',
  ssh: 'SSH',
  snmp: 'SNMP',
  nmap: 'Nmap',
  whatweb: 'WhatWeb',
}

export interface PatchCve {
  id: string
  cvss?: number | null
  band?: string | null
  kev?: boolean | null
  fixed_in?: string | null
  nvd?: string | null
  also_found_by?: string | null
  [key: string]: unknown
}

export interface PatchSignal {
  product: string
  label?: string | null
  raw?: string | null
  parsed?: string | null
  state: string
  source?: string | null
  run_id?: string | null
  reason?: string | null
  cves?: PatchCve[] | null
  [key: string]: unknown
}

export interface PatchDevice {
  device_id: string
  ip?: string | null
  hostname?: string | null
  state: string
  signals?: PatchSignal[] | null
  advisories_as_of?: string | null
  advisories_cached?: boolean | null
  [key: string]: unknown
}

export interface PatchSummary {
  counts?: Record<string, number> | null
  devices_with_signals?: number | null
  devices_total?: number | null
  products_covered?: string[] | null
  advisories_as_of?: string | null
  advisories_cached?: boolean | null
  status?: string | null
  [key: string]: unknown
}

/** Config drift (1.29.0) — GET /config-drift. One row per drift
 *  finding; change_summary is plain words, diff_text (on the detail
 *  endpoint) is the redacted unified diff — secret values are never
 *  in either. */
export interface ConfigDriftFinding {
  id: string
  device_id?: string | null
  device?: string | null
  device_config_id?: string | null
  severity: string
  change_summary?: string | null
  status: string
  dismiss_reason?: string | null
  first_seen?: string | null
  last_seen?: string | null
  created_at?: string | null
  created_by?: string | null
  diff_text?: string | null
  scored_parts?: Record<string, unknown> | null
  [key: string]: unknown
}

/** One row of GET /config-drift/devices — per-device drift status
 *  (§10 table). collector_family is Mo's per-device pick (Q13);
 *  suggestion is the discovery-data pre-fill, never a decision. */
export interface ConfigDriftDevice {
  device_id: string
  ip?: string | null
  hostname?: string | null
  collector_family?: string | null
  method?: string | null
  suggestion?: string | null
  last_collected_at?: string | null
  config_hash?: string | null
  collection_status?: string | null
  baseline?: string | null
  open_counts?: Record<string, number> | null
  [key: string]: unknown
}

export interface ConfigDriftRun {
  id: string
  status: string
  triggered_by?: string | null
  device_id?: string | null
  started_at?: string | null
  ended_at?: string | null
  devices_checked?: number | null
  devices_drifted?: number | null
  devices_failed?: number | null
  findings_created?: number | null
  note?: string | null
  error?: string | null
  created_by?: string | null
  [key: string]: unknown
}

export interface ConfigDriftFamily {
  key: string
  label: string
  transport: string
  method: string
  collector_registered?: boolean | null
  [key: string]: unknown
}

/** A dedicated config-credential row (§5.4 Option A). The secret is
 *  masked on read ("********") — the fingerprint is the only
 *  identifying value the UI ever sees. */
export interface ConfigDriftCredential {
  id: string
  name: string
  kind: string
  family?: string | null
  scope?: string | null
  username?: string | null
  secret?: string | null
  fingerprint?: string | null
  last_used_at?: string | null
  last_failed_at?: string | null
  created_at?: string | null
  [key: string]: unknown
}

export interface ConfigDriftAssignment {
  device_id: string
  device?: string | null
  ip?: string | null
  hostname?: string | null
  device_type?: string | null
  mac_vendor?: string | null
  collector_family?: string | null
  method?: string | null
  suggestion?: string | null
  [key: string]: unknown
}

export interface ConfigDriftGolden {
  rule_sets?: Record<string, string[]> | null
  baselines?: {
    device_id: string
    device?: string | null
    golden_rule_set?: string | null
    baseline_hash?: string | null
    approved?: boolean | null
    approved_at?: string | null
  }[] | null
  [key: string]: unknown
}

/** One stored config copy — GET /devices/{id}/config/{config_id}.
 *  The response carries `config` (masked clean config by default;
 *  full raw only with ?reveal=true, superadmin-only) + `masked`. */
export interface DeviceConfigRow {
  id: string
  collector_family?: string | null
  collected_at?: string | null
  config_hash?: string | null
  collection_status?: string | null
  collection_error?: string | null
  source_scope?: string | null
  normaliser_version?: number | null
  config?: string | null
  masked?: boolean | null
  [key: string]: unknown
}

export interface DeviceConfigBaseline {
  baseline_type: string
  baseline_hash?: string | null
  approved_at?: string | null
  approved?: boolean | null
  golden_rule_set?: string | null
  [key: string]: unknown
}

/** POST /vuln-updates/msf-check response (queued; the check runs
 *  on the worker and the outcome lands in msf_last_check). */
export interface MsfCheckResult {
  status: string
  detail?: string | null
}

/** Threat-intelligence feeds (1.23.0) — GET /ioc/status. One row
 *  per feed: when it was last fetched, how many known-bad addresses
 *  it holds, and whether it is current. `status` is one of current /
 *  failed / never_run / stale; `note` / `error` explain a stale or
 *  failed feed in plain words. */
export interface IocFeedStatus {
  key?: string | null
  label?: string | null
  fetched_at?: string | null
  count?: number | null
  status?: string | null
  note?: string | null
  error?: string | null
}

export interface IocStatus {
  enabled?: boolean | null
  cache_age_seconds?: number | null
  feeds?: IocFeedStatus[] | null
}

/** One match from GET /ioc/lookup — an address or domain the local
 *  threat-feed cache lists as known bad. `context` is the plain-words
 *  background the feed gives (malware family, campaign, what the
 *  feed lists it as); the raw feed wording is never shown. */
export interface IocMatch {
  value?: string | null
  type?: string | null
  feeds?: string[] | null
  first_seen?: string | null
  last_seen?: string | null
  context?: {
    family?: string | null
    campaign?: string | null
    event_info?: string | null
  } | null
  severity?: string | null
}

/** GET /ioc/lookup — `found` false with a `note` for a private
 *  address (never matched, never an error) or a clean address. */
export interface IocLookupResult {
  found?: boolean | null
  matches?: IocMatch[] | null
  note?: string | null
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
  /** Engine scope (1.10.1): the engine slug + run id this schedule
   *  covers, or null for a non-engine schedule. */
  engine?: string | null
  engine_run_id?: string | number | null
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
  /** Engine scope (1.10.1): engine slug + run id, given together. */
  engine?: string | null
  engine_run_id?: string | null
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

/** 1.18.0 syslog ingest (INBOUND log collection — the receiver).
 *  Shapes mirror backend/app/api/v1/syslog_ingest.py exactly. */
export interface SyslogIngestSource {
  id: string
  name: string
  kind: 'opnsense' | 'generic' | 'pfsense' | 'suricata' | 'aegis' | 'unbound'
  host: string | null
  allowed_sender: string
  protocol: 'udp' | 'tcp' | 'tls'
  format: 'auto' | 'rfc3164' | 'rfc5424' | 'cef' | 'json'
  owned_networks: unknown
  tls_client_fingerprint: string | null
  // 1.30.1 D5: the per-source cap field was deleted here.
  enabled: boolean
  status: 'ok' | 'silent' | 'throttled' | 'quarantined' | 'never'
  last_seen_at: string | null
  messages_received: number
  last_error: string | null
  created_by: string | null
  created_at: string | null
}

export interface SyslogIngestStatus {
  enabled: boolean
  receiver: {
    alive: boolean
    listeners: string[] | null
    received: number | null
    dropped: number | null
    dropped_unknown_sender: number | null
    queue_depth: number | null
    at: string | null
  }
  last_aggregation: Record<string, unknown>
  disk_guard: Record<string, unknown>
  config_version: number | null
  sources: SyslogIngestSource[]
  parser_version: string
}

export interface SyslogIngestOverview {
  hours: number
  series: { hour: string; count: number }[]
  top_talkers: { src_ip: string; ownership: string; device_id: string | null; device_hostname: string | null; count: number }[]
  actions: { action: string; count: number }[]
  dst_ports: { dst_port: number | null; count: number }[]
  ownership: { ownership: string; count: number }[]
  pending_reviews: number
  active_alerts: number
  dns_note: string
}

export interface SyslogIngestRollup {
  id: string
  source_id: string
  minute: string
  src_ip: string
  dst_ip: string | null
  dst_port: number | null
  action: string | null
  protocol: string | null
  ownership: string
  device_id: string | null
  device_hostname: string | null
  count: number
  bytes: number
  first_seen: string | null
  last_seen: string | null
  sample_msg: string | null
  extra: Record<string, unknown> | null
  imported: boolean
}

export interface SyslogIngestAlert {
  id: string
  source_id: string | null
  kind: 'rate' | 'flood' | 'silent' | 'parse_failures' | 'receiver_down'
  src_ip: string | null
  threshold: number | null
  observed: number | null
  started_at: string | null
  ended_at: string | null
  notified_at: string | null
  status: 'active' | 'acknowledged'
  created_at: string | null
}

export interface SyslogIngestReview {
  id: string
  kind: 'owned_no_device' | 'external_in_owned_range' | 'trusted_device_hammering'
  src_ip: string
  detail: Record<string, unknown> | null
  status: 'pending' | 'accepted' | 'dismissed'
  decided_by: string | null
  decided_at: string | null
  created_at: string | null
}

/** 1.12.0 syslog / SIEM: one destination (GET /syslog/destinations).
 *  The TLS CA bundle is NEVER returned — only has_ca_cert. */
export interface SyslogDestination {
  id: string | number
  name: string
  host: string
  port: number
  protocol: 'udp' | 'tcp' | 'tls'
  format: 'rfc3164' | 'rfc5424' | 'cef' | 'json'
  facility: number
  tls_verify: 'verify' | 'verify_custom_ca' | 'insecure'
  has_ca_cert: boolean
  channels: string[]
  categories: string[]
  enabled: boolean
  created_at?: string
  status?: SyslogDestinationStatus
}

export interface SyslogDestinationStatus {
  state: 'ok' | 'failing' | 'degraded' | 'disabled'
  last_sent_at?: string | null
  last_error?: string | null
  sent_24h: number
  failed_24h: number
  pending: number
  consecutive_failures: number
}

export interface SyslogDelivery {
  id: string | number
  destination_id: string | number
  event: string
  format?: string | null
  transport?: string | null
  status: 'queued' | 'sent' | 'failed'
  attempts: number
  error?: string | null
  created_at?: string
  updated_at?: string
}

export interface SyslogStatus {
  enabled: boolean
  hostname: string
  max_queued: number
  destinations: Array<{
    id: string | number
    name: string
    enabled: boolean
    state: string
    last_sent_at?: string | null
    last_error?: string | null
    sent_24h: number
    failed_24h: number
    pending: number
    consecutive_failures: number
  }>
}

/** Syslog protocols / formats / channels / categories (backend
 *  SYSLOG_PROTOCOLS / SYSLOG_FORMATS / SYSLOG_CHANNELS /
 *  SYSLOG_CATEGORIES). */
export const SYSLOG_PROTOCOLS = ['udp', 'tcp', 'tls'] as const
export const SYSLOG_FORMATS = ['rfc3164', 'rfc5424', 'cef', 'json'] as const
export const SYSLOG_CHANNELS = ['events', 'audit'] as const
export const SYSLOG_CATEGORIES = ['event', 'audit', 'auth', 'config', 'scans', 'inventory', 'users', 'system'] as const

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
 *  A10: + class, tag; 1.28.0: + patch — group by patch state). */
export type InventoryGroupBy = 'subnet' | 'type' | 'vendor' | 'os' | 'status' | 'trusted' | 'class' | 'tag' | 'patch' | 'drift'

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

/** GET /devices/suggestions/review: one row per still-unclassified
 *  device with a suggested class. `agrees` is the 1.10.5 agree-rule:
 *  the derived device_type and the suggested class are the agreeing
 *  pair (two independent signals), so the suggestion may be applied.
 *  A row that disagrees stays unclassified for the user to decide. */
export interface SuggestionReview {
  device_id: string
  ip: string
  hostname: string | null
  device_type: string | null
  suggested_asset_class: string | null
  suggested_confidence: number | null
  agrees: boolean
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

/** Column keys the Inventory column chooser offers (1.17.12). The
 *  registry is server-side (GET /inventory/columns); this type is
 *  the client-side mirror of it. The retired combined `mac` key is
 *  gone — `mac_address` and `mac_vendor` are separate toggles. */
export type InventoryColumnKey =
  | 'ip' | 'hostname' | 'first_seen' | 'notes' | 'os'
  | 'mac_address' | 'mac_vendor' | 'mac_source' | 'arp_last_seen' | 'arp_interface'
  | 'snmp' | 'wmi'
  | 'findings' | 'resolved_names' | 'subdomains'
  | 'score' | 'status' | 'trusted'
  | 'type' | 'class' | 'tags'
  | 'open_ports' | 'last_seen'

/** One row of GET /inventory/columns: a registry entry with the
 *  caller's availability folded in. Entries the caller's role may
 *  not see are absent from the response entirely (D10). */
export interface ColumnDefinition {
  key: InventoryColumnKey
  label: string
  group: string
  permission: string
  sort: string | null
  requires: string[]
  available: boolean
  unavailable_reason: string | null
}

/** One row of GET /devices/aggregates: the batched per-device
 *  aggregates for the Inventory columns. A field is null when the
 *  caller may not see it (the cell renders "—"); 0 is a real zero. */
export interface DeviceAggregate {
  device_id: string
  findings_total: number | null
  findings_worst: string | null
  resolved_names: number | null
  subdomains: number | null
}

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

/** POST /{slug}-runs/validate response (1.17.4 table-engine dry run):
 *  the accepted/rejected-lines shape, shared with TargetListResult
 *  minus the upload-only fields. */
export interface EngineValidateResult {
  accepted: string[]
  rejected: WatchlistRejectedLine[]
  total_hosts: number
  requires_public_confirmation: boolean
  allowed: boolean
  errors: string[]
  over_limit: boolean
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

/** One report branding template (1.26.0): the six branding fields
 *  as a record, plus the record fields and the live report count.
 *  `is_default` is the Default — today's branding, seeded from the
 *  six branding_* settings keys. */
export interface ReportBrandingTemplate {
  id: string
  name: string
  org_name: string
  header_text: string
  footer_text: string
  accent_color: string
  sections: Record<string, string[]>
  logo: string
  logo_url: string | null
  logo_pdf_supported: boolean
  is_default: boolean
  created_by: string | null
  created_at: string | null
  updated_at: string | null
  report_count: number
}

/* ---------- ARP sync (1.10.7, mac-arp-sync-brief.md) ----------
 * Sources are routers/firewalls whose ARP tables MosNIC syncs so
 * devices gain a MAC (and vendor) without a scan ever seeing L2.
 * API: /api/v1/arp-sources (router prefix). Secrets are NEVER returned
 * in full — a stored credential comes back as "********", and sending
 * that value back keeps the stored secret (same rule as the RADIUS
 * secret / SMTP password). */

/** Device kind for an ARP source. */
export type ArpSourceKind = 'opnsense' | 'cisco-ios' | 'cisco-asa' | 'cisco-catalyst' | 'cisco-nxos'

export const ARP_KIND_LABELS: Record<ArpSourceKind, string> = {
  opnsense: 'OPNsense',
  'cisco-ios': 'Cisco IOS / IOS-XE router',
  'cisco-asa': 'Cisco ASA / FTD firewall',
  'cisco-catalyst': 'Cisco Catalyst switch (L3)',
  'cisco-nxos': 'Cisco NX-OS (Nexus)',
}

export const ARP_KINDS: ArpSourceKind[] = ['opnsense', 'cisco-ios', 'cisco-asa', 'cisco-catalyst', 'cisco-nxos']

/** How one source is read. */
export type ArpSourceMethod = 'api' | 'ssh' | 'snmp'

export const ARP_METHOD_LABELS: Record<ArpSourceMethod, string> = {
  api: 'REST API',
  ssh: 'SSH',
  snmp: 'SNMP',
}

/** Methods each kind offers (brief §2 — a hard rule, not a UI
 *  preference): ASA never offers SNMP — Cisco's ASA does not expose
 *  its ARP table over SNMP, so offering it would return zero rows
 *  and look like an empty network. OPNsense offers all three;
 *  IOS/Catalyst offer SNMP + SSH; NX-OS offers SSH + SNMP (SNMP
 *  unverified on NX-OS until a real box is tested). */
export const ARP_METHODS_BY_KIND: Record<ArpSourceKind, ArpSourceMethod[]> = {
  opnsense: ['api', 'ssh', 'snmp'],
  'cisco-ios': ['snmp', 'ssh'],
  'cisco-asa': ['ssh'],
  'cisco-catalyst': ['snmp', 'ssh'],
  'cisco-nxos': ['ssh', 'snmp'],
}

/** Default port per method, pre-filled when the method changes. */
export const ARP_DEFAULT_PORTS: Record<ArpSourceMethod, number> = {
  api: 443,
  ssh: 22,
  snmp: 161,
}

/** One ARP source row (GET /arp-sources, GET /arp-sources/{id}).
 *  Credential fields (api_key / secret / ssh_key) arrive masked as
 *  "********" when stored — never the real value. last_sync_* is the
 *  last run's outcome in plain words; last_error is null on success. */
export interface ArpSource {
  id: string
  name: string
  kind: ArpSourceKind
  method: ArpSourceMethod
  host: string
  port: number
  username?: string | null
  /** API key (OPNsense) — masked when stored. */
  api_key?: string | null
  /** API secret / SSH password / SNMP community or auth password —
   *  masked ("********") when stored, never returned in full. */
  secret?: string | null
  auth_protocol?: string | null
  priv_protocol?: string | null
  security_level?: string | null
  context?: string | null
  engine_id?: string | null
  /** SSH private key material — masked when stored. */
  ssh_key?: string | null
  /** SNMPv3 privacy password — masked when stored. Shares the
   *  second-credential column with the SSH key (one credential at
   *  a time, never both). */
  priv_password?: string | null
  /** OPNsense TLS certificate fingerprint, pinned on first
   *  successful Test and shown read-only. */
  tls_fingerprint?: string | null
  enabled: boolean
  priority: number
  /** Per-source sync interval override (minutes); null = the
   *  default 15-minute schedule. Minimum 5. */
  interval_minutes?: number | null
  last_sync_at?: string | null
  last_sync_status?: 'ok' | 'failed' | 'never' | string | null
  last_sync_rows?: number | null
  last_error?: string | null
  created_by?: string | null
  created_at?: string | null
}

/** POST /arp-sources body (create) and PUT /arp-sources/{id} body
 *  (update). A credential field sent as "********" means unchanged. */
export interface ArpSourceInput {
  name: string
  kind: ArpSourceKind
  method: ArpSourceMethod
  host: string
  port?: number | null
  username?: string | null
  api_key?: string | null
  secret?: string | null
  auth_protocol?: string | null
  priv_protocol?: string | null
  security_level?: string | null
  context?: string | null
  engine_id?: string | null
  ssh_key?: string | null
  /** SNMPv3 privacy password (authPriv only) — masked ("********")
   *  means unchanged, like the other credential fields. */
  priv_password?: string | null
  tls_fingerprint?: string | null
  enabled?: boolean
  priority?: number | null
  interval_minutes?: number | null
}

/** POST /arp-sources/{id}/test — tries the configured method and
 *  reports what it would return. Writes nothing. */
export interface ArpTestResult {
  ok: boolean
  rows_would_return: number
  endpoint_form?: string | null
  message: string
  note?: string | null
}

/** One sync attempt, per source (GET /arp-sources/runs, newest
 *  first). source_name is filled in by the page from the source list
 *  when the backend does not carry it on the row. */
export interface ArpSyncRun {
  id: string
  source_id: string
  source_name?: string | null
  status: 'running' | 'completed' | 'failed' | string
  started_at?: string | null
  ended_at?: string | null
  rows_seen: number
  rows_new_mac: number
  rows_updated: number
  rows_conflicted: number
  rows_skipped: number
  error?: string | null
}

/** One MAC disagreement awaiting a human decision
 *  (GET /arp-sources/conflicts). The stored MAC is kept until the
 *  user accepts the new one — the sync never overwrites it silently.
 *  source_id (1.17.11) lets the page filter conflicts by source. */
export interface ArpConflict {
  entry_id: string | number
  device_id: string | number
  source_id?: string | null
  ip: string
  stored_mac: string
  stored_mac_origin?: string | null
  new_mac: string
  source_name: string
  first_seen?: string | null
}

/** One row of the ARP table as last seen (GET /arp-sources/entries,
 *  1.17.11, arp-sync-controls-brief.md §5–§6). The vendor comes from
 *  the device joined on IP; an entry with no device renders
 *  "Unknown vendor" and no device link — never a guessed vendor. */
export interface ArpEntry {
  id: string
  ip: string
  mac: string
  source_id: string
  interface?: string | null
  hostname?: string | null
  first_seen_at?: string | null
  last_seen_at?: string | null
  conflict_status?: 'pending' | 'accepted' | 'kept' | null
  device_id?: string | null
  vendor: string
}

/** One shared purge payload (1.17.11, brief §4.1) for the two ARP
 *  purge endpoints. Fields that do not apply to an endpoint are
 *  ignored by it. At least one scope must be present — an unscoped
 *  purge is a 400, never a typed-confirm delete-everything. */
export interface ArpPurgeIn {
  source_id?: string | null
  older_than_days?: number | null
  stale_only?: boolean
  filter?: Record<string, unknown> | null
  run_ids?: string[]
  entry_ids?: string[]
}

/** Purge result (brief §4.1): entries also report how many pending
 *  conflicts were skipped; runs report how many running runs were
 *  skipped. */
export interface ArpPurgeOut {
  deleted: number
  skipped: number
  skipped_conflicts?: number
}

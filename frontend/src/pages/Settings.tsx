import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useLocation } from 'react-router-dom'
import {
  api,
  asArray,
  createArpSource,
  createEngineCredential,
  deleteArpSource,
  deleteConfigDriftCredential,
  deleteEngineCredential,
  getErrorMessage,
  getIocStatus,
  listArpSources,
  listConfigDriftAssignments,
  listConfigDriftCredentials,
  listConfigDriftFamilies,
  listEngineCredentials,
  rotateIocToken,
  saveConfigDriftCredential,
  setConfigDriftAssignment,
  syncArpSourceNow,
  testArpSource,
  testEngineCredential,
  updateArpSource,
  updateEngineCredential,
  type EngineCredential,
} from '../api/client'
import type { ArpSource, ArpSourceInput, ArpSourceKind, ArpSourceMethod, ArpTestResult, ConfigDriftAssignment, ConfigDriftCredential, ConfigDriftFamily, Device, IocStatus, TagInfo } from '../api/types'
import { ARP_DEFAULT_PORTS, ARP_KIND_LABELS, ARP_KINDS, ARP_METHOD_LABELS, ARP_METHODS_BY_KIND } from '../api/types'
import { SUBFINDER_SOURCES } from './engines/engineConfigs'
import { Badge, Button, Card, ErrorBox, Field, Skeleton, formatDateTime, inputCls, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

import { useAuth } from '../context/AuthContext'
import { PermissionNote } from '../components/Access'
import TotpSection from '../components/TotpSection'
import AppearancePicker from '../components/AppearancePicker'
import NetBoxObjectTypes, { effectiveObjectTypes, parseObjectTypes } from '../components/NetBoxObjectTypes'
import { useCollapseAll } from '../components/useCollapseAll'

/**
 * Real backend keys (GET/PUT /settings, all stored as strings):
 *   max_concurrent_scans, default_timing, scan_retention_days,
 *   notifications_enabled, max_scan_hosts (integer, default "1024",
 *   the host cap — still enforced). allowed_target_networks and
 *   allow_public_targets are INERT since 2026-11-29 (public scope
 *   checks removed): still stored server-side, never enforced, and
 *   no longer shown or edited here.
 *   radius_enabled, radius_host, radius_port, radius_secret,
 *   radius_timeout, radius_retries, radius_role_map (JSON object).
 *   ioc_enabled, ioc.feeds (JSON object per feed: enabled + optional
 *   key), ioc_event_max_age_days, ioc_allowlist, ioc_blocklist_token
 *   (masked "********" when set), abusech_auth_key (masked, same
 *   rule), cve_watch_list (JSON list of vendor/product strings).
 *   smtp_provider (gmail | yahoo | custom, default yahoo),
 *   smtp_host, smtp_port, smtp_use_tls, smtp_user, smtp_password,
 *   smtp_from. Default provider is Yahoo Mail (smtp.mail.yahoo.com:587,
 *   STARTTLS) — the user only
 *   enters a Yahoo app password. Gmail is the alternative.
 *   telegram_bot_token (system-level, Alembic 0025): the shared
 *   Telegram bot token for every user's alerts. netbox_url /
 *   netbox_token here are the SYSTEM DEFAULT NetBox connection, used
 *   only by users who never connected their own in My settings.
 *   Per-user settings (chat ids, report email, own NetBox) live in
 *   My settings, not here.
 * Defaults come from the backend when no row is stored yet.
 * NOTE: scan_timeout_seconds is NOT a backend key — it is not offered here.
 * NOTE: radius_secret is never returned by the backend; a stored secret
 * comes back as "********" and sending that back keeps it unchanged.
 * NOTE: smtp_password follows the same rule — the backend never returns
 * it, a stored password comes back as "********", and sending that back
 * (or an empty value) keeps the stored app password.
 */

interface SettingsResponse {
  [key: string]: unknown
}

function toNum(value: unknown, fallback: number): number {
  const n = Number(value)
  return Number.isFinite(n) ? n : fallback
}

const MASKED_SECRET = '********'

/** Collapsible Settings sections (1.8.1): every main section on the
 *  System Settings page collapses, and each one saves on its own.
 *  Collapse state lives in localStorage (same pattern as the nav
 *  collapse, `mosnic.navCollapsed`) — a layout preference, not a
 *  setting, so it is per browser, not per user. */
const SETTINGS_COLLAPSED_KEY = 'mosnic.settingsCollapsed'

type SettingsSectionId =
  | 'scan-defaults' | 'seed-discovery'
  | 'engine-harvester' | 'engine-masscan' | 'engine-amass'
  | 'engine-whatweb' | 'engine-nikto' | 'engine-gobuster'
  | 'engine-ffuf' | 'engine-snmp' | 'engine-zmap'
  | 'engine-prowler' | 'engine-massdns' | 'engine-subfinder' | 'engine-credentials'
  | 'engine-neighbours' | 'engine-wmi' | 'engine-sweep' | 'engine-zeroconf'
  | 'engine-banner' | 'traffic' | 'engine-firewall' | 'engine-ssh' | 'engine-netexec' | 'engine-bloodhound' | 'engine-traceroute'
  | 'discovery-correlation' | 'discovery-polling' | 'appearance'
  | 'authentication' | 'email' | 'notifications' | 'netbox' | 'purge'
  | 'arp-sources' | 'syslog' | 'syslog-ingest' | 'threat-intel' | 'updates'
  | 'config-drift'

/** 1.10.0 engine settings (backend/app/engines.py ENGINE_SETTINGS):
 *  one toggle per engine (default OFF) plus each engine's defaults.
 *  The backend validates them (see settings.py _validate); the
 *  masked secret snmp_communities follows the same "********" rule
 *  as the other secrets. No cap settings exist anywhere — rates are
 *  pre-fills only, with no upper bound. */
const ENGINE_SETTING_DEFAULTS: Record<string, string> = {
  harvester_enabled: 'false',
  harvester_default_sources: 'certspotter,crt-name,shodanct,thc,hackertarget,rapiddns,robtex,urlscan,haveibeenpwned,hudsonrock',
  harvester_limit_per_source: '500',
  harvester_timeout_seconds: '1800',
  harvester_dns_lookup: 'false',
  masscan_enabled: 'false',
  masscan_default_rate: '100',
  masscan_timeout_seconds: '0',
  amass_enabled: 'false',
  amass_timeout_minutes: '30',
  amass_passive: 'true',
  amass_brute: 'false',
  amass_active: 'false',
  whatweb_enabled: 'false',
  whatweb_aggression: '1',
  nikto_enabled: 'false',
  nikto_tuning: '',
  nikto_timeout_seconds: '10',
  gobuster_enabled: 'false',
  gobuster_threads: '10',
  gobuster_wordlist: 'default',
  ffuf_enabled: 'false',
  ffuf_threads: '10',
  ffuf_auto_calibrate: 'true',
  ffuf_match_codes: '200,301,302,403',
  ffuf_wordlist: 'default',
  snmp_enabled: 'false',
  snmp_version: '2c',
  snmp_timeout_seconds: '5',
  snmp_retries: '1',
  snmp_communities: '',
  // 1.27.0 Deep Discovery — SNMP deep (extends the engine in place):
  // MIB groups (JSON list, all on), v3 default user (vault ref), trap
  // listener + port, poll interval.
  snmp_mib_groups: '["system_entity","interfaces","ip_tcp_udp","arp","bridge_fdb","vlan_qbridge","stp","lacp","poe","lldp_cdp","ospf_bgp","host_resources","wireless"]',
  snmp_v3_default_user: '',
  snmp_trap_listener: 'false',
  snmp_trap_port: '162',
  snmp_poll_minutes: '5',
  // 1.27.0 Deep Discovery methods (brief §8.2). Code default false;
  // switched ON live at deploy verification (the 1.10.0 pattern).
  neighbours_enabled: 'false',
  neighbours_cdp: 'true',
  neighbours_lldp: 'true',
  neighbours_capture_helper: 'false',
  neighbours_max_hops: '3',
  neighbours_max_hosts: '256',
  wmi_enabled: 'false',
  wmi_domain: '',
  wmi_username: '',
  wmi_transport_preference: 'winrm,dcim,psremoting',
  wmi_timeout_seconds: '20',
  // 1.28.0 SSH collector (authenticated deep scan): off by default
  // like every other engine. Connect 10 s, per-command 30 s (the
  // brief §3.6 proposed defaults).
  ssh_enabled: 'false',
  ssh_command_timeout_seconds: '30',
  ssh_connect_timeout_seconds: '10',
  sweep_enabled: 'false',
  sweep_arp: 'true',
  sweep_icmp: 'true',
  sweep_dns: 'true',
  sweep_netbios: 'true',
  sweep_dhcp: 'true',
  sweep_seeds: '',
  sweep_exclusions: '',
  sweep_max_hosts: '1024',
  zeroconf_enabled: 'false',
  zeroconf_listen_seconds: '30',
  banner_enabled: 'false',
  banner_ssh_ports: '22',
  banner_http_ports: '80,443,8080,8443',
  // 1.30.5 NetFlow traffic analysis: ONE toggle (traffic_enabled)
  // owns the UDP listener AND the aggregator — the old flow_enabled /
  // flow_retention_days / flow_max_rows keys are dormant history in
  // the settings table (migration 0046 copied their live values
  // onto the traffic_* keys). The raw ring is 7 days / 1,000,000
  // rows, so the raw defaults map onto it exactly (168h / 1M).
  traffic_enabled: 'false',
  flow_ports: '2055,6343,4739',
  traffic_5m_retention_days: '90',
  traffic_hourly_retention_days: '365',
  traffic_raw_retention_hours: '168',
  traffic_raw_cap_rows: '1000000',
  traffic_ioc_matching: 'true',
  correlation_enabled: 'false',
  correlation_auto_resolve_dhcp_churn: 'false',
  correlation_disappeared_polls: '3',
  correlation_run_on_ingest: 'true',
  firewall_enabled: 'false',
  firewall_vendor: 'opnsense',
  firewall_vendor_by_device: '{}',
  firewall_collection: 'api,snmp,ssh',
  firewall_unused_days: '30',
  firewall_poll_minutes: '60',
  discovery_poll_enabled: 'false',
  discovery_poll_interval_minutes: '5',
  discovery_poll_targets: '',
  zmap_enabled: 'false',
  zmap_default_rate: '10000',
  zmap_timeout_seconds: '0',
  zmap_max_runtime_seconds: '0',
  zmap_cooldown_seconds: '5',
  // 1.14.0 engine pack defaults (backend/app/engines.py ENGINE_SETTINGS).
  prowler_enabled: 'false',
  prowler_default_severity: '',
  prowler_providers: 'aws,azure,gcp',
  prowler_timeout_seconds: '3600',
  massdns_enabled: 'false',
  massdns_resolvers: 'system',
  massdns_custom_resolvers: '',
  massdns_record_types: 'A,AAAA',
  massdns_retries: '50',
  massdns_timeout_seconds: '0',
  subfinder_enabled: 'false',
  subfinder_all: 'false',
  subfinder_recursive: 'false',
  subfinder_sources: '',
  subfinder_timeout_seconds: '0',
  // 1.29.0 Config drift: ON by default (unlike every other engine —
  // Mo wants drift collection running), nightly 03:30, 90-day
  // retention. The hour/minute are read by the scheduler at import
  // (worker/celery_app.py + scheduler/beat_schedule.py), so changing
  // them needs a scheduler restart — the section says so.
  config_drift_enabled: 'true',
  config_drift_hour: '3',
  config_drift_minute: '30',
  config_drift_retention_days: '90',
  // 1.32.0 NetExec (brief §2.9): OFF by default. Default tier
  // check; timeout 0 = no limit; spray limits are safety defaults
  // (gfail/ufail 3), not caps; wordlist is the named common list.
  netexec_enabled: 'false',
  netexec_default_tier: 'check',
  netexec_default_threads: '',
  netexec_timeout_seconds: '0',
  netexec_spray_gfail_limit: '3',
  netexec_spray_ufail_limit: '3',
  netexec_wordlist: 'default',
  // 1.33.0 BloodHound CE (brief §2.9): OFF by default. Default
  // scope dc_only; schedule off; Neo4j heap 1G; timeout 0 = no
  // limit; throttle blank = the tool's own default.
  bloodhound_enabled: 'false',
  bloodhound_default_scope: 'dc_only',
  bloodhound_schedule: 'off',
  bloodhound_neo4j_heap: '512m',
  bloodhound_timeout_seconds: '0',
  bloodhound_collect_throttle_ms: '0',
  // 1.34.0 Traceroute (brief §9.3): OFF by default, public
  // destinations OFF until switched on. Defaults pre-fill the run
  // form; Paris mode and reverse DNS on.
  traceroute_enabled: 'false',
  traceroute_public_enabled: 'false',
  traceroute_default_probe_type: 'https',
  traceroute_default_max_hops: '30',
  traceroute_default_probes_per_hop: '10',
  traceroute_default_timeout_seconds: '2',
  traceroute_default_interval_ms: '50',
  traceroute_default_packet_size: '64',
  traceroute_paris_mode: 'true',
  traceroute_reverse_dns: 'true',
}
const ENGINE_SETTING_KEYS = Object.keys(ENGINE_SETTING_DEFAULTS)

/** Backend keys each section saves. PUT /settings merges, so a
 *  section sends only its own keys and nothing else changes.
 *  The host cap (max_scan_hosts) and the DNS settings live in
 *  "Scan defaults" now — the "Scan allowlist" and "Scanning scope"
 *  sections were removed 2026-11-29 with the public scope checks. */
const SECTION_KEYS: Record<SettingsSectionId, string[]> = {
  'scan-defaults': ['max_concurrent_scans', 'scan_retention_days', 'default_timing', 'notifications_enabled', 'rogue_alerts_enabled', 'auto_classification_mode', 'max_scan_hosts', 'dns_search_domain', 'dns_server'],
  // 1.30.1 D4: ssh_username / ssh_password are NOT settings keys —
  // the SSH login lives in the vault (kind ssh_password), managed
  // in the Credentials section below. Sending them to PUT /settings
  // 400s ("Unknown setting key(s)"), so they must never appear in
  // SECTION_KEYS or settingsPayload.
  'seed-discovery': ['snmp_community', 'snmp_use_default_community', 'wmi_username', 'wmi_password', 'wmi_domain'],
  // 1.10.1: one section per engine, each with its own Save (the user
  // could not find a save for the new capabilities). The key lists
  // must match backend/app/engines.py ENGINE_SETTINGS exactly.
  'engine-harvester': ['harvester_enabled', 'harvester_default_sources', 'harvester_limit_per_source', 'harvester_timeout_seconds', 'harvester_dns_lookup'],
  'engine-masscan': ['masscan_enabled', 'masscan_default_rate', 'masscan_timeout_seconds'],
  'engine-amass': ['amass_enabled', 'amass_timeout_minutes', 'amass_passive', 'amass_brute', 'amass_active'],
  'engine-whatweb': ['whatweb_enabled', 'whatweb_aggression'],
  'engine-nikto': ['nikto_enabled', 'nikto_tuning', 'nikto_timeout_seconds'],
  'engine-gobuster': ['gobuster_enabled', 'gobuster_threads', 'gobuster_wordlist'],
  'engine-ffuf': ['ffuf_enabled', 'ffuf_threads', 'ffuf_auto_calibrate', 'ffuf_match_codes', 'ffuf_wordlist'],
  'engine-snmp': ['snmp_enabled', 'snmp_version', 'snmp_timeout_seconds', 'snmp_retries', 'snmp_communities', 'snmp_mib_groups', 'snmp_v3_default_user', 'snmp_trap_listener', 'snmp_trap_port', 'snmp_poll_minutes'],
  'engine-zmap': ['zmap_enabled', 'zmap_default_rate', 'zmap_timeout_seconds', 'zmap_max_runtime_seconds', 'zmap_cooldown_seconds'],
  // 1.27.0 Deep Discovery methods (brief §8.2) — one section per
  // method, each with its own Save. correlation_auto_resolve_* stays
  // in the list but defaults OFF (Rev. 3: nothing auto-resolves in v1).
  'engine-neighbours': ['neighbours_enabled', 'neighbours_cdp', 'neighbours_lldp', 'neighbours_capture_helper', 'neighbours_max_hops', 'neighbours_max_hosts'],
  'engine-wmi': ['wmi_enabled', 'wmi_domain', 'wmi_username', 'wmi_transport_preference', 'wmi_timeout_seconds'],
  // 1.28.0 SSH collector: enable + timeouts only. The credential
  // itself lives in the vault (kind ssh_password), managed from the
  // Seed discovery section above — never duplicated here.
  'engine-ssh': ['ssh_enabled', 'ssh_command_timeout_seconds', 'ssh_connect_timeout_seconds'],
  // 1.28.0 patch tracking: the global kill-switch and the posture
  // score toggle, both on by default. When the kill-switch is off
  // the nightly advisory step is skipped, the /patches nav item
  // hides and GET /patch/* returns 403.
  updates: ['patch_tracking_enabled', 'patch_score_enabled'],
  // 1.29.0 Config drift: the kill-switch (ON by default), the
  // nightly time, and the retention window. Credentials and the
  // per-device collector picks are NOT settings keys — they live in
  // their own tables, managed from this section via the drift API
  // (see loadDrift / saveDriftCredential below).
  'config-drift': ['config_drift_enabled', 'config_drift_hour', 'config_drift_minute', 'config_drift_retention_days'],
  'engine-sweep': ['sweep_enabled', 'sweep_arp', 'sweep_icmp', 'sweep_dns', 'sweep_netbios', 'sweep_dhcp', 'sweep_seeds', 'sweep_exclusions', 'sweep_max_hosts'],
  'engine-zeroconf': ['zeroconf_enabled', 'zeroconf_listen_seconds'],
  'engine-banner': ['banner_enabled', 'banner_ssh_ports', 'banner_http_ports'],
  'traffic': ['traffic_enabled', 'flow_ports', 'traffic_5m_retention_days', 'traffic_hourly_retention_days', 'traffic_raw_retention_hours', 'traffic_raw_cap_rows', 'traffic_ioc_matching'],
  'engine-firewall': ['firewall_enabled', 'firewall_vendor', 'firewall_vendor_by_device', 'firewall_collection', 'firewall_unused_days', 'firewall_poll_minutes'],
  // 1.32.0 NetExec: one section, its own Save (brief §2.9).
  'engine-netexec': ['netexec_enabled', 'netexec_default_tier', 'netexec_default_threads', 'netexec_timeout_seconds', 'netexec_spray_gfail_limit', 'netexec_spray_ufail_limit', 'netexec_wordlist'],
  // 1.33.0 BloodHound: one section, its own Save (brief §2.9).
  'engine-bloodhound': ['bloodhound_enabled', 'bloodhound_default_scope', 'bloodhound_schedule', 'bloodhound_neo4j_heap', 'bloodhound_timeout_seconds', 'bloodhound_collect_throttle_ms'],
  // 1.34.0 Traceroute: one section, its own Save (brief §9.3).
  'engine-traceroute': ['traceroute_enabled', 'traceroute_public_enabled', 'traceroute_default_probe_type', 'traceroute_default_max_hops', 'traceroute_default_probes_per_hop', 'traceroute_default_timeout_seconds', 'traceroute_default_interval_ms', 'traceroute_default_packet_size', 'traceroute_paris_mode', 'traceroute_reverse_dns'],
  'discovery-correlation': ['correlation_enabled', 'correlation_auto_resolve_dhcp_churn', 'correlation_disappeared_polls', 'correlation_run_on_ingest'],
  'discovery-polling': ['discovery_poll_enabled', 'discovery_poll_interval_minutes', 'discovery_poll_targets'],
  // 1.27.0 appearance: per-user, saved to /my-settings by the picker
  // itself — no /settings keys, so the section's Save is a no-op save
  // that just confirms the picker's state (see AppearancePicker).
  appearance: [],
  authentication: ['auth_method_order', 'radius_enabled', 'radius_host', 'radius_port', 'radius_secret', 'radius_timeout', 'radius_retries', 'radius_role_map', 'tacacs_enabled', 'tacacs_host', 'tacacs_port', 'tacacs_secret', 'tacacs_auth_type', 'tacacs_timeout', 'tacacs_retries', 'tacacs_role_map', 'tacacs_role_attr', 'tacacs_priv_map', 'entra_enabled', 'entra_tenant_id', 'entra_client_id', 'entra_client_secret', 'entra_public_base_url', 'entra_role_map', 'totp_required_roles'],
  email: ['smtp_provider', 'smtp_host', 'smtp_port', 'smtp_use_tls', 'smtp_user', 'smtp_password', 'smtp_from'],
  notifications: ['telegram_bot_token'],
  netbox: ['netbox_url', 'netbox_token', 'netbox_lookup_enabled', 'netbox_writeback_enabled', 'netbox_writeback_mode', 'netbox_write_url', 'netbox_write_token', 'netbox_writeback_tag_name', 'netbox_writeback_tag_slug', 'netbox_writeback_default_site_name', 'netbox_writeback_default_site_slug', 'netbox_writeback_use_default_site', 'netbox_writeback_default_tenant_name', 'netbox_writeback_default_tenant_slug', 'netbox_writeback_default_role_name', 'netbox_writeback_default_role_slug', 'netbox_writeback_placeholder_manufacturer', 'netbox_writeback_placeholder_device_type', 'netbox_writeback_placeholder_platform', 'netbox_writeback_placeholder_manufacturer_slug', 'netbox_writeback_placeholder_device_type_slug', 'netbox_writeback_placeholder_platform_slug', 'netbox_writeback_prefix_bootstrap', 'netbox_writeback_neighbour_creation', 'netbox_writeback_cable_creation', 'netbox_writeback_auto_apply', 'netbox_writeback_object_types'],
  // 1.12.0 syslog / SIEM: the global kill-switch (off by default),
  // the hostname the SIEM sees, the optional PEN, and the queue cap.
  syslog: ['syslog_enabled', 'syslog_hostname', 'syslog_pen', 'syslog_max_queued'],
  // 1.18.0 syslog ingest (INBOUND): the kill-switch, the owned
  // networks (what counts as yours), retention + caps, alert
  // thresholds, the per-source rate cap, and the DNS toggle.
  'syslog-ingest': ['syslog_ingest_enabled', 'syslog_ingest_owned_networks', 'syslog_ingest_raw_retention_hours', 'syslog_ingest_raw_cap_rows', 'syslog_ingest_minute_retention_days', 'syslog_ingest_hourly_retention_days', 'syslog_ingest_rate_threshold', 'syslog_ingest_rate_window_minutes', 'syslog_ingest_flood_threshold', 'syslog_ingest_silent_minutes', 'syslog_ingest_alert_cooldown_minutes', 'syslog_ingest_global_rate_cap', 'syslog_ingest_dns_enabled'],
  // 1.14.0 engine pack: Prowler (cloud), massdns, subfinder.
  'engine-prowler': ['prowler_enabled', 'prowler_default_severity', 'prowler_providers', 'prowler_timeout_seconds'],
  'engine-massdns': ['massdns_enabled', 'massdns_resolvers', 'massdns_custom_resolvers', 'massdns_record_types', 'massdns_retries', 'massdns_timeout_seconds'],
  'engine-subfinder': ['subfinder_enabled', 'subfinder_all', 'subfinder_recursive', 'subfinder_sources', 'subfinder_timeout_seconds'],
  // 1.14.0 engine credentials: no /settings keys — credentials are
  // saved through their own API (POST/PUT /engine-credentials), so
  // the section's Save persists the open draft (see saveCredDraft).
  'engine-credentials': [],
  // 1.23.0 threat intelligence feeds: the kill-switch, the per-feed
  // list (JSON), the recency filter, the allowlist, the blocklist
  // token (masked secret, same "********" rule as the others), the
  // optional abuse.ch key (masked), and the CVE watch list (JSON).
  // 1.30.13: cve_watch_min_severity — the CVE watch alert floor
  // (alerts only; the feed still shows every severity).
  'threat-intel': ['ioc_enabled', 'ioc.feeds', 'ioc_event_max_age_days', 'ioc_allowlist', 'ioc_blocklist_token', 'abusech_auth_key', 'cve_watch_list', 'cve_watch_min_severity'],
  // 1.10.7 ARP sources: no /settings keys — sources are saved through
  // their own API (POST/PUT /arp-sources), so the section's Save
  // persists the open draft instead of PUT /settings (see saveArpDraft).
  'arp-sources': [],
  // 1.17.11 ARP sync controls: the only /settings key in the purge
  // section — how many sync runs to keep per ARP source (0 = keep
  // every run). The purge buttons themselves are not settings.
  purge: ['arp_runs_keep_last'],
}

type SectionFeedback = { kind: 'success' | 'error'; text: string } | undefined

/** One collapsible section with its own Save button. The header
 *  (title + Save) is always visible; the body collapses. Feedback
 *  from that section's own save shows under the header, on the
 *  section it belongs to.
 *  1.17.13: `className` carries the grid span (full-width sections
 *  take `lg:col-span-2`); padding is p-5, page-scoped to Settings. */
function SectionCard({
  id, title, collapsed, onToggle, onSave, saving, saveDisabled, feedback, hidden, children, className = '',
}: {
  id: string
  title: string
  collapsed: boolean
  onToggle: (id: string) => void
  onSave?: () => void
  saving?: boolean
  saveDisabled?: boolean
  feedback?: SectionFeedback
  /** 1.25.0 page filter: a hidden section renders nothing at all. */
  hidden?: boolean
  children: ReactNode
  className?: string
}) {
  // 1.25.0: filtered-out sections are gone from the page, not just
  // folded away — the count ("N of 14 sections shown") counts what
  // is actually on screen.
  if (hidden) return null
  // 1.17.0: every section is an anchor target (`#section-<id>`) so
  // the global search can deep-link to it. scroll-mt keeps the card
  // title clear of the sticky header when scrolled into view.
  return (
    <Card className={`scroll-mt-20 p-4 ${className}`} id={`section-${id}`}>
      <div className="mb-4 flex items-start justify-between gap-3">
        <button
          type="button"
          onClick={() => onToggle(id)}
          aria-expanded={!collapsed}
          aria-label={collapsed ? `Expand ${title}` : `Collapse ${title}`}
          title={collapsed ? `Expand ${title}` : `Collapse ${title}`}
          className="flex min-w-0 items-center gap-2 text-left"
        >
          <svg
            className={`h-4 w-4 shrink-0 text-slate-500 transition-transform dark:text-slate-400 ${collapsed ? '' : 'rotate-90'}`}
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M9 6l6 6-6 6" />
          </svg>
          <h2 className="text-base font-semibold">{title}</h2>
        </button>
        {onSave && (
          <Button type="button" variant="secondary" disabled={saving || saveDisabled} onClick={onSave}>
            {saving ? 'Saving…' : 'Save'}
          </Button>
        )}
      </div>
      {feedback && (
        <p
          role={feedback.kind === 'error' ? 'alert' : 'status'}
          className={feedback.kind === 'error' ? 'mb-4 text-sm text-red-600 dark:text-red-400' : 'mb-4 text-sm text-emerald-700 dark:text-emerald-400'}
        >
          {feedback.text}
        </p>
      )}
      {!collapsed && <div>{children}</div>}
    </Card>
  )
}

/** One engine inside the Engines group (1.17.13, brief §3.2): a row
 *  with the enable toggle, the engine name, a one-line summary of
 *  its job and key defaults, an expand chevron, and its own Save —
 *  exactly as the old section card had it in its header, visible
 *  whether the row is open or not. Expanding the row reveals the
 *  engine's fields. The row's anchor (`#section-<id>`) is the same
 *  one the old section card carried, so global-search deep links
 *  keep landing on the same engine. */
function EngineRow({
  id, name, summary, enabled, onEnabledChange, collapsed, onToggle, onSave, saving, saveDisabled, feedback, children,
}: {
  id: string
  name: string
  summary: string
  enabled: boolean
  onEnabledChange: (v: boolean) => void
  collapsed: boolean
  onToggle: (id: string) => void
  onSave?: () => void
  saving?: boolean
  saveDisabled?: boolean
  feedback?: SectionFeedback
  children: ReactNode
}) {
  return (
    <div id={`section-${id}`} className="scroll-mt-20 rounded-lg border border-slate-200 bg-white dark:border-slate-700 dark:bg-slate-900">
      <div className="flex items-center gap-3 px-3 py-1.5">
        <input
          type="checkbox"
          className="h-4 w-4 shrink-0 accent-teal-600"
          checked={enabled}
          onChange={(e) => onEnabledChange(e.target.checked)}
          aria-label={`Enable ${name}`}
        />
        <button
          type="button"
          onClick={() => onToggle(id)}
          aria-expanded={!collapsed}
          aria-label={collapsed ? `Expand ${name} settings` : `Collapse ${name} settings`}
          title={collapsed ? `Expand ${name} settings` : `Collapse ${name} settings`}
          className="flex min-w-0 flex-1 items-center gap-2 text-left"
        >
          <svg
            className={`h-4 w-4 shrink-0 text-slate-500 transition-transform dark:text-slate-400 ${collapsed ? '' : 'rotate-90'}`}
            fill="none"
            viewBox="0 0 24 24"
            stroke="currentColor"
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M9 6l6 6-6 6" />
          </svg>
          <span className="shrink-0 text-sm font-semibold">{name}</span>
          <span className="min-w-0 truncate text-sm text-slate-500 dark:text-slate-400">{summary}</span>
        </button>
        {onSave && (
          <Button type="button" variant="secondary" disabled={saving || saveDisabled} onClick={onSave}>
            {saving ? 'Saving…' : 'Save'}
          </Button>
        )}
      </div>
      {feedback && (
        <p
          role={feedback.kind === 'error' ? 'alert' : 'status'}
          className={`px-3 pb-2 text-sm ${feedback.kind === 'error' ? 'text-red-600 dark:text-red-400' : 'text-emerald-700 dark:text-emerald-400'}`}
        >
          {feedback.text}
        </p>
      )}
      {!collapsed && <div className="border-t border-slate-200 px-4 py-4 dark:border-slate-700">{children}</div>}
    </div>
  )
}
/** 1.23.0 threat-intelligence feeds: the per-feed config stored in
 *  the `ioc.feeds` setting (JSON string). One entry per feed —
 *  enabled flag plus an optional key (only ever a key Mo already
 *  has; nothing is signed up for). Warning lists are always on and
 *  are not a feed entry. Unknown keys are dropped on read so a
 *  hand-edited value can never add a feed the UI does not know. */
const IOC_FEED_KEYS = ['circl', 'botvrij', 'drop'] as const
type IocFeedKey = (typeof IOC_FEED_KEYS)[number]
type IocFeedConfig = { enabled: boolean; key?: string }
const IOC_FEED_LABELS: Record<IocFeedKey, string> = {
  circl: 'CIRCL threat feed',
  botvrij: 'botvrij.eu',
  drop: 'Spamhaus DROP',
}
const IOC_FEED_NOTES: Record<IocFeedKey, string> = {
  circl: 'Published by CIRCL, Luxembourg’s national CERT — free, no account needed.',
  botvrij: 'Public feed of known-bad domains — free, no account needed.',
  drop: 'Network ranges Spamhaus lists as hijacked — an address inside a listed range is flagged as inside a hijacked range, never as a botnet itself.',
}
function defaultIocFeeds(): Record<IocFeedKey, IocFeedConfig> {
  return {
    circl: { enabled: true },
    botvrij: { enabled: true },
    drop: { enabled: true },
  }
}
function parseIocFeeds(value: unknown): Record<IocFeedKey, IocFeedConfig> {
  const out = defaultIocFeeds()
  let obj: unknown = value
  if (typeof value === 'string') {
    try {
      obj = value.trim() ? JSON.parse(value) : {}
    } catch {
      return out
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return out
  for (const k of IOC_FEED_KEYS) {
    const entry = (obj as Record<string, unknown>)[k]
    if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
      const e = entry as Record<string, unknown>
      out[k] = {
        enabled: e.enabled === undefined ? true : e.enabled === true,
        ...(typeof e.key === 'string' && e.key ? { key: e.key } : {}),
      }
    } else if (typeof entry === 'boolean') {
      out[k] = { enabled: entry }
    }
  }
  return out
}

/** Parse the CVE watch list (`cve_watch_list`, JSON list of
 *  vendor/product strings). Accepts a comma-separated string too
 *  (defensive — a hand-edited value). */
function parseCveWatchList(value: unknown): string[] {
  if (Array.isArray(value)) return value.map(String).map((s) => s.trim()).filter(Boolean)
  if (typeof value === 'string') {
    try {
      const parsed = value.trim() ? JSON.parse(value) : []
      if (Array.isArray(parsed)) return parsed.map(String).map((s) => s.trim()).filter(Boolean)
    } catch {
      // Not JSON — fall through to comma-separated.
    }
    return value.split(',').map((s) => s.trim()).filter(Boolean)
  }
  return []
}

/** Plain-words label for a feed status from GET /ioc/status. */
function iocFeedStatusLabel(status?: string | null): string {
  if (status === 'current') return 'Current'
  if (status === 'failed') return 'Last fetch failed'
  if (status === 'never_run') return 'Never fetched'
  if (status === 'stale') return 'Stale'
  if (status === 'partial') return 'Partial'
  return status ?? 'Unknown'
}
function iocFeedStatusColor(status?: string | null): 'green' | 'amber' | 'red' | 'slate' {
  if (status === 'current') return 'green'
  if (status === 'partial' || status === 'stale') return 'amber'
  if (status === 'failed') return 'red'
  return 'slate'
}

/** Roles a RADIUS group can map to (new RBAC names). Old names the
 *  backend may still return are mapped for display: admin -> superadmin,
 *  network_admin -> senior, readonly -> junior. */
const ROLES = ['junior', 'senior', 'manager', 'superadmin'] as const
const LEGACY_ROLE_MAP: Record<string, string> = {
  admin: 'superadmin',
  network_admin: 'senior',
  readonly: 'junior',
}
const ROLE_LABELS: Record<string, string> = {
  junior: 'Junior — read mostly, run basic scans',
  senior: 'Senior — run and manage scans',
  manager: 'Manager — manage users and notifications',
  superadmin: 'Superadmin — full access',
}
function normaliseRoleMapRole(role: unknown): string {
  if (typeof role !== 'string') return 'junior'
  if ((ROLES as readonly string[]).includes(role)) return role
  if (role in LEGACY_ROLE_MAP) return LEGACY_ROLE_MAP[role]
  return 'junior'
}

/** Free-provider SMTP presets. Yahoo is the default (the user's mailbox);
 *  Gmail is the alternative. Custom leaves host/port/TLS as the user set them. */
const SMTP_PRESETS: Record<string, { host: string; port: number; useTls: boolean } | null> = {
  yahoo: { host: 'smtp.mail.yahoo.com', port: 587, useTls: true },
  gmail: { host: 'smtp.gmail.com', port: 587, useTls: true },
  custom: null,
}

interface EmailNotifRow {
  event_type: string
  enabled: boolean
  recipients: string
}

interface RoleMapRow {
  group: string
  role: string
}

function parseRoleMap(value: unknown): RoleMapRow[] {
  let obj: unknown = value
  if (typeof value === 'string') {
    try {
      obj = value.trim() ? JSON.parse(value) : {}
    } catch {
      return []
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return []
  return Object.entries(obj as Record<string, unknown>).map(([group, role]) => ({
    group,
    role: normaliseRoleMapRole(role),
  }))
}

/** 1.14.0 engine credentials: the vault form's draft. The secret is
 *  blank for a new credential and blank for an edit unless the user
 *  types a replacement — the backend keeps the stored secret when
 *  the field is blank (its masked "********" is never sent back).
 *  Provider is derived from the kind for Prowler; for subfinder it
 *  is the source the key belongs to. */
type CredKind = 'prowler_aws' | 'prowler_azure' | 'prowler_gcp' | 'subfinder' | 'ssh_password' | 'firewall_api' | 'firewall_paloalto' | 'firewall_fortios' | 'firewall_asa' | 'firewall_ftd' | 'firewall_srx' | 'firewall_checkpoint' | 'firewall_sophos' | 'firewall_sonicwall' | 'firewall_watchguard' | 'firewall_meraki' | 'firewall_pfsense' | 'snmp_v1v2c' | 'snmp_v3' | 'wmi' | 'netexec' | 'bloodhound'

/** 1.31.0 multi-vendor firewall credential kinds. */
const FIREWALL_CRED_KINDS: CredKind[] = ['firewall_api', 'firewall_paloalto', 'firewall_fortios', 'firewall_asa', 'firewall_ftd', 'firewall_srx', 'firewall_checkpoint', 'firewall_sophos', 'firewall_sonicwall', 'firewall_watchguard', 'firewall_meraki', 'firewall_pfsense']

/** 1.30.1 D4: one home for credentials. Scope — global (the
 *  default for everything), device (one host), group (every
 *  device carrying one tag — tags are the only device grouping
 *  in MosNIC), engine (one engine's runs only, scope_ref_text
 *  = the engine slug). Resolution is most-specific-wins:
 *  run-form entry > device > group > engine > global. */
type CredScope = 'global' | 'device' | 'group' | 'engine'

interface CredDraft {
  id?: string
  name: string
  kind: CredKind
  provider: string
  access_key_id: string
  tenant_id: string
  client_id: string
  subscription_id: string
  /** 1.28.0: the SSH login username (identifiers.username) — the
   *  only identifier an ssh_password row carries. */
  username: string
  /** 1.28.1: the OPNsense base URL (identifiers.base_url) for a
   *  firewall_api row — the API key id is `username`, the API
   *  secret is the encrypted secret. */
  base_url: string
  /** 1.30.1 D4: the WMI domain (identifiers.domain, optional)
   *  for a wmi row. */
  domain: string
  /** 1.31.0 vendor identifiers (WatchGuard / Meraki). */
  account_id: string
  wg_api_key: string
  organization_id: string
  network_id: string
  scope: CredScope
  scope_ref: string
  /** 1.30.1 D4: the engine slug for scope 'engine'. */
  scope_ref_text: string
  secret: string
  session_token: string
}

const CRED_KIND_LABELS: Record<CredKind, string> = {
  prowler_aws: 'Prowler — AWS',
  prowler_azure: 'Prowler — Azure',
  prowler_gcp: 'Prowler — GCP',
  subfinder: 'subfinder — API key',
  ssh_password: 'SSH — password login',
  firewall_api: 'OPNsense API — key + secret',
  firewall_paloalto: 'Palo Alto PAN-OS — API key',
  firewall_fortios: 'FortiOS — API token',
  firewall_asa: 'Cisco ASA — login',
  firewall_ftd: 'Cisco FTD/FMC — login',
  firewall_srx: 'Juniper SRX — login',
  firewall_checkpoint: 'Check Point — manager login',
  firewall_sophos: 'Sophos — login',
  firewall_sonicwall: 'SonicWall — login',
  firewall_watchguard: 'WatchGuard Cloud — read-only Access ID',
  firewall_meraki: 'Meraki — Dashboard API key',
  firewall_pfsense: 'pfSense — SSH login',
  snmp_v1v2c: 'SNMP — community (v2c)',
  snmp_v3: 'SNMP — user (v3)',
  wmi: 'WMI — Windows login',
  netexec: 'NetExec — Windows login (test account)',
  bloodhound: 'BloodHound — domain login (read-only)',
}

/** Engine slugs a credential can be scoped to. These are the
 *  engines that resolve vault credentials; seed discovery is a
 *  scan stage, not an engine — an engine-scoped row never
 *  applies there. The backend validates the slug against
 *  ENGINE_SPECS, so a stale entry here can only hide an option,
 *  never create a bad row. */
const CRED_ENGINE_SLUGS: { slug: string; label: string }[] = [
  { slug: 'neighbours', label: 'Neighbours' },
  { slug: 'snmp', label: 'SNMP' },
  { slug: 'wmi', label: 'WMI' },
  { slug: 'ssh', label: 'SSH' },
  { slug: 'sweep', label: 'LAN sweep' },
  { slug: 'banner', label: 'Banner' },
  { slug: 'firewall', label: 'Firewall' },
  { slug: 'netexec', label: 'NetExec' },
  { slug: 'bloodhound', label: 'BloodHound' },
]

function newCredDraft(): CredDraft {
  return {
    name: '',
    kind: 'prowler_aws',
    provider: 'aws',
    access_key_id: '',
    tenant_id: '',
    client_id: '',
    subscription_id: '',
    username: '',
    base_url: '',
    domain: '',
    account_id: '',
    wg_api_key: '',
    organization_id: '',
    network_id: '',
    scope: 'global',
    scope_ref: '',
    scope_ref_text: '',
    secret: '',
    session_token: '',
  }
}

function credDraftFromRow(c: EngineCredential): CredDraft {
  const d = newCredDraft()
  d.id = c.id
  d.name = c.name
  d.kind = c.kind as CredKind
  d.provider = c.provider
  d.access_key_id = c.identifiers.access_key_id || ''
  d.tenant_id = c.identifiers.tenant_id || ''
  d.client_id = c.identifiers.client_id || ''
  d.subscription_id = c.identifiers.subscription_id || ''
  d.username = c.identifiers.username || ''
  d.base_url = c.identifiers.base_url || ''
  d.domain = c.identifiers.domain || ''
  d.account_id = c.identifiers.account_id || ''
  d.wg_api_key = c.identifiers.api_key || ''
  d.organization_id = c.identifiers.organization_id || ''
  d.network_id = c.identifiers.network_id || ''
  d.scope = (c.scope === 'device' || c.scope === 'group' || c.scope === 'engine' ? c.scope : 'global')
  d.scope_ref = c.scope_ref || ''
  d.scope_ref_text = c.scope_ref_text || ''
  return d
}

/** 1.10.7 ARP sources: the source form's draft. Numbers are strings
 *  here because they are typed into text inputs; saveArpDraft parses
 *  them. Credential fields hold the backend's masked "********" when
 *  the value is stored — sending that back keeps it unchanged (the
 *  same rule as the RADIUS secret / SMTP password). */
interface ArpSourceDraft {
  id?: string
  name: string
  kind: ArpSourceKind
  method: ArpSourceMethod
  host: string
  port: string
  username: string
  api_key: string
  secret: string
  auth_protocol: string
  priv_protocol: string
  security_level: string
  context: string
  engine_id: string
  ssh_key: string
  priv_password: string
  tls_fingerprint: string
  enabled: boolean
  priority: string
  interval_minutes: string
}

function newArpDraft(): ArpSourceDraft {
  return {
    name: '',
    kind: 'opnsense',
    method: 'api',
    host: '',
    port: String(ARP_DEFAULT_PORTS.api),
    username: '',
    api_key: '',
    secret: '',
    auth_protocol: 'SHA',
    priv_protocol: 'AES-128',
    security_level: 'authPriv',
    context: '',
    engine_id: '',
    ssh_key: '',
    priv_password: '',
    tls_fingerprint: '',
    enabled: true,
    priority: '0',
    interval_minutes: '',
  }
}

function editArpDraft(s: ArpSource): ArpSourceDraft {
  return {
    id: s.id,
    name: s.name,
    kind: s.kind,
    method: s.method,
    host: s.host,
    port: String(s.port ?? ''),
    username: s.username ?? '',
    api_key: s.api_key ?? '',
    secret: s.secret ?? '',
    auth_protocol: s.auth_protocol ?? 'SHA',
    priv_protocol: s.priv_protocol ?? 'AES-128',
    security_level: s.security_level ?? 'authPriv',
    context: s.context ?? '',
    engine_id: s.engine_id ?? '',
    ssh_key: s.ssh_key ?? '',
    priv_password: s.priv_password ?? '',
    tls_fingerprint: s.tls_fingerprint ?? '',
    enabled: s.enabled,
    priority: String(s.priority ?? 0),
    interval_minutes: s.interval_minutes != null ? String(s.interval_minutes) : '',
  }
}

export default function Settings() {
  const [maxConcurrent, setMaxConcurrent] = useState(3)
  const [retentionDays, setRetentionDays] = useState(90)
  // 1.17.11 ARP sync controls: sync runs kept per source, newest
  // first (0 = keep every run). Saved by this section's Save (the
  // purge section) and by the top-level Save settings.
  const [arpRunsKeepLast, setArpRunsKeepLast] = useState(5)
  const [defaultTiming, setDefaultTiming] = useState('T3')
  const [notificationsEnabled, setNotificationsEnabled] = useState(true)
  // Rogue device alerts (Alembic 0011, WS-A): when off, newly
  // discovered untrusted devices raise no rogue_device notification.
  const [rogueAlertsEnabled, setRogueAlertsEnabled] = useState(true)
  /** Max hosts per scan (still enforced) — edited in Scan defaults. */
  const [maxScanHosts, setMaxScanHosts] = useState(1024)
  // Name targets (scan-by-name): DNS search domain for PQDNs and an
  // optional DNS server. Both empty = the system defaults (the
  // container already resolves corp.example, so normally untouched).
  // Superadmin-only to change, like the other scope keys.
  const [dnsSearchDomain, setDnsSearchDomain] = useState('')
  const [dnsServer, setDnsServer] = useState('')
  // A10: how scan ingest treats the auto-classifier — 'suggest'
  // (default: record a suggestion only, never change a class) or
  // 'apply' (set the class, never overriding a manual class).
  const [autoClassificationMode, setAutoClassificationMode] = useState<'suggest' | 'apply'>('suggest')
  const [radiusEnabled, setRadiusEnabled] = useState(false)
  const [radiusHost, setRadiusHost] = useState('')
  const [radiusPort, setRadiusPort] = useState(1812)
  const [radiusSecret, setRadiusSecret] = useState('')
  const [radiusTimeout, setRadiusTimeout] = useState(5)
  const [radiusRetries, setRadiusRetries] = useState(2)
  const [roleMapRows, setRoleMapRows] = useState<RoleMapRow[]>([])
  const [testUser, setTestUser] = useState('')
  const [testPass, setTestPass] = useState('')
  const [testResult, setTestResult] = useState('')
  const [testBusy, setTestBusy] = useState(false)
  // 1.36.0 unified authentication: method order + TACACS+ + Entra.
  const [authMethodOrder, setAuthMethodOrder] = useState<string[]>(['radius', 'tacacs', 'local'])
  const [tacacsEnabled, setTacacsEnabled] = useState(false)
  const [tacacsHost, setTacacsHost] = useState('')
  const [tacacsPort, setTacacsPort] = useState(49)
  const [tacacsSecret, setTacacsSecret] = useState('')
  const [tacacsAuthType, setTacacsAuthType] = useState('pap')
  const [tacacsTimeout, setTacacsTimeout] = useState(5)
  const [tacacsRetries, setTacacsRetries] = useState(2)
  const [tacacsRoleAttr, setTacacsRoleAttr] = useState('mosnic-role')
  const [tacacsRoleMapRows, setTacacsRoleMapRows] = useState<RoleMapRow[]>([])
  const [tacacsPrivMapRows, setTacacsPrivMapRows] = useState<RoleMapRow[]>([])
  const [tacacsTestUser, setTacacsTestUser] = useState('')
  const [tacacsTestPass, setTacacsTestPass] = useState('')
  const [tacacsTestResult, setTacacsTestResult] = useState('')
  const [tacacsTestBusy, setTacacsTestBusy] = useState(false)
  const [entraEnabled, setEntraEnabled] = useState(false)
  const [entraTenantId, setEntraTenantId] = useState('')
  const [entraClientId, setEntraClientId] = useState('')
  const [entraClientSecret, setEntraClientSecret] = useState('')
  const [entraPublicBaseUrl, setEntraPublicBaseUrl] = useState('https://mosnic.local:8443')
  const [entraRoleMapRows, setEntraRoleMapRows] = useState<RoleMapRow[]>([])
  const [entraTestResult, setEntraTestResult] = useState('')
  const [entraTestBusy, setEntraTestBusy] = useState(false)
  const [smtpProvider, setSmtpProvider] = useState('yahoo')
  const [smtpHost, setSmtpHost] = useState('smtp.mail.yahoo.com')
  const [smtpPort, setSmtpPort] = useState(587)
  const [smtpUseTls, setSmtpUseTls] = useState(true)
  const [smtpUser, setSmtpUser] = useState('')
  const [smtpPassword, setSmtpPassword] = useState('')
  const [smtpFrom, setSmtpFrom] = useState('')
  // Telegram bot token (Alembic 0025): SYSTEM-level — the token
  // identifies the bot itself, so it is shared by every user's
  // Telegram alerts. Each user's own chat id lives in their My
  // settings instead. Masked like the other secrets ("********"
  // keeps the stored token on save).
  const [telegramBotToken, setTelegramBotToken] = useState('')
  // NetBox system default (Alembic 0025): the global URL + token a
  // user falls back to when they never connected their own NetBox
  // in My settings. Masked token, same convention as the others.
  const [netboxUrl, setNetboxUrl] = useState('')
  const [netboxToken, setNetboxToken] = useState('')
  // IPAM lookup kill-switch (1.11.0): the global off-switch for the
  // NetBox IPAM lookup tab. On by default.
  const [netboxLookupEnabled, setNetboxLookupEnabled] = useState(true)
  // NetBox write-back (1.35.0): off by default, review mode, separate
  // write token. One record state mirrors the settings keys.
  const [netboxWb, setNetboxWb] = useState<Record<string, string>>({
    netbox_writeback_enabled: 'false', netbox_writeback_mode: 'review',
    netbox_write_url: '', netbox_write_token: '',
    netbox_writeback_tag_name: 'MosNIC discovered',
    netbox_writeback_tag_slug: 'mosnic-discovered',
    netbox_writeback_default_site_name: '', netbox_writeback_default_site_slug: '',
    netbox_writeback_use_default_site: 'false',
    netbox_writeback_default_tenant_name: '', netbox_writeback_default_tenant_slug: '',
    netbox_writeback_default_role_name: 'Network device',
    netbox_writeback_default_role_slug: 'network-device',
    netbox_writeback_placeholder_manufacturer: 'Unknown',
    netbox_writeback_placeholder_device_type: 'Unknown network device',
    netbox_writeback_placeholder_platform: '',
    netbox_writeback_placeholder_manufacturer_slug: '',
    netbox_writeback_placeholder_device_type_slug: '',
    netbox_writeback_placeholder_platform_slug: '',
    netbox_writeback_prefix_bootstrap: 'false',
    netbox_writeback_neighbour_creation: 'false',
    netbox_writeback_cable_creation: 'false',
    netbox_writeback_auto_apply: 'false',
    netbox_writeback_object_types: '',
  })
  const setWb = (key: string, value: string) =>
    setNetboxWb((prev) => ({ ...prev, [key]: value }))
  // 1.12.0 syslog / SIEM: the global kill-switch (off by default),
  // the hostname the SIEM sees, the optional PEN, and the queue cap.
  const [syslogEnabled, setSyslogEnabled] = useState(false)
  const [syslogHostname, setSyslogHostname] = useState('mosnic')
  const [syslogPen, setSyslogPen] = useState('')
  const [syslogMaxQueued, setSyslogMaxQueued] = useState(10000)
  // 1.18.0 syslog ingest (INBOUND): the kill-switch, owned networks
  // (what counts as yours), retention + caps, alert thresholds, the
  // per-source rate cap, and the DNS toggle. Owned networks are one
  // entry per line — "Label: 192.168.1.0/24" or a bare network.
  const [siEnabled, setSiEnabled] = useState(false)
  const [siOwnedNetworks, setSiOwnedNetworks] = useState('')
  const [siRawRetentionHours, setSiRawRetentionHours] = useState(24)
  const [siRawCapRows, setSiRawCapRows] = useState(500000)
  const [siMinuteRetentionDays, setSiMinuteRetentionDays] = useState(90)
  const [siHourlyRetentionDays, setSiHourlyRetentionDays] = useState(365)
  const [siRateThreshold, setSiRateThreshold] = useState(500)
  const [siRateWindowMinutes, setSiRateWindowMinutes] = useState(5)
  const [siFloodThreshold, setSiFloodThreshold] = useState(10000)
  const [siSilentMinutes, setSiSilentMinutes] = useState(30)
  const [siAlertCooldownMinutes, setSiAlertCooldownMinutes] = useState(15)
  const [siGlobalRateCap, setSiGlobalRateCap] = useState(5000)
  const [siDnsEnabled, setSiDnsEnabled] = useState(true)
  const [siSources, setSiSources] = useState<{ id: string; name: string; kind: string; enabled: boolean; status: string }[]>([])
  // 1.23.0 threat intelligence feeds: the kill-switch (off by
  // default), the per-feed list, the recency filter, the allowlist,
  // the optional abuse.ch key (masked like the other secrets), the
  // blocklist token (masked — "********" when one is saved), and the
  // CVE watch list. Feed status comes from GET /ioc/status, loaded
  // for superadmins below. The rotated token is shown once and never
  // stored anywhere — not in state that survives the page, and never
  // in localStorage.
  const [iocEnabled, setIocEnabled] = useState(false)
  const [iocFeeds, setIocFeeds] = useState<Record<IocFeedKey, IocFeedConfig>>(defaultIocFeeds())
  const [iocMaxAgeDays, setIocMaxAgeDays] = useState(730)
  const [iocAllowlist, setIocAllowlist] = useState('')
  const [abusechAuthKey, setAbusechAuthKey] = useState('')
  const [iocBlocklistToken, setIocBlocklistToken] = useState('')
  const [iocStatus, setIocStatus] = useState<IocStatus | null>(null)
  const [cveWatchList, setCveWatchList] = useState<string[]>([])
  const [cveWatchDraft, setCveWatchDraft] = useState('')
  // 1.30.13 CVE watch alert floor: none/low/medium/high/critical.
  // Alerts only — the header feed and /cve-watch page show every
  // severity regardless, and lowering it never retro-alerts.
  const [cveWatchMinSeverity, setCveWatchMinSeverity] = useState('none')
  const [rotateBusy, setRotateBusy] = useState(false)
  const [rotatedToken, setRotatedToken] = useState<string | null>(null)
  const [tokenCopied, setTokenCopied] = useState(false)
  const [emailTestRecipient, setEmailTestRecipient] = useState('')
  // 1.30.1 D4: legacy seed-discovery credential values (Alembic
  // 0022, A9). The inputs are gone — the vault is the home — but
  // the state still loads the rows and the saves still echo them
  // back unchanged, so the inert rows are never wiped by a save.
  // Secrets come back masked ("********") when stored; sending the
  // mask (or "") back keeps the stored value (backend rule, same
  // as the RADIUS secret / SMTP password above).
  const [snmpCommunity, setSnmpCommunity] = useState('')
  const [snmpUseDefaultCommunity, setSnmpUseDefaultCommunity] = useState(false)
  const [wmiUsername, setWmiUsername] = useState('')
  const [wmiPassword, setWmiPassword] = useState('')
  const [wmiDomain, setWmiDomain] = useState('')
  // 1.28.0 SSH collector credentials (password-only in v1 — no key
  // field). They live in the vault (kind ssh_password), managed in
  // the Credentials section below — never duplicated here. (Before
  // 1.30.1 D4 the Seed discovery section held its own SSH inputs
  // and upserted the global "SSH default login" row; that is gone
  // — the row itself survives as an ordinary vault row.)
  // 1.28.0 patch tracking (Updates section): the kill-switch and the
  // posture-score toggle, both on by default.
  const [patchTrackingEnabled, setPatchTrackingEnabled] = useState(true)
  const [patchScoreEnabled, setPatchScoreEnabled] = useState(true)
  // 1.29.0 Config drift: dedicated credential rows (config.approve,
  // manager+) + the per-device collector pick (Q13 — the pick IS
  // the path; the suggestion is only a pre-fill). Secrets are never
  // returned by the API — the draft's secret is blank unless the
  // user types a replacement. Loaded for admins alongside the ARP
  // sources; a failed load leaves the section empty, never the page.
  const [driftCredentials, setDriftCredentials] = useState<ConfigDriftCredential[]>([])
  const [driftFamilies, setDriftFamilies] = useState<ConfigDriftFamily[]>([])
  const [driftAssignments, setDriftAssignments] = useState<ConfigDriftAssignment[]>([])
  const [driftLoading, setDriftLoading] = useState(false)
  const [driftError, setDriftError] = useState('')
  const [driftCredDraft, setDriftCredDraft] = useState<{ id?: string; name: string; kind: string; family: string; scope: string; username: string; secret: string } | null>(null)
  const [driftCredSaving, setDriftCredSaving] = useState(false)
  const [driftCredDeleteTarget, setDriftCredDeleteTarget] = useState<ConfigDriftCredential | null>(null)
  const [driftAssignBusy, setDriftAssignBusy] = useState<Record<string, boolean>>({})
  // 1.10.0 engines: one state object for all 30 engine keys
  // (ENGINE_SETTING_DEFAULTS above) instead of 30 useState hooks.
  // Values are the backend's strings ("true"/"false", numbers as
  // strings); missing keys fall back to the defaults above.
  const [engineSettings, setEngineSettings] = useState<Record<string, string>>({})
  const eng = (key: string): string => engineSettings[key] ?? ENGINE_SETTING_DEFAULTS[key] ?? ''
  const engBool = (key: string): boolean => eng(key) === 'true'
  const setEng = (key: string, value: string) =>
    setEngineSettings((prev) => ({ ...prev, [key]: value }))
  const setEngBool = (key: string, value: boolean) => setEng(key, value ? 'true' : 'false')
  const [emailTestResult, setEmailTestResult] = useState('')
  const [emailTestBusy, setEmailTestBusy] = useState(false)
  const [emailRows, setEmailRows] = useState<EmailNotifRow[]>([])
  // 1.10.7 ARP sources (superadmin only): the source list plus the
  // open editor draft, per-source Test results, and the delete target.
  const [arpSources, setArpSources] = useState<ArpSource[]>([])
  const [arpLoading, setArpLoading] = useState(false)
  const [arpError, setArpError] = useState('')
  const [arpDraft, setArpDraft] = useState<ArpSourceDraft | null>(null)
  const [arpSaving, setArpSaving] = useState(false)
  const [arpTestResults, setArpTestResults] = useState<Record<string, ArpTestResult>>({})
  const [arpTestBusy, setArpTestBusy] = useState<Record<string, boolean>>({})
  const [arpSyncBusy, setArpSyncBusy] = useState<Record<string, boolean>>({})
  const [arpDeleteTarget, setArpDeleteTarget] = useState<ArpSource | null>(null)
  // 1.14.0 engine credentials (superadmin only): the vault list plus
  // the open editor draft and the delete target. Secrets are never
  // returned by the API — the draft's secret is blank unless the
  // user types a replacement.
  const [credentials, setCredentials] = useState<EngineCredential[]>([])
  const [credLoading, setCredLoading] = useState(false)
  const [credError, setCredError] = useState('')
  const [credDraft, setCredDraft] = useState<CredDraft | null>(null)
  const [credSaving, setCredSaving] = useState(false)
  const [credTestBusy, setCredTestBusy] = useState<Record<string, boolean>>({})
  const [credDeleteTarget, setCredDeleteTarget] = useState<EngineCredential | null>(null)
  // 1.28.0: devices for the credential scope picker (device-scoped
  // rows apply to one host). Loaded with the vault list; a failed
  // load leaves the picker empty, never the page.
  const [credDevices, setCredDevices] = useState<Device[]>([])
  // 1.30.1 D4: tags for the group scope picker (a group-scoped row
  // applies to every device carrying the tag — tags are the only
  // device grouping in MosNIC). Same load pattern as the devices.
  const [credTags, setCredTags] = useState<TagInfo[]>([])
  // TOTP: roles that must have two-factor enabled (comma-separated
  // role names; empty = nobody is forced). Backend stores it as the
  // totp_required_roles setting (JSON list, default []).
  const [totpRequiredRoles, setTotpRequiredRoles] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  // Collapsible sections (1.8.1): per-section collapse remembered in
  // localStorage; per-section save state + feedback, keyed by section.
  // 1.25.0: the state lives in the shared useCollapseAll hook
  // (frontend/src/components/useCollapseAll.ts) so My Settings and
  // Roles use the same behaviour. Engine rows default COLLAPSED —
  // the hook's `toggle` flips the effective state, which also fixes
  // the old first-click-no-op: toggling a never-touched engine row
  // used to store `true` (still collapsed) instead of expanding it.
  const {
    isCollapsed,
    toggle: toggleSection,
    collapseAll: collapseAllIds,
    expandAll: expandAllIds,
  } = useCollapseAll(SETTINGS_COLLAPSED_KEY, {
    defaultCollapsed: (id) => id.startsWith('engine-'),
  })
  const [sectionBusy, setSectionBusy] = useState<Record<string, boolean>>({})
  const [sectionFeedback, setSectionFeedback] = useState<Record<string, SectionFeedback>>({})
  // 1.17.13 §3.6: the in-page engine filter — transient, never
  // persisted (a persisted filter would hide engines on the next
  // visit). It matches the engine name and its one-line summary.
  const [engineFilter, setEngineFilter] = useState('')
  // 1.25.0 page filter (settings-ux-brief.md §5, D6) — the same
  // transient pattern, extended to the whole page. Matches section
  // titles + field labels + setting key names, case-insensitive
  // substring. The keys are taken from the same SECTION_KEYS map the
  // saves use, so a renamed key cannot drift out of the filter; the
  // titles and labels are listed once per section below (the JSX
  // field labels are the source of truth — update this list with
  // them when a section gains or renames a field).
  const [pageFilter, setPageFilter] = useState('')
  const pageQuery = pageFilter.trim().toLowerCase()
  const filtering = pageQuery !== ''
  const SECTION_SEARCH_TEXT: Record<string, string> = {
    'scan-defaults': 'Scan defaults Max concurrent scans Default timing template Data retention Notifications enabled Rogue device alerts Auto-classification Max hosts per scan DNS search domain DNS server',
    'seed-discovery': 'Seed discovery SNMP WMI SSH default community public',
    'updates': 'Updates Patch tracking Patch tracking enabled Patch score enabled',
    'config-drift': 'Config drift Config drift enabled Nightly hour Nightly minute Retention days Collector Credentials Assignment',
    'engine-credentials': 'Credentials Name Kind Source Access key id Session token Tenant id Client id Subscription id SSH Username Scope Device Group Tag Engine Password SNMP community WMI',
    authentication: 'Authentication Local sign-in Method order RADIUS authentication RADIUS server TACACS+ server Entra ID SSO Microsoft Tenant Client secret Redirect URI Two-factor authentication Roles that require two-factor authentication Port Shared secret Timeout Retries Test username Test password',
    email: 'Email SMTP Provider SMTP host Port Username App password From address Test recipient',
    notifications: 'Notifications system Telegram bot token',
    netbox: 'NetBox system default NetBox URL NetBox API token write-back write token tag slug default site tenant role mode review assisted strict neighbour prefix cable auto apply object types filter devices interfaces IP addresses prefixes VLANs modules platforms cables supporting catalogue',
    syslog: 'Syslog SIEM Syslog hostname IANA PEN Queue cap Owned networks Per-source rate cap',
    'syslog-ingest': 'Syslog ingest Owned networks Per-source rate cap Raw lines kept Raw lines cap Minute rollups kept Hourly rollups kept Rate alert threshold Rate window Flood threshold Silence threshold Alert cooldown',
    'threat-intel': 'Threat intelligence feeds CIRCL botvrij Spamhaus DROP abuse.ch key listings from the last Allowlist CVE watch Vendor or product Minimum severity for CVE watch alerts alert floor alerts only Firewall blocklists blocklist token',
    'arp-sources': 'ARP sources Name Device kind Method Host Port Sync interval Priority API key API secret SSH username SSH password SSH private key SNMP username community security level Auth protocol Privacy protocol Privacy password SNMP context SNMP engine ID TLS fingerprint',
    'discovery-correlation': 'Correlation Auto-resolve Disappeared polls Run on ingest Conflicts Merge',
    'discovery-polling': 'Discovery polling Poll interval Poll targets Seed list',
    appearance: 'Appearance Theme Icon set Topology icons Midnight teal Daylight Graphite violet Cisco stencils',
    purge: 'Data retention purge ARP sync runs to keep Older than Findings severity',
  }
  function sectionSearchText(id: string): string {
    if (id === 'engines') {
      return `Engines ${ENGINE_ROWS.map((r) => `${r.name} ${engineSummary(r.id)}`).join(' ')}`
    }
    const keys = (SECTION_KEYS as Record<string, string[]>)[id] ?? []
    return `${SECTION_SEARCH_TEXT[id] ?? ''} ${keys.join(' ')}`
  }
  function matchesSection(id: string): boolean {
    if (!filtering) return true
    return sectionSearchText(id).toLowerCase().includes(pageQuery)
  }

  /** What the user sees: the stored collapse state, except while
   *  the page filter is active — then a matching card is shown
   *  expanded even if the user had it collapsed (D6). Temporary
   *  and never persisted. */
  function effectiveCollapsed(id: string): boolean {
    return filtering ? false : isCollapsed(id)
  }

  // 1.25.0: these MUST sit above the filter block below — the
  // visibleFilterableIds .filter() reads isAdmin / canPurge while
  // the component renders, so declaring them after it throws
  // "Cannot access before initialization" and the whole page
  // crashes (found by the 1.25.0 browser pass).
  const { hasPermission, isAdmin } = useAuth()
  // Viewing settings needs settings.view (route guard); changing them
  // needs settings.edit — without it the form is read-only.
  const canEdit = hasPermission('settings.edit')
  const canPurge = hasPermission('purge.run')
  // 1.29.0 Config drift: credentials + collector picks need
  // config.approve (manager+), like a baseline approval.
  const canApproveDrift = hasPermission('config.approve')

  /** The 12 engine rows in the Engines group (1.17.13, brief §3.2).
   *  The summary says the engine's job in plain words plus its key
   *  defaults — it is what the §3.6 filter matches on, so a summary
   *  that only listed values could never be found by job.
   *  1.25.2: this MUST sit above the filter block below — the
   *  engines search text (sectionSearchText) maps over it while the
   *  component renders, so declaring it after the block crashed
   *  the page the moment the user typed in the filter ("Cannot
   *  access '$f' before initialization", found by the 1.25.1
   *  browser pass). A plain literal, no dependencies, so moving it
   *  is safe. */
  const ENGINE_ROWS: { id: SettingsSectionId; name: string; enabledKey: string }[] = [
    { id: 'engine-harvester', name: 'theHarvester', enabledKey: 'harvester_enabled' },
    { id: 'engine-masscan', name: 'Masscan', enabledKey: 'masscan_enabled' },
    { id: 'engine-amass', name: 'Amass', enabledKey: 'amass_enabled' },
    { id: 'engine-whatweb', name: 'WhatWeb', enabledKey: 'whatweb_enabled' },
    { id: 'engine-nikto', name: 'Nikto', enabledKey: 'nikto_enabled' },
    { id: 'engine-gobuster', name: 'Gobuster', enabledKey: 'gobuster_enabled' },
    { id: 'engine-ffuf', name: 'ffuf', enabledKey: 'ffuf_enabled' },
    { id: 'engine-snmp', name: 'SNMP', enabledKey: 'snmp_enabled' },
    { id: 'engine-zmap', name: 'ZMap', enabledKey: 'zmap_enabled' },
    { id: 'engine-prowler', name: 'Prowler', enabledKey: 'prowler_enabled' },
    { id: 'engine-massdns', name: 'massdns', enabledKey: 'massdns_enabled' },
    { id: 'engine-subfinder', name: 'subfinder', enabledKey: 'subfinder_enabled' },
    // 1.27.0 Deep Discovery methods.
    { id: 'engine-neighbours', name: 'Neighbours', enabledKey: 'neighbours_enabled' },
    { id: 'engine-wmi', name: 'WMI', enabledKey: 'wmi_enabled' },
    // 1.28.0 SSH collector — the Linux equivalent of WMI.
    { id: 'engine-ssh', name: 'SSH', enabledKey: 'ssh_enabled' },
    { id: 'engine-sweep', name: 'LAN sweep', enabledKey: 'sweep_enabled' },
    { id: 'engine-zeroconf', name: 'mDNS / SSDP', enabledKey: 'zeroconf_enabled' },
    { id: 'engine-banner', name: 'Banner', enabledKey: 'banner_enabled' },
    { id: 'traffic', name: 'Traffic (NetFlow)', enabledKey: 'traffic_enabled' },
    { id: 'engine-firewall', name: 'Firewall', enabledKey: 'firewall_enabled' },
    // 1.32.0 NetExec — off by default.
    { id: 'engine-netexec', name: 'NetExec', enabledKey: 'netexec_enabled' },
    // 1.33.0 BloodHound CE — off by default.
    { id: 'engine-bloodhound', name: 'BloodHound', enabledKey: 'bloodhound_enabled' },
    // 1.34.0 Traceroute — off by default.
    { id: 'engine-traceroute', name: 'Traceroute', enabledKey: 'traceroute_enabled' },
  ]

  /** Every collapsible unit on the page (1.25.0): the 17 section
   *  cards plus the Engines container. Engine rows are appended
   *  separately (they default collapsed). */
  const SECTION_IDS: string[] = ['scan-defaults', 'seed-discovery', 'engine-credentials', 'authentication', 'email', 'notifications', 'netbox', 'syslog', 'syslog-ingest', 'threat-intel', 'updates', 'config-drift', 'arp-sources', 'purge', 'discovery-correlation', 'discovery-polling', 'appearance']
  /** The filterable units this user can see (ARP sources only for
   *  admins, purge only for users who may purge) and how many of
   *  them match — the "N of M sections shown" count. */
  const FILTERABLE_IDS = [...SECTION_IDS, 'engines']
  const visibleFilterableIds = FILTERABLE_IDS.filter(
    (id) => (id === 'arp-sources' ? isAdmin : id === 'purge' ? canPurge : true),
  )
  const matchingSectionCount = visibleFilterableIds.filter(matchesSection).length
  const { push } = useToast()
  // Data retention purges reuse the same purge endpoints as the list
  // pages (scans/reports/devices/findings/logs) and need purge.run.
  // `purgeTarget` names the entity the confirm dialog is about.
  type PurgeTarget = 'scans' | 'reports' | 'devices' | 'findings' | 'logs'
  const [retentionAge, setRetentionAge] = useState('')
  const [purgeTarget, setPurgeTarget] = useState<PurgeTarget | null>(null)
  const [purgeArchivedOnly, setPurgeArchivedOnly] = useState(false)
  const [purgeSeverity, setPurgeSeverity] = useState('')

  const PURGE_LABELS: Record<PurgeTarget, string> = {
    scans: 'scans',
    reports: 'reports',
    devices: 'devices',
    findings: 'findings',
    logs: 'audit logs',
  }

  /** Purge description in words (the dialog states exactly what goes). */
  function purgeDescription(): string {
    if (!purgeTarget) return ''
    const age = retentionAge.trim() ? Number(retentionAge) : null
    const what =
      purgeTarget === 'logs'
        ? age !== null && Number.isFinite(age)
          ? `audit log rows older than ${age} days`
          : 'ALL audit log rows'
        : purgeTarget === 'devices'
          ? age !== null && Number.isFinite(age)
            ? `devices not seen for over ${age} days`
            : 'ALL devices'
          : age !== null && Number.isFinite(age)
            ? `${PURGE_LABELS[purgeTarget]} older than ${age} days`
            : `ALL ${PURGE_LABELS[purgeTarget]}`
    const severityPart = purgeTarget === 'findings' && purgeSeverity ? ` with severity “${purgeSeverity}”` : ''
    const archivedPart = purgeTarget !== 'logs' && purgeArchivedOnly ? ' (archived only)' : ''
    return `Deletes ${what}${severityPart}${archivedPart}. This is permanent and cannot be undone.`
  }

  /** Purging everything (no filters) needs a typed PURGE confirmation. */
  function purgeNeedsTyping(): boolean {
    if (!purgeTarget) return false
    if (purgeTarget === 'logs') return !retentionAge.trim()
    return !retentionAge.trim() && !purgeArchivedOnly && !(purgeTarget === 'findings' && purgeSeverity)
  }

  async function runPurge() {
    if (!purgeTarget) return
    const age = retentionAge.trim() ? Number(retentionAge) : undefined
    if (age !== undefined && (!Number.isFinite(age) || age < 0)) {
      push('error', 'Age must be a number of days (0 or more)')
      return
    }
    try {
      let deleted: number
      switch (purgeTarget) {
        case 'scans':
          deleted = (await api.purgeScans({ older_than_days: age, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'reports':
          deleted = (await api.purgeReports({ older_than_days: age, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'devices':
          deleted = (await api.purgeDevices({ older_than_days: age, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'findings':
          deleted = (await api.purgeFindings({ older_than_days: age, severity: purgeSeverity || undefined, archived_only: purgeArchivedOnly || undefined })).deleted
          break
        case 'logs':
          if (age === undefined) {
            push('error', 'Enter an age in days (0 or more) to purge logs')
            return
          }
          deleted = (await api.purgeLogs(age)).deleted
          break
      }
      push('success', `Purged ${deleted} ${PURGE_LABELS[purgeTarget]}`)
      setPurgeTarget(null)
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }
  // 1.10.7: the ARP sources section is superadmin-only, so the list
  // is only fetched for superadmins. Same for the 1.14.0 engine
  // credentials vault (settings.edit is superadmin-only).
  useEffect(() => {
    if (isAdmin) {
      void loadArpSources()
      void loadCredentials()
      // 1.29.0: Config drift credentials, families and assignments.
      void loadDrift()
      // 1.28.0: devices for the credential scope picker (a failed
      // load leaves the picker empty, never the page).
      api
        .get<Device[]>('/devices?skip=0&limit=500')
        .then((rows) => setCredDevices(asArray<Device>(rows)))
        .catch(() => setCredDevices([]))
      // 1.30.1 D4: tags for the group scope picker — same pattern.
      api.getTags()
        .then((rows) => setCredTags(asArray<TagInfo>(rows)))
        .catch(() => setCredTags([]))
      // 1.18.0: the syslog ingest sources list in the section below
      // (read-only here — sources are managed on the Syslog ingest
      // page). A failure leaves the list empty, never the page.
      api.listSyslogIngestSources()
        .then((rows) => setSiSources(rows.map((s) => ({ id: s.id, name: s.name, kind: s.kind, enabled: s.enabled, status: s.status }))))
        .catch(() => setSiSources([]))
      // 1.23.0: the threat-feed status for the section below
      // (read-only here — a failure leaves the status lines blank,
      // never the page).
      getIocStatus()
        .then(setIocStatus)
        .catch(() => setIocStatus(null))
    }
    // loadArpSources / loadCredentials are hoisted function
    // declarations below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAdmin])

  /** Apply settings returned by the backend. With `only`, apply
   *  just those keys (per-section save) so unsaved edits in other
   *  sections are left exactly as typed. */
  function applySettings(s: SettingsResponse, only?: Set<string>) {
    const has = (k: string) => !only || only.has(k)
    if (has('max_concurrent_scans')) setMaxConcurrent(toNum(s.max_concurrent_scans, 3))
    if (has('scan_retention_days')) setRetentionDays(toNum(s.scan_retention_days, 90))
    // 1.17.11 ARP sync controls: sync runs kept per source (0–100,
    // 0 = keep every run). Clamped to the backend's range so a
    // hand-edited value can never widen the retention.
    if (has('arp_runs_keep_last')) setArpRunsKeepLast(Math.min(100, Math.max(0, toNum(s.arp_runs_keep_last, 5))))
    if (has('default_timing')) setDefaultTiming(typeof s.default_timing === 'string' && s.default_timing ? s.default_timing : 'T3')
    if (has('notifications_enabled')) setNotificationsEnabled(s.notifications_enabled === undefined ? true : String(s.notifications_enabled) === 'true')
    if (has('rogue_alerts_enabled')) setRogueAlertsEnabled(s.rogue_alerts_enabled === undefined ? true : String(s.rogue_alerts_enabled) === 'true')
    if (has('max_scan_hosts')) setMaxScanHosts(toNum(s.max_scan_hosts, 1024))
    if (has('dns_search_domain')) setDnsSearchDomain(typeof s.dns_search_domain === 'string' ? s.dns_search_domain : '')
    if (has('dns_server')) setDnsServer(typeof s.dns_server === 'string' ? s.dns_server : '')
    if (has('auto_classification_mode')) setAutoClassificationMode(s.auto_classification_mode === 'apply' ? 'apply' : 'suggest')
    if (has('radius_enabled')) setRadiusEnabled(s.radius_enabled === undefined ? false : String(s.radius_enabled) === 'true')
    if (has('radius_host')) setRadiusHost(typeof s.radius_host === 'string' ? s.radius_host : '')
    if (has('radius_port')) setRadiusPort(toNum(s.radius_port, 1812))
    if (has('radius_secret')) setRadiusSecret(typeof s.radius_secret === 'string' ? s.radius_secret : '')
    if (has('radius_timeout')) setRadiusTimeout(toNum(s.radius_timeout, 5))
    if (has('radius_retries')) setRadiusRetries(toNum(s.radius_retries, 2))
    if (has('radius_role_map')) setRoleMapRows(parseRoleMap(s.radius_role_map))
    if (has('auth_method_order')) {
      try {
        const parsed = typeof s.auth_method_order === 'string' ? JSON.parse(s.auth_method_order) : s.auth_method_order
        if (Array.isArray(parsed) && parsed.includes('local')) setAuthMethodOrder(parsed.map(String))
      } catch { /* keep default order */ }
    }
    if (has('tacacs_enabled')) setTacacsEnabled(String(s.tacacs_enabled) === 'true')
    if (has('tacacs_host')) setTacacsHost(typeof s.tacacs_host === 'string' ? s.tacacs_host : '')
    if (has('tacacs_port')) setTacacsPort(toNum(s.tacacs_port, 49))
    if (has('tacacs_secret')) setTacacsSecret(typeof s.tacacs_secret === 'string' ? s.tacacs_secret : '')
    if (has('tacacs_auth_type')) setTacacsAuthType(typeof s.tacacs_auth_type === 'string' ? s.tacacs_auth_type : 'pap')
    if (has('tacacs_timeout')) setTacacsTimeout(toNum(s.tacacs_timeout, 5))
    if (has('tacacs_retries')) setTacacsRetries(toNum(s.tacacs_retries, 2))
    if (has('tacacs_role_attr')) setTacacsRoleAttr(typeof s.tacacs_role_attr === 'string' && s.tacacs_role_attr ? s.tacacs_role_attr : 'mosnic-role')
    if (has('tacacs_role_map')) setTacacsRoleMapRows(parseRoleMap(s.tacacs_role_map))
    if (has('tacacs_priv_map')) setTacacsPrivMapRows(parseRoleMap(s.tacacs_priv_map))
    if (has('entra_enabled')) setEntraEnabled(String(s.entra_enabled) === 'true')
    if (has('entra_tenant_id')) setEntraTenantId(typeof s.entra_tenant_id === 'string' ? s.entra_tenant_id : '')
    if (has('entra_client_id')) setEntraClientId(typeof s.entra_client_id === 'string' ? s.entra_client_id : '')
    if (has('entra_client_secret')) setEntraClientSecret(typeof s.entra_client_secret === 'string' ? s.entra_client_secret : '')
    if (has('entra_public_base_url')) setEntraPublicBaseUrl(typeof s.entra_public_base_url === 'string' && s.entra_public_base_url ? s.entra_public_base_url : 'https://mosnic.local:8443')
    if (has('entra_role_map')) setEntraRoleMapRows(parseRoleMap(s.entra_role_map))
    if (has('smtp_provider')) setSmtpProvider(typeof s.smtp_provider === 'string' && s.smtp_provider in SMTP_PRESETS ? s.smtp_provider : 'yahoo')
    if (has('smtp_host')) setSmtpHost(typeof s.smtp_host === 'string' ? s.smtp_host : 'smtp.mail.yahoo.com')
    if (has('smtp_port')) setSmtpPort(toNum(s.smtp_port, 587))
    if (has('smtp_use_tls')) setSmtpUseTls(s.smtp_use_tls === undefined ? true : String(s.smtp_use_tls) === 'true')
    if (has('smtp_user')) setSmtpUser(typeof s.smtp_user === 'string' ? s.smtp_user : '')
    if (has('smtp_password')) setSmtpPassword(typeof s.smtp_password === 'string' ? s.smtp_password : '')
    if (has('smtp_from')) {
      setSmtpFrom(typeof s.smtp_from === 'string' ? s.smtp_from : '')
      if (typeof s.smtp_from === 'string' && s.smtp_from) setEmailTestRecipient(s.smtp_from)
    }
    if (has('telegram_bot_token')) setTelegramBotToken(typeof s.telegram_bot_token === 'string' ? s.telegram_bot_token : '')
    if (has('netbox_url')) setNetboxUrl(typeof s.netbox_url === 'string' ? s.netbox_url : '')
    if (has('netbox_token')) setNetboxToken(typeof s.netbox_token === 'string' ? s.netbox_token : '')
    if (has('netbox_lookup_enabled')) setNetboxLookupEnabled(s.netbox_lookup_enabled === undefined ? true : String(s.netbox_lookup_enabled) === 'true')
    setNetboxWb((prev) => {
      const next = { ...prev }
      for (const key of Object.keys(prev)) {
        if (has(key) && typeof s[key] === 'string') next[key] = s[key] as string
      }
      return next
    })
    // 1.12.0 syslog / SIEM: off by default — nothing is sent until
    // the user turns it on.
    if (has('syslog_enabled')) setSyslogEnabled(s.syslog_enabled === undefined ? false : String(s.syslog_enabled) === 'true')
    if (has('syslog_hostname')) setSyslogHostname(typeof s.syslog_hostname === 'string' && s.syslog_hostname ? s.syslog_hostname : 'mosnic')
    if (has('syslog_pen')) setSyslogPen(typeof s.syslog_pen === 'string' ? s.syslog_pen : '')
    if (has('syslog_max_queued')) setSyslogMaxQueued(toNum(s.syslog_max_queued, 10000))
    // 1.18.0 syslog ingest (INBOUND): off by default. The owned
    // networks value is stored as text (one entry per line, or a
    // JSON object/list) — keep it verbatim in the editor. A value
    // that arrives as a list/object is shown one entry per line.
    if (has('syslog_ingest_enabled')) setSiEnabled(s.syslog_ingest_enabled === undefined ? false : String(s.syslog_ingest_enabled) === 'true')
    if (has('syslog_ingest_owned_networks')) {
      const v = s.syslog_ingest_owned_networks
      if (typeof v === 'string') setSiOwnedNetworks(v)
      else if (Array.isArray(v)) setSiOwnedNetworks(v.map((e) => typeof e === 'string' ? e : JSON.stringify(e)).join('\n'))
      else if (v && typeof v === 'object') setSiOwnedNetworks(Object.entries(v as Record<string, string>).map(([k, net]) => `${k}: ${net}`).join('\n'))
      else setSiOwnedNetworks('')
    }
    if (has('syslog_ingest_raw_retention_hours')) setSiRawRetentionHours(toNum(s.syslog_ingest_raw_retention_hours, 24))
    if (has('syslog_ingest_raw_cap_rows')) setSiRawCapRows(toNum(s.syslog_ingest_raw_cap_rows, 500000))
    if (has('syslog_ingest_minute_retention_days')) setSiMinuteRetentionDays(toNum(s.syslog_ingest_minute_retention_days, 90))
    if (has('syslog_ingest_hourly_retention_days')) setSiHourlyRetentionDays(toNum(s.syslog_ingest_hourly_retention_days, 365))
    if (has('syslog_ingest_rate_threshold')) setSiRateThreshold(toNum(s.syslog_ingest_rate_threshold, 500))
    if (has('syslog_ingest_rate_window_minutes')) setSiRateWindowMinutes(toNum(s.syslog_ingest_rate_window_minutes, 5))
    if (has('syslog_ingest_flood_threshold')) setSiFloodThreshold(toNum(s.syslog_ingest_flood_threshold, 10000))
    if (has('syslog_ingest_silent_minutes')) setSiSilentMinutes(toNum(s.syslog_ingest_silent_minutes, 30))
    if (has('syslog_ingest_alert_cooldown_minutes')) setSiAlertCooldownMinutes(toNum(s.syslog_ingest_alert_cooldown_minutes, 15))
    if (has('syslog_ingest_global_rate_cap')) setSiGlobalRateCap(toNum(s.syslog_ingest_global_rate_cap, 5000))
    if (has('syslog_ingest_dns_enabled')) setSiDnsEnabled(s.syslog_ingest_dns_enabled === undefined ? true : String(s.syslog_ingest_dns_enabled) === 'true')
    // 1.23.0 threat intelligence feeds: off by default. The feeds
    // value is a JSON string; the blocklist token and the abuse.ch
    // key arrive masked ("********") when stored — sending that back
    // keeps the stored value (backend rule, same as the others).
    if (has('ioc_enabled')) setIocEnabled(s.ioc_enabled === undefined ? false : String(s.ioc_enabled) === 'true')
    if (has('ioc.feeds')) setIocFeeds(parseIocFeeds(s['ioc.feeds']))
    if (has('ioc_event_max_age_days')) setIocMaxAgeDays(toNum(s.ioc_event_max_age_days, 730))
    if (has('ioc_allowlist')) setIocAllowlist(typeof s.ioc_allowlist === 'string' ? s.ioc_allowlist : '')
    if (has('ioc_blocklist_token')) setIocBlocklistToken(typeof s.ioc_blocklist_token === 'string' ? s.ioc_blocklist_token : '')
    if (has('abusech_auth_key')) setAbusechAuthKey(typeof s.abusech_auth_key === 'string' ? s.abusech_auth_key : '')
    if (has('cve_watch_list')) setCveWatchList(parseCveWatchList(s.cve_watch_list))
    if (has('cve_watch_min_severity')) {
      const floor = String(s.cve_watch_min_severity ?? 'none').toLowerCase()
      setCveWatchMinSeverity(['none', 'low', 'medium', 'high', 'critical'].includes(floor) ? floor : 'none')
    }
    // Seed discovery legacy credentials (Alembic 0022, A9): loaded
    // only so saves echo them back unchanged (see the state
    // comment above). Secrets arrive masked ("********") when stored.
    if (has('snmp_community')) setSnmpCommunity(typeof s.snmp_community === 'string' ? s.snmp_community : '')
    if (has('snmp_use_default_community')) setSnmpUseDefaultCommunity(s.snmp_use_default_community === undefined ? false : String(s.snmp_use_default_community) === 'true')
    if (has('wmi_username')) setWmiUsername(typeof s.wmi_username === 'string' ? s.wmi_username : '')
    if (has('wmi_password')) setWmiPassword(typeof s.wmi_password === 'string' ? s.wmi_password : '')
    if (has('wmi_domain')) setWmiDomain(typeof s.wmi_domain === 'string' ? s.wmi_domain : '')
    // 1.30.1 D4: SSH collector credentials live in the vault, not
    // in settings — they are managed in the Credentials section
    // below, never from GET /settings.
    // 1.28.0 patch tracking toggles (Updates section) — on by default.
    if (has('patch_tracking_enabled')) setPatchTrackingEnabled(s.patch_tracking_enabled === undefined ? true : String(s.patch_tracking_enabled) === 'true')
    if (has('patch_score_enabled')) setPatchScoreEnabled(s.patch_score_enabled === undefined ? true : String(s.patch_score_enabled) === 'true')
    // 1.10.0 engines: merge every engine key the backend returned
    // into the single engineSettings object (missing keys keep the
    // defaults from ENGINE_SETTING_DEFAULTS).
    {
      const patch: Record<string, string> = {}
      for (const k of ENGINE_SETTING_KEYS) {
        if (has(k) && s[k] !== undefined && s[k] !== null) patch[k] = String(s[k])
      }
      if (Object.keys(patch).length > 0) {
        setEngineSettings((prev) => ({ ...prev, ...patch }))
      }
    }
    // totp_required_roles: stored as a JSON list; accept a plain
    // comma-separated string too (defensive).
    if (has('totp_required_roles')) {
      const totpRoles = s.totp_required_roles
      if (Array.isArray(totpRoles)) setTotpRequiredRoles(totpRoles.map(String).join(', '))
      else if (typeof totpRoles === 'string') {
        try {
          const parsed = totpRoles.trim() ? JSON.parse(totpRoles) : []
          setTotpRequiredRoles(Array.isArray(parsed) ? parsed.map(String).join(', ') : totpRoles)
        } catch {
          setTotpRequiredRoles(totpRoles)
        }
      } else setTotpRequiredRoles('')
    }
  }

  function loadEmailRows() {
    api
      .get('/notifications/settings')
      .then((d) =>
        setEmailRows(
          asArray<Record<string, unknown>>(d)
            .filter((r) => r.channel === 'email')
            .map((r) => {
              const cfg = (r.config ?? {}) as Record<string, unknown>
              const dest = [cfg.recipients, cfg.to, cfg.email].find((v) => typeof v === 'string' && v)
              return {
                event_type: typeof r.event_type === 'string' ? r.event_type : '',
                enabled: r.enabled === true,
                recipients: typeof dest === 'string' ? dest : '',
              }
            }),
        ),
      )
      .catch(() => setEmailRows([]))
  }

  function load() {
    setLoading(true)
    setError('')
    api
      .get<SettingsResponse>('/settings')
      .then(applySettings)
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    loadEmailRows()
  }
  useEffect(load, [])

  // 1.17.0 global search deep-link: /settings#section-<id> expands
  // that section (even when the user previously collapsed it) and
  // scrolls it into view. Runs on hash change and once the page has
  // loaded, so a link landed on while loading still resolves.
  const location = useLocation()
  useEffect(() => {
    const hash = location.hash || ''
    if (!hash.startsWith('#section-')) return
    const id = hash.slice('#section-'.length)
    if (!id) return
    // 1.25.0: expand via the shared hook (persists the expansion,
    // so the section stays open on the next visit too).
    expandAllIds([id])
    const t = window.setTimeout(() => {
      document.getElementById(`section-${id}`)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }, 100)
    return () => window.clearTimeout(t)
  }, [location.hash, loading])

  /** Switching provider pre-fills host/port/TLS from the preset. It never
   *  touches the password field, so a saved app password survives the switch. */
  function changeSmtpProvider(p: string) {
    setSmtpProvider(p)
    const preset = SMTP_PRESETS[p]
    if (preset) {
      setSmtpHost(preset.host)
      setSmtpPort(preset.port)
      setSmtpUseTls(preset.useTls)
    }
  }

  /** The payload for PUT /settings (all keys the backend reads). */
  function settingsPayload(): Record<string, string> {
    const roleMap: Record<string, string> = {}
    for (const row of roleMapRows) {
      if (row.group.trim()) roleMap[row.group.trim()] = row.role
    }
    const tacacsRoleMap: Record<string, string> = {}
    for (const row of tacacsRoleMapRows) {
      if (row.group.trim()) tacacsRoleMap[row.group.trim()] = row.role
    }
    const tacacsPrivMap: Record<string, string> = {}
    for (const row of tacacsPrivMapRows) {
      if (row.group.trim()) tacacsPrivMap[row.group.trim()] = row.role
    }
    const entraRoleMap: Record<string, string> = {}
    for (const row of entraRoleMapRows) {
      if (row.group.trim()) entraRoleMap[row.group.trim()] = row.role
    }
    return {
      max_concurrent_scans: String(maxConcurrent),
      scan_retention_days: String(retentionDays),
      // 1.17.11 ARP sync controls: sync runs kept per source.
      arp_runs_keep_last: String(arpRunsKeepLast),
      default_timing: defaultTiming,
      notifications_enabled: String(notificationsEnabled),
      rogue_alerts_enabled: String(rogueAlertsEnabled),
      max_scan_hosts: String(maxScanHosts),
      dns_search_domain: dnsSearchDomain.trim(),
      dns_server: dnsServer.trim(),
      auto_classification_mode: autoClassificationMode,
      radius_enabled: String(radiusEnabled),
      radius_host: radiusHost.trim(),
      radius_port: String(radiusPort),
      // Sending "********" back keeps the stored secret (backend rule).
      radius_secret: radiusSecret,
      radius_timeout: String(radiusTimeout),
      radius_retries: String(radiusRetries),
      radius_role_map: JSON.stringify(roleMap),
      auth_method_order: JSON.stringify(authMethodOrder),
      tacacs_enabled: String(tacacsEnabled),
      tacacs_host: tacacsHost.trim(),
      tacacs_port: String(tacacsPort),
      tacacs_secret: tacacsSecret,
      tacacs_auth_type: tacacsAuthType,
      tacacs_timeout: String(tacacsTimeout),
      tacacs_retries: String(tacacsRetries),
      tacacs_role_map: JSON.stringify(tacacsRoleMap),
      tacacs_role_attr: tacacsRoleAttr.trim() || 'mosnic-role',
      tacacs_priv_map: JSON.stringify(tacacsPrivMap),
      entra_enabled: String(entraEnabled),
      entra_tenant_id: entraTenantId.trim(),
      entra_client_id: entraClientId.trim(),
      entra_client_secret: entraClientSecret,
      entra_public_base_url: entraPublicBaseUrl.trim(),
      entra_role_map: JSON.stringify(entraRoleMap),
      smtp_provider: smtpProvider,
      smtp_host: smtpHost.trim(),
      smtp_port: String(smtpPort),
      smtp_use_tls: String(smtpUseTls),
      smtp_user: smtpUser.trim(),
      // Sending "********" (or "") back keeps the stored app password.
      smtp_password: smtpPassword,
      smtp_from: smtpFrom.trim(),
      // Telegram bot token (system-level, Alembic 0025): sending
      // "********" (or "") back keeps the stored token.
      telegram_bot_token: telegramBotToken,
      // NetBox system default (Alembic 0025): the fallback connection
      // for users who never set their own in My settings. Sending
      // "********" (or "") back keeps the stored token.
      netbox_url: netboxUrl.trim(),
      netbox_token: netboxToken,
      // IPAM lookup kill-switch (1.11.0): the global off-switch for
      // the Lookup tab on the NetBox page.
      netbox_lookup_enabled: String(netboxLookupEnabled),
      ...netboxWb,
      // Syslog / SIEM streaming (1.12.0): the global kill-switch
      // (off by default), the hostname the SIEM sees, the optional
      // PEN, and the per-destination queue cap.
      syslog_enabled: String(syslogEnabled),
      syslog_hostname: syslogHostname.trim() || 'mosnic',
      syslog_pen: syslogPen.trim(),
      syslog_max_queued: String(syslogMaxQueued),
      // Syslog ingest (1.18.0, INBOUND): the kill-switch, owned
      // networks (one entry per line), retention + caps, alert
      // thresholds, the global rate cap, and the DNS toggle.
      // Turning it on with an empty owned list seeds /24s from the
      // inventory (backend hook) — the seeded list comes back on
      // the next load.
      syslog_ingest_enabled: String(siEnabled),
      syslog_ingest_owned_networks: siOwnedNetworks.trim(),
      syslog_ingest_raw_retention_hours: String(siRawRetentionHours),
      syslog_ingest_raw_cap_rows: String(siRawCapRows),
      syslog_ingest_minute_retention_days: String(siMinuteRetentionDays),
      syslog_ingest_hourly_retention_days: String(siHourlyRetentionDays),
      syslog_ingest_rate_threshold: String(siRateThreshold),
      syslog_ingest_rate_window_minutes: String(siRateWindowMinutes),
      syslog_ingest_flood_threshold: String(siFloodThreshold),
      syslog_ingest_silent_minutes: String(siSilentMinutes),
      syslog_ingest_alert_cooldown_minutes: String(siAlertCooldownMinutes),
      syslog_ingest_global_rate_cap: String(siGlobalRateCap),
      syslog_ingest_dns_enabled: String(siDnsEnabled),
      // Threat intelligence feeds (1.23.0): the kill-switch, the
      // per-feed list, the recency filter, the allowlist, the
      // blocklist token and the abuse.ch key (sending "********"
      // back keeps the stored secret), and the CVE watch list.
      ioc_enabled: String(iocEnabled),
      'ioc.feeds': JSON.stringify(iocFeeds),
      ioc_event_max_age_days: String(iocMaxAgeDays),
      ioc_allowlist: iocAllowlist.trim(),
      ioc_blocklist_token: iocBlocklistToken,
      abusech_auth_key: abusechAuthKey,
      cve_watch_list: JSON.stringify(cveWatchList),
      cve_watch_min_severity: cveWatchMinSeverity,
      // Seed discovery legacy credentials (Alembic 0022, A9): echoed
      // back unchanged so the inert rows survive a save — the UI no
      // longer edits them (1.30.1 D4). Sending "********" (or "")
      // back keeps the stored secret (backend rule, same as the
      // other secrets).
      snmp_community: snmpCommunity,
      snmp_use_default_community: String(snmpUseDefaultCommunity),
      wmi_username: wmiUsername.trim(),
      wmi_password: wmiPassword,
      wmi_domain: wmiDomain.trim(),
      // 1.30.1 D4: SSH logins are NOT sent here — they live in the
      // vault (kind ssh_password), managed in the Credentials
      // section below. PUT /settings 400s on ssh_username /
      // ssh_password (they are not settings keys).
      // 1.28.0 patch tracking toggles (Updates section).
      patch_tracking_enabled: String(patchTrackingEnabled),
      patch_score_enabled: String(patchScoreEnabled),
      // Roles that must have TOTP enabled (empty list = nobody forced).
      totp_required_roles: JSON.stringify(
        totpRequiredRoles.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
      ),
      // 1.10.0 engines: every engine key, falling back to the
      // defaults when the page has never loaded a stored value.
      // snmp_communities is a masked secret: sending "********" (or
      // "") back keeps the stored communities (backend rule).
      ...Object.fromEntries(
        ENGINE_SETTING_KEYS.map((k) => [k, engineSettings[k] ?? ENGINE_SETTING_DEFAULTS[k]]),
      ),
    }
  }

  async function persistSettings(): Promise<SettingsResponse> {
    const saved = await api.put<SettingsResponse>('/settings', settingsPayload())
    applySettings(saved)
    return saved
  }

  async function save(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    try {
      // Backend stores every value as a string; send exactly the keys it reads.
      await persistSettings()
      push('success', 'Settings saved')
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setBusy(false)
    }
  }

  /** Props shared by every saveable section card. While the page
   *  filter is active a matching card is shown EXPANDED even if the
   *  user had it collapsed — otherwise the matched field would sit
   *  hidden inside a collapsed card and the filter would look
   *  broken. Temporary and never persisted: clearing the filter
   *  restores the stored collapse state exactly. */
  function sectionProps(id: SettingsSectionId) {
    return {
      id,
      collapsed: effectiveCollapsed(id),
      onToggle: toggleSection,
      onSave: () => void saveSection(id),
      saving: !!sectionBusy[id],
      saveDisabled: !canEdit,
      feedback: sectionFeedback[id],
      hidden: filtering && !matchesSection(id),
    }
  }

  function engineSummary(id: SettingsSectionId): string {
    switch (id) {
      case 'engine-harvester':
        return `OSINT — finds emails and names from public sources, ${eng('harvester_limit_per_source')} results per source`
      case 'engine-masscan':
        return `Fast port scanner, rate ${eng('masscan_default_rate')} packets/sec`
      case 'engine-amass':
        return 'Subdomain enumeration — finds subdomains from public sources'
      case 'engine-whatweb':
        return `Web fingerprinting — identifies what a website runs, aggression ${eng('whatweb_aggression')}`
      case 'engine-nikto':
        return 'Web vulnerability scanner — checks websites for known issues'
      case 'engine-gobuster':
        return `Content discovery — finds hidden pages and files, ${eng('gobuster_threads')} threads`
      case 'engine-ffuf':
        return `Web fuzzing — probes websites for hidden content, ${eng('ffuf_threads')} threads`
      case 'engine-snmp':
        return `SNMP device queries — asks network devices about themselves, version ${eng('snmp_version')}`
      case 'engine-zmap':
        return `Fast single-port scanner, rate ${eng('zmap_default_rate')} packets/sec`
      case 'engine-prowler':
        return 'Cloud security checks — scans AWS, Azure and GCP accounts'
      case 'engine-massdns':
        return `Bulk DNS resolution — resolves many names at once, ${eng('massdns_record_types')} records`
      case 'engine-subfinder':
        return 'Passive subdomain discovery — finds subdomains without touching the target'
      case 'engine-neighbours':
        return 'CDP / LLDP neighbours — confirmed links in the topology, via SNMP (raw capture needs the host helper)'
      case 'engine-wmi':
        return 'Windows inventory — WMI / WinRM / CIM, read-only'
      case 'engine-ssh':
        return 'Linux inventory — SSH collector, read-only'
      case 'engine-sweep':
        return 'LAN sweep — ARP + ICMP + DNS + NetBIOS + DHCP census'
      case 'engine-zeroconf':
        return 'mDNS / SSDP — advertised services, needs the host capture helper to see multicast'
      case 'engine-banner':
        return 'SSH + HTTP(S) banners and host-key fingerprints — no login, ever'
      case 'traffic':
        return 'NetFlow / sFlow / IPFIX traffic analysis — 5-minute rollups, top talkers, apps, domains'
      case 'engine-firewall':
        return 'OPNsense firewall discovery — rules, NAT, objects, VPN, read-only'
      case 'engine-netexec':
        return 'Windows / AD auditor — shares, users and weak logins in plain language; Full can lock accounts'
      case 'engine-bloodhound':
        return 'Active Directory map — who can become Domain Admin, in plain language; read-only'
      case 'engine-traceroute':
        return `Traffic path hop by hop — sends probe packets; public destinations ${engBool('traceroute_public_enabled') ? 'on' : 'off'}, default probe ${eng('traceroute_default_probe_type')}`
      default:
        return ''
    }
  }

  /** Engine rows default COLLAPSED (1.17.13, brief §11: a user who
   *  keeps all engines expanded today sees 12 collapsed rows
   *  instead). A stored `false` still expands the row, so a user
   *  who already opened an engine keeps it open. Other sections
   *  keep today's default: expanded unless stored collapsed.
   *  1.25.0: via the shared hook — `toggle` flips the effective
   *  state, so the first click on a never-touched row expands it
   *  (before this hook it stored `true` and the row stayed shut). */
  function isEngineCollapsed(id: string): boolean {
    return isCollapsed(id)
  }

  /** Props shared by every engine row (same Save semantics as the
   *  old section card: the row's Save sends only that engine's keys). */
  function engineRowProps(row: { id: SettingsSectionId; name: string; enabledKey: string }) {
    return {
      id: row.id,
      name: row.name,
      summary: engineSummary(row.id),
      enabled: engBool(row.enabledKey),
      onEnabledChange: (v: boolean) => setEngBool(row.enabledKey, v),
      collapsed: isEngineCollapsed(row.id),
      onToggle: toggleSection,
      onSave: () => void saveSection(row.id),
      saving: !!sectionBusy[row.id],
      saveDisabled: !canEdit,
      feedback: sectionFeedback[row.id],
    }
  }

  /** The §3.6 filter, live: name or summary, case-insensitive. */
  const visibleEngineRows = ENGINE_ROWS.filter((row) => {
    const q = engineFilter.trim().toLowerCase()
    if (!q) return true
    return row.name.toLowerCase().includes(q) || engineSummary(row.id).toLowerCase().includes(q)
  })

  /** The ids of the rows the filter shows, as a Set for the row
   *  wrappers below (1.17.14: the rows must actually render only
   *  the visible ones — 1.17.13 showed the right count but rendered
   *  all 12 rows). */
  const visibleEngineIds = new Set(visibleEngineRows.map((r) => r.id))

  const ALL_COLLAPSE_IDS = [...SECTION_IDS, 'engines', ...ENGINE_ROWS.map((r) => r.id)]

  /** Collapse every section and every engine row (1.17.13, §3.3). */
  function collapseAllSections() {
    collapseAllIds(ALL_COLLAPSE_IDS)
  }

  /** Expand every section. While a filter is active, only the
   *  matching engine rows expand — expanding rows the user cannot
   *  see would be invisible work with visible side effects (§3.6).
   *  Hidden rows keep the collapse state they had. The filter-time
   *  expand is not persisted; the unfiltered expand is. */
  function expandAllSections() {
    if (engineFilter.trim()) {
      expandAllIds([...SECTION_IDS, ...visibleEngineRows.map((r) => r.id)], false)
    } else {
      expandAllIds(ALL_COLLAPSE_IDS)
    }
  }

  /** Save one section only: PUT just that section's keys (the
   *  backend merges), then apply only those keys back to state —
   *  unsaved edits in other sections are left exactly as typed.
   *  Success / error feedback shows on this section. */
  async function saveSection(id: SettingsSectionId) {
    const keys = SECTION_KEYS[id]
    setSectionBusy((prev) => ({ ...prev, [id]: true }))
    setSectionFeedback((prev) => ({ ...prev, [id]: undefined }))
    try {
      const full = settingsPayload()
      const payload: Record<string, string> = {}
      for (const k of keys) payload[k] = full[k]
      const saved = await api.put<SettingsResponse>('/settings', payload)
      applySettings(saved, new Set(keys))
      setSectionFeedback((prev) => ({ ...prev, [id]: { kind: 'success', text: 'Saved' } }))
    } catch (err) {
      setSectionFeedback((prev) => ({ ...prev, [id]: { kind: 'error', text: getErrorMessage(err) } }))
    } finally {
      setSectionBusy((prev) => ({ ...prev, [id]: false }))
    }
  }

  async function testEmail() {
    setEmailTestBusy(true)
    setEmailTestResult('')
    try {
      // Save first: the test send reads the stored settings, and the
      // server .env still has the placeholder SMTP host.
      await persistSettings()
      const res = await api.post<{ status: string; to?: string }>('/notifications/test', {
        channel: 'email',
        config: { to: emailTestRecipient.trim() },
      })
      setEmailTestResult(`sent — ${res.status}${res.to ? ` to ${res.to}` : ''}`)
      push('success', 'Test email sent')
    } catch (err) {
      const msg = getErrorMessage(err)
      setEmailTestResult(`error: ${msg}`)
      push('error', msg)
    } finally {
      setEmailTestBusy(false)
    }
  }

  async function testRadius() {
    setTestBusy(true)
    setTestResult('')
    try {
      const res = await api.post<{ status: string; detail: string }>('/settings/radius/test', {
        username: testUser.trim(),
        password: testPass,
      })
      setTestResult(`${res.status}: ${res.detail}`)
    } catch (err) {
      setTestResult(`error: ${getErrorMessage(err)}`)
    } finally {
      setTestBusy(false)
    }
  }

  async function testTacacs() {
    setTacacsTestBusy(true)
    setTacacsTestResult('')
    try {
      const res = await api.post<{ status: string; detail: string; role?: string }>('/settings/tacacs/test', {
        username: tacacsTestUser.trim(),
        password: tacacsTestPass,
      })
      setTacacsTestResult(`${res.status}: ${res.detail}${res.role ? ` (role ${res.role})` : ''}`)
    } catch (err) {
      setTacacsTestResult(`error: ${getErrorMessage(err)}`)
    } finally {
      setTacacsTestBusy(false)
    }
  }

  async function testEntra() {
    setEntraTestBusy(true)
    setEntraTestResult('')
    try {
      const res = await api.post<{ status: string; detail: string; redirect_uri?: string }>('/settings/entra/test', {})
      setEntraTestResult(`${res.status}: ${res.detail}${res.redirect_uri ? ` — redirect URI ${res.redirect_uri}` : ''}`)
    } catch (err) {
      setEntraTestResult(`error: ${getErrorMessage(err)}`)
    } finally {
      setEntraTestBusy(false)
    }
  }

  function moveAuthMethod(index: number, delta: number) {
    setAuthMethodOrder((prev) => {
      const next = [...prev]
      const target = index + delta
      // Local is pinned last and cannot move or be passed.
      if (next[index] === 'local' || target < 0 || target >= next.length - 1) return prev
      ;[next[index], next[target]] = [next[target], next[index]]
      return next
    })
  }

  /** 1.23.0: rotate the blocklist token. The new token is shown
   *  once, right here — copy it now, because it is never shown
   *  again and never stored in the browser. */
  async function rotateBlocklistToken() {
    setRotateBusy(true)
    setTokenCopied(false)
    try {
      const res = await rotateIocToken()
      setRotatedToken(res.token)
      // A token exists now (the settings value still reads masked).
      setIocBlocklistToken(MASKED_SECRET)
      push('success', 'Blocklist token rotated — copy the new token now, it will not be shown again.')
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setRotateBusy(false)
    }
  }

  async function copyRotatedToken() {
    if (!rotatedToken) return
    try {
      await navigator.clipboard.writeText(rotatedToken)
      setTokenCopied(true)
    } catch {
      // Clipboard unavailable (old browser, no permission) — the
      // token is still on screen to copy by hand.
      push('error', 'Could not copy automatically — select the token and copy it by hand.')
    }
  }

  /** 1.23.0: one blocklist file's address, with the token in it
   *  when a fresh one was just rotated (shown once); otherwise the
   *  placeholder form, since the stored token is never shown back. */
  function blocklistUrl(file: string): string {
    const base = `${window.location.origin}/api/v1/ioc/${file}`
    return rotatedToken ? `${base}?token=${rotatedToken}` : `${base}?token=<token>`
  }

  function addCveWatchEntry() {
    const value = cveWatchDraft.trim()
    if (!value) return
    if (cveWatchList.some((e) => e.toLowerCase() === value.toLowerCase())) {
      push('info', `"${value}" is already on the watch list`)
      return
    }
    setCveWatchList([...cveWatchList, value])
    setCveWatchDraft('')
  }

  /* ---------- 1.10.7 ARP sources (superadmin only) ----------
   * One source = one device + one method. Methods are filtered by
   * kind (ARP_METHODS_BY_KIND) — ASA never offers SNMP. The
   * section's Save button persists the open editor draft (see the
   * SectionCard below); sources are not /settings keys. */

  async function loadArpSources() {
    setArpLoading(true)
    setArpError('')
    try {
      setArpSources(asArray<ArpSource>(await listArpSources()))
    } catch (err) {
      setArpError(getErrorMessage(err))
    } finally {
      setArpLoading(false)
    }
  }

  /* ---------- 1.29.0 Config drift (manager+ for credentials/picks) --
   * Dedicated credential rows + the per-device collector pick (Q13).
   * The pick is the only thing that decides collection: a box with
   * no pick gets NO collector until someone sets one here. The
   * suggestion from discovery data is shown as the pre-filled value
   * in the dropdown — picking it is still the user's decision. */

  async function loadDrift() {
    setDriftLoading(true)
    setDriftError('')
    try {
      const [creds, fams, assigns] = await Promise.all([
        listConfigDriftCredentials(),
        listConfigDriftFamilies(),
        listConfigDriftAssignments(),
      ])
      setDriftCredentials(asArray<ConfigDriftCredential>(creds))
      setDriftFamilies(asArray<ConfigDriftFamily>(fams))
      setDriftAssignments(asArray<ConfigDriftAssignment>(assigns))
    } catch (err) {
      setDriftError(getErrorMessage(err))
    } finally {
      setDriftLoading(false)
    }
  }

  async function saveDriftCredential() {
    if (!driftCredDraft) return
    if (!driftCredDraft.name.trim()) {
      push('error', 'A credential needs a name')
      return
    }
    if (!driftCredDraft.id && !driftCredDraft.secret.trim()) {
      push('error', 'A new credential needs a secret')
      return
    }
    setDriftCredSaving(true)
    try {
      const saved = await saveConfigDriftCredential({
        id: driftCredDraft.id,
        name: driftCredDraft.name.trim(),
        kind: driftCredDraft.kind,
        family: driftCredDraft.family || null,
        scope: driftCredDraft.scope.trim() || null,
        username: driftCredDraft.username.trim() || null,
        // The masked placeholder keeps the stored secret (backend
        // rule); a blank secret on an edit keeps it too.
        secret: driftCredDraft.secret,
      })
      setDriftCredentials((prev) => {
        const rest = prev.filter((c) => c.id !== saved.id)
        return [...rest, saved].sort((a, b) => a.name.localeCompare(b.name))
      })
      setDriftCredDraft(null)
      push('success', 'Config credential saved')
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setDriftCredSaving(false)
    }
  }

  async function deleteDriftCredential() {
    if (!driftCredDeleteTarget) return
    try {
      await deleteConfigDriftCredential(driftCredDeleteTarget.id)
      setDriftCredentials((prev) => prev.filter((c) => c.id !== driftCredDeleteTarget.id))
      setDriftCredDeleteTarget(null)
      push('success', 'Config credential deleted')
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  async function setDriftPick(deviceId: string, family: string | null) {
    setDriftAssignBusy((prev) => ({ ...prev, [deviceId]: true }))
    try {
      const updated = await setConfigDriftAssignment(deviceId, family)
      setDriftAssignments((prev) =>
        prev.map((a) => (a.device_id === deviceId ? { ...a, collector_family: updated.collector_family, method: updated.method } : a)),
      )
      push('success', family ? `Collector set to ${family}` : 'Collector pick cleared — this box will not be collected')
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setDriftAssignBusy((prev) => ({ ...prev, [deviceId]: false }))
    }
  }

  /* ---------- 1.14.0 engine credentials (superadmin only) ----------
   * Read-only cloud keys for Prowler and API keys for subfinder's
   * keyed sources. Secrets are encrypted in the vault and never
   * returned — the list shows names, providers and the last test. */

  async function loadCredentials(): Promise<EngineCredential[]> {
    setCredLoading(true)
    setCredError('')
    try {
      const rows = asArray<EngineCredential>(await listEngineCredentials())
      setCredentials(rows)
      return rows
    } catch (err) {
      setCredError(getErrorMessage(err))
      return []
    } finally {
      setCredLoading(false)
    }
  }

  function setCredFeedback(text: string) {
    setSectionFeedback((prev) => ({ ...prev, 'engine-credentials': { kind: 'error', text } }))
  }

  /** Hostname (or IP) for a device-scoped credential row; falls
   *  back to the raw id when the device list did not load. */
  function credDeviceLabel(id: string | null | undefined): string {
    if (!id) return ''
    const d = credDevices.find((x) => String(x.id) === String(id))
    return d ? (d.hostname || d.ip) : id
  }

  /** Tag name for a group-scoped credential row; falls back to the
   *  raw id when the tag list did not load (or the tag was deleted
   *  — the row then matches nothing until it is re-scoped). */
  function credTagLabel(id: string | null | undefined): string {
    if (!id) return ''
    const t = credTags.find((x) => String(x.id) === String(id))
    return t ? t.name : id
  }

  /** Plain-language scope for one vault row, for the list. */
  function credScopeLabel(c: EngineCredential): string {
    if (c.scope === 'device') return `device: ${credDeviceLabel(c.scope_ref)}`
    if (c.scope === 'group') return `group: ${credTagLabel(c.scope_ref)}`
    if (c.scope === 'engine') return `engine: ${c.scope_ref_text || ''}`
    return 'global'
  }

  function onCredKindChange(kind: CredKind) {
    setCredDraft((prev) => {
      if (!prev) return prev
      const provider = kind === 'prowler_aws' ? 'aws' : kind === 'prowler_azure' ? 'azure' : kind === 'prowler_gcp' ? 'gcp' : kind === 'ssh_password' ? 'ssh' : FIREWALL_CRED_KINDS.includes(kind) ? 'firewall' : kind === 'snmp_v1v2c' || kind === 'snmp_v3' ? 'snmp' : kind === 'wmi' ? 'wmi' : kind === 'netexec' ? 'netexec' : kind === 'bloodhound' ? 'bloodhound' : prev.provider || SUBFINDER_SOURCES[0]
      return { ...prev, kind, provider, secret: '' }
    })
  }

  /** Persist the open editor draft (create or update). A blank
   *  secret on an edit keeps the stored one; a blank secret on a
   *  create is rejected — a credential without a secret is useless. */
  async function saveCredDraft() {
    if (!credDraft) return
    const name = credDraft.name.trim()
    if (!name) {
      setCredFeedback('Name is required.')
      return
    }
    if (!credDraft.id && !credDraft.secret.trim()) {
      setCredFeedback('The secret is required for a new credential.')
      return
    }
    const identifiers: Record<string, string> = {}
    if (credDraft.kind === 'prowler_aws') {
      if (!credDraft.access_key_id.trim()) { setCredFeedback('Access key id is required for AWS.'); return }
      identifiers.access_key_id = credDraft.access_key_id.trim()
    }
    if (credDraft.kind === 'prowler_azure') {
      for (const [k, v] of [['tenant_id', credDraft.tenant_id], ['client_id', credDraft.client_id], ['subscription_id', credDraft.subscription_id]] as const) {
        if (!v.trim()) { setCredFeedback(`${k.replace('_', ' ')} is required for Azure.`); return }
        identifiers[k] = v.trim()
      }
    }
    if (credDraft.kind === 'subfinder' && !credDraft.provider) {
      setCredFeedback('Pick the source this API key belongs to.')
      return
    }
    if (credDraft.kind === 'ssh_password' || credDraft.kind === 'snmp_v3' || credDraft.kind === 'wmi' || credDraft.kind === 'netexec' || credDraft.kind === 'bloodhound') {
      const label = credDraft.kind === 'ssh_password' ? 'an SSH login' : credDraft.kind === 'snmp_v3' ? 'an SNMPv3 user' : credDraft.kind === 'netexec' ? 'a NetExec login' : credDraft.kind === 'bloodhound' ? 'a BloodHound login' : 'a WMI login'
      if (!credDraft.username.trim()) { setCredFeedback(`Username is required for ${label}.`); return }
      identifiers.username = credDraft.username.trim()
      if ((credDraft.kind === 'wmi' || credDraft.kind === 'netexec' || credDraft.kind === 'bloodhound') && credDraft.domain.trim()) identifiers.domain = credDraft.domain.trim()
    }
    // 1.30.1 D4: every kind takes a scope now — the picker is in
    // the form for all kinds, not just SSH.
    if ((credDraft.scope === 'device' || credDraft.scope === 'group') && !credDraft.scope_ref) {
      setCredFeedback(credDraft.scope === 'device' ? 'Pick the device this credential belongs to, or switch the scope to “Global”.' : 'Pick the tag this credential belongs to, or switch the scope to “Global”.')
      return
    }
    if (credDraft.scope === 'engine' && !credDraft.scope_ref_text) {
      setCredFeedback('Pick the engine this credential belongs to, or switch the scope to “Global”.')
      return
    }
    if (FIREWALL_CRED_KINDS.includes(credDraft.kind)) {
      // 1.31.0: per-vendor identifiers; backend validates required ones.
      if (credDraft.username.trim()) identifiers.username = credDraft.username.trim()
      if (credDraft.base_url.trim()) identifiers.base_url = credDraft.base_url.trim()
      if (credDraft.domain.trim()) identifiers.domain = credDraft.domain.trim()
      if (credDraft.account_id.trim()) identifiers.account_id = credDraft.account_id.trim()
      if (credDraft.wg_api_key.trim()) identifiers.api_key = credDraft.wg_api_key.trim()
      if (credDraft.organization_id.trim()) identifiers.organization_id = credDraft.organization_id.trim()
      if (credDraft.network_id.trim()) identifiers.network_id = credDraft.network_id.trim()
      const needsBase = ['firewall_api','firewall_paloalto','firewall_fortios','firewall_ftd','firewall_checkpoint','firewall_sophos','firewall_sonicwall','firewall_watchguard'].includes(credDraft.kind)
      if (needsBase && !identifiers.base_url) { setCredFeedback('Base URL is required for this firewall credential.'); return }
      if (credDraft.kind === 'firewall_watchguard' && (!identifiers.account_id || !identifiers.api_key)) { setCredFeedback('WatchGuard needs the account ID and API key from WatchGuard Cloud → Managed Access.'); return }
      if (credDraft.kind === 'firewall_meraki' && !identifiers.organization_id) { setCredFeedback('Meraki organisation ID is required.'); return }
    }
    setCredSaving(true)
    try {
      const payload: Parameters<typeof createEngineCredential>[0] = {
        name,
        kind: credDraft.kind,
        provider: credDraft.provider,
        identifiers,
        secret: credDraft.secret.trim(),
        session_token: credDraft.kind === 'prowler_aws' && credDraft.session_token.trim() ? credDraft.session_token.trim() : undefined,
        // 1.30.1 D4: scope on every kind — global carries no ref,
        // device/group carry scope_ref, engine carries scope_ref_text.
        scope: credDraft.scope,
        scope_ref: credDraft.scope === 'device' || credDraft.scope === 'group' ? credDraft.scope_ref : null,
        scope_ref_text: credDraft.scope === 'engine' ? credDraft.scope_ref_text : null,
      }
      if (credDraft.id) {
        const { secret, ...rest } = payload
        await updateEngineCredential(credDraft.id, { ...rest, secret: secret || undefined })
        push('success', `Credential "${name}" updated`)
      } else {
        await createEngineCredential(payload)
        push('success', `Credential "${name}" saved`)
      }
      setCredDraft(null)
      await loadCredentials()
    } catch (err) {
      setCredFeedback(getErrorMessage(err))
    } finally {
      setCredSaving(false)
    }
  }

  /** Start the scanner-queue probe for a credential, then re-read
   *  the row — the worker writes last_used_at / last_used_ok there. */
  async function testCredential(c: EngineCredential) {
    setCredTestBusy((prev) => ({ ...prev, [c.id]: true }))
    try {
      await testEngineCredential(c.id)
      push('success', `Testing "${c.name}" — the result shows on the row in a few seconds.`)
      window.setTimeout(() => void loadCredentials(), 6000)
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setCredTestBusy((prev) => ({ ...prev, [c.id]: false }))
    }
  }

  async function deleteCredential(c: EngineCredential) {
    try {
      await deleteEngineCredential(c.id)
      push('success', `Credential "${c.name}" deleted`)
      setCredDeleteTarget(null)
      await loadCredentials()
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  function setArpFeedback(text: string) {
    setSectionFeedback((prev) => ({ ...prev, 'arp-sources': { kind: 'error', text } }))
  }

  function onArpKindChange(kind: ArpSourceKind) {
    setArpDraft((prev) => {
      if (!prev) return prev
      const methods = ARP_METHODS_BY_KIND[kind]
      const method = methods.includes(prev.method) ? prev.method : methods[0]
      return { ...prev, kind, method, port: String(ARP_DEFAULT_PORTS[method]) }
    })
  }

  function onArpMethodChange(method: ArpSourceMethod) {
    setArpDraft((prev) => (prev ? { ...prev, method, port: String(ARP_DEFAULT_PORTS[method]) } : prev))
  }

  /** Persist the open editor draft (create or update). Credential
   *  fields are sent verbatim: "********" keeps the stored secret,
   *  a new value replaces it, empty means not set. */
  async function saveArpDraft() {
    if (!arpDraft) return
    const name = arpDraft.name.trim()
    const host = arpDraft.host.trim()
    if (!name || !host) {
      setArpFeedback('Name and host are required.')
      return
    }
    const port = Number(arpDraft.port)
    if (!Number.isFinite(port) || port < 1 || port > 65535) {
      setArpFeedback('Port must be a number between 1 and 65535.')
      return
    }
    const interval =
      arpDraft.interval_minutes.trim() === '' ? null : Number(arpDraft.interval_minutes)
    if (interval !== null && (!Number.isFinite(interval) || interval < 5)) {
      setArpFeedback('Sync interval must be 5 minutes or more — leave it blank for the default (every 15 minutes).')
      return
    }
    const body: ArpSourceInput = {
      name,
      kind: arpDraft.kind,
      method: arpDraft.method,
      host,
      port,
      username: arpDraft.username.trim() || null,
      api_key: arpDraft.api_key,
      secret: arpDraft.secret,
      auth_protocol: arpDraft.method === 'snmp' ? arpDraft.auth_protocol || null : null,
      priv_protocol: arpDraft.method === 'snmp' ? arpDraft.priv_protocol || null : null,
      security_level: arpDraft.method === 'snmp' ? arpDraft.security_level || null : null,
      context: arpDraft.method === 'snmp' ? arpDraft.context.trim() || null : null,
      engine_id: arpDraft.method === 'snmp' ? arpDraft.engine_id.trim() || null : null,
      ssh_key: arpDraft.method === 'ssh' ? arpDraft.ssh_key : '',
      // SNMPv3 privacy password, authPriv only — omitted for every
      // other method/level, so the stored second credential is never
      // cleared by accident (the backend treats a sent empty value
      // as "clear").
      ...(arpDraft.method === 'snmp' && arpDraft.security_level === 'authPriv'
        ? { priv_password: arpDraft.priv_password }
        : {}),
      tls_fingerprint: arpDraft.tls_fingerprint || null,
      enabled: arpDraft.enabled,
      priority: Number(arpDraft.priority) || 0,
      interval_minutes: interval,
    }
    setArpSaving(true)
    setSectionFeedback((prev) => ({ ...prev, 'arp-sources': undefined }))
    try {
      const saved = arpDraft.id
        ? await updateArpSource(arpDraft.id, body)
        : await createArpSource(body)
      setArpSources((prev) =>
        arpDraft.id ? prev.map((s) => (s.id === saved.id ? saved : s)) : [...prev, saved],
      )
      setArpDraft(null)
      setSectionFeedback((prev) => ({ ...prev, 'arp-sources': { kind: 'success', text: 'Saved' } }))
    } catch (err) {
      setArpFeedback(getErrorMessage(err))
    } finally {
      setArpSaving(false)
    }
  }

  /** Test one source: tries the configured method and reports what
   *  it would return. Writes nothing. A successful test also pins
   *  the OPNsense TLS fingerprint, so the list is reloaded to show it. */
  async function testArpSourceById(source: ArpSource) {
    setArpTestBusy((prev) => ({ ...prev, [source.id]: true }))
    try {
      const res = await testArpSource(source.id)
      setArpTestResults((prev) => ({ ...prev, [source.id]: res }))
      push(res.ok ? 'success' : 'error', res.message)
      if (res.ok) void loadArpSources()
    } catch (err) {
      push('error', getErrorMessage(err))
    } finally {
      setArpTestBusy((prev) => ({ ...prev, [source.id]: false }))
    }
  }

  async function syncArpSourceById(source: ArpSource) {
    setArpSyncBusy((prev) => ({ ...prev, [source.id]: true }))
    try {
      const run = await syncArpSourceNow(source.id)
      setArpSources((prev) =>
        prev.map((s) =>
          s.id === source.id
            ? { ...s, last_sync_at: run.started_at ?? s.last_sync_at, last_sync_status: run.status, last_sync_rows: run.rows_seen }
            : s,
        ),
      )
      push('success', `Sync started for ${source.name}`)
    } catch (err) {
      const msg = getErrorMessage(err)
      push('error', /already running/i.test(msg) ? `A sync is already running for ${source.name}` : msg)
    } finally {
      setArpSyncBusy((prev) => ({ ...prev, [source.id]: false }))
    }
  }

  async function deleteArpSourceById() {
    if (!arpDeleteTarget) return
    try {
      await deleteArpSource(arpDeleteTarget.id)
      setArpSources((prev) => prev.filter((s) => s.id !== arpDeleteTarget.id))
      push('success', `Deleted ${arpDeleteTarget.name} — MACs it gave devices stay in the inventory`)
      setArpDeleteTarget(null)
    } catch (err) {
      push('error', getErrorMessage(err))
    }
  }

  if (loading) {
    return (
      <div>
        <PageHeader title="System settings" sub="Application and scanning defaults — system-wide, superadmin only. Your own settings live in My settings."
          actions={<HelpGuideLink guideId="system-settings" />}
        />
        <Skeleton className="h-80" />
      </div>
    )
  }
  if (error) return <ErrorBox message={error} onRetry={load} />

  return (
    <div>
      <form onSubmit={save}>
        {/* 1.10.6: the page-level "Save settings" button used to sit at
            the very bottom, directly under the Data retention — purge
            section, so it read as that section's Save button — but it
            submits the WHOLE form, and purge has no save of its own
            (it has destructive Purge buttons instead). It now lives
            in the header, where it clearly applies to the whole page.
            It is disabled when the viewer cannot edit (it sits
            outside the fieldset, so the fieldset's disabled does not
            cover it). */}
        {/* 1.17.13: the header row carrying "Save settings" is sticky
            (below the app header, top-16) so the whole-form Save is
            always reachable without scrolling back to the top. The
            Collapse all / Expand all buttons sit beside it. No
            dirty-tracking is added — Save behaves exactly as today. */}
        <div className="sticky top-16 z-20 -mx-4 bg-slate-100 px-4 pb-1 pt-2 dark:bg-slate-950 sm:-mx-6 sm:px-6">
          <PageHeader
            title="System settings"
            sub="Application, scan and retention settings — system-wide, superadmin only. Your own settings live in My settings."
            actions={
              <div className="flex flex-wrap items-center gap-3">
                <HelpGuideLink guideId="system-settings" />
                {/* 1.25.0 page filter (brief §5, D6): filter by feature
                    or setting — section titles, field labels, setting
                    keys. Transient, never persisted. */}
                <span className="relative">
                  <input
                    type="search"
                    className={`${inputCls} w-56 py-1 text-sm`}
                    placeholder="Filter by feature or setting…"
                    value={pageFilter}
                    onChange={(e) => setPageFilter(e.target.value)}
                    aria-label="Filter settings"
                  />
                  {pageFilter !== '' && (
                    <button
                      type="button"
                      className="absolute top-1/2 right-2 -translate-y-1/2 rounded px-1 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                      onClick={() => setPageFilter('')}
                      aria-label="Clear settings filter"
                      title="Clear filter"
                    >
                      ×
                    </button>
                  )}
                </span>
                <Button type="button" variant="secondary" onClick={collapseAllSections}>
                  Collapse all
                </Button>
                <Button type="button" variant="secondary" onClick={expandAllSections}>
                  Expand all
                </Button>
                <Button type="submit" disabled={busy || !canEdit}>
                  {busy ? 'Saving…' : 'Save settings'}
                </Button>
                <Badge color="slate">Changes apply to new scans</Badge>
              </div>
            }
          />
          {filtering && (
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400" role="status">
              {matchingSectionCount} of {visibleFilterableIds.length} sections shown
            </p>
          )}
        </div>
        {!canEdit && (
          <div className="mb-4 max-w-3xl">
            <PermissionNote permission="settings.edit" action="changing settings" />
          </div>
        )}
        {/* 1.17.13: two-column section grid at full shell width (the
            old max-w-3xl wasted a third of the page). min-w-0 fixes
            a pre-existing mobile overflow: a <fieldset> defaults to
            min-width: min-content, and a long select option forced
            the page to 561px wide at 390px. */}
        <fieldset disabled={!canEdit} className="grid min-w-0 gap-4 border-0 p-0 lg:grid-cols-2 [&>*]:min-w-0">
        <SectionCard title="Scan defaults" {...sectionProps('scan-defaults')}>
          {/* 1.17.13: the fields sit in a two-column grid inside the
              full-width card — the same pattern Seed discovery
              already uses. Hints stay. */}
          <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
          <Field dense label="Max concurrent scans" htmlFor="set-concurrency" hint="How many scans may run at the same time.">
            <input id="set-concurrency" type="number" min={1} max={20} className={inputCls} value={maxConcurrent} onChange={(e) => setMaxConcurrent(Number(e.target.value))} />
          </Field>
          <Field dense label="Default timing template" htmlFor="set-timing" hint="Used when a scan does not pick its own timing.">
            <select id="set-timing" className={inputCls} value={defaultTiming} onChange={(e) => setDefaultTiming(e.target.value)}>
              {['T0', 'T1', 'T2', 'T3', 'T4', 'T5'].map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </Field>
          <Field dense label="Data retention (days)" htmlFor="set-retention" hint="How long scan results and history are kept.">
            <input id="set-retention" type="number" min={1} className={inputCls} value={retentionDays} onChange={(e) => setRetentionDays(Number(e.target.value))} />
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={notificationsEnabled} onChange={(e) => setNotificationsEnabled(e.target.checked)} />
            Notifications enabled
          </label>
          <label className="flex items-center gap-2 text-sm" title="When on, a newly discovered device that is not trusted raises a rogue-device alert (see Notifications). Devices already in the inventory were marked trusted by the migration, so this only fires for devices discovered afterwards.">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={rogueAlertsEnabled} onChange={(e) => setRogueAlertsEnabled(e.target.checked)} />
            Rogue device alerts enabled
          </label>
          {/* A10: auto-classification mode (suggest-only by default). */}
          <Field dense label="Auto-classification" htmlFor="set-auto-class" hint="What scan ingest does with the classifier's guess. Suggest: only records the suggestion (the device's class never changes). Apply: sets the class automatically — a class you set by hand is never overridden.">
            <select id="set-auto-class" className={inputCls} value={autoClassificationMode} onChange={(e) => setAutoClassificationMode(e.target.value as 'suggest' | 'apply')}>
              <option value="suggest">Suggest only (default) — record the suggestion, never change the class</option>
              <option value="apply">Apply — set the class from scan evidence</option>
            </select>
          </Field>
          <Field
            label="Max hosts per scan"
            htmlFor="set-max-hosts"
            hint="A scan covering more hosts than this is refused. Default 1024."
          >
            <input
              id="set-max-hosts"
              type="number"
              min={1}
              max={100000}
              className={inputCls}
              value={maxScanHosts}
              onChange={(e) => {
                const n = Number(e.target.value)
                if (Number.isFinite(n)) setMaxScanHosts(Math.min(100000, Math.max(1, Math.round(n))))
              }}
            />
          </Field>
          <Field
            label="DNS search domain (for bare hostnames)"
            htmlFor="set-dns-search-domain"
            hint="Appended to bare hostnames (PQDNs) — e.g. webserver becomes webserver.corp.example. Leave empty to use the system's search domains (the server already uses corp.example). Comma-separated for more than one."
          >
            <input
              id="set-dns-search-domain"
              className={`${inputCls} font-mono`}
              value={dnsSearchDomain}
              onChange={(e) => setDnsSearchDomain(e.target.value)}
              placeholder="corp.example"
              autoComplete="off"
            />
          </Field>
          <Field
            label="DNS server (optional)"
            htmlFor="set-dns-server"
            hint="IP of the DNS server used for name targets. Leave empty to use the system resolver — only set this if the server cannot resolve your LAN domain. Must be an IP, never a hostname."
          >
            <input
              id="set-dns-server"
              className={`${inputCls} font-mono`}
              value={dnsServer}
              onChange={(e) => setDnsServer(e.target.value)}
              placeholder="e.g. 192.168.1.1"
              autoComplete="off"
            />
          </Field>
          </div>
        </SectionCard>
        <SectionCard title="Seed discovery — SNMP & WMI" {...sectionProps('seed-discovery')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            The seed-discovery options on the New Scan form. SNMP asks devices for their description over SNMP (read-only); WMI asks
            Windows hosts about themselves; SSH asks Linux hosts about themselves (packages, services, configs — read-only). Turning a protocol on in a scan is not enough on its own — SNMP probes nothing without a community,
            and WMI probes nothing without a Windows login.
          </p>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Credentials live in <a className="font-medium text-teal-700 underline dark:text-teal-300" href="#section-engine-credentials">Credentials</a> below — this section holds no logins any more. The stored community and Windows login moved there at 1.30.1 (their old settings rows are kept, inert, and the stored values were copied into the vault on startup).
          </p>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Which credential wins: a login entered on the run form first, then a credential scoped to that device, then one scoped to the device&apos;s tag, then one scoped to the engine, then the global credential. Seed discovery is a scan stage, not an engine, so no engine-scoped credential applies here — device, then tag, then global.
          </p>
          <p className="mt-3 text-sm text-slate-600 dark:text-slate-300">
            The SSH account only needs to read — list packages, list services, read the configs it can read. It should not be an admin account:
            sudo is only needed for two steps (reading the SSH server config and listing listening services), and without it those steps are
            reported as “not collected — needs sudo”, never silently missing. The collector never asks for, stores, or uses a root password directly.
          </p>
          <label className="mt-4 flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={snmpUseDefaultCommunity} onChange={(e) => setSnmpUseDefaultCommunity(e.target.checked)} />
            <span>
              Use the default SNMP community “public” when no vault credential exists
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Off by default. Only turn this on if your devices actually use the factory-default community — “public” is a well-known value and
                should not be enabled on networks you do not trust. It only applies when no SNMP credential is stored in Credentials (and no legacy community row survives).
              </span>
            </span>
          </label>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            CDP and LLDP neighbour discovery read the neighbour tables over SNMP, so they need SNMP on with a community configured. Raw CDP/LLDP
            frames cannot reach this scanner from the Docker network — see the New Scan form for the full explanation.
          </p>
        </SectionCard>
        {/* 1.17.13: the 12 engine sections are 12 rows in one
            full-width Engines card (brief §3.2). Each row keeps its
            own expand state (the old section-collapse keys) and its
            own Save; the enable toggle lives in the row header. */}
        {(!filtering || matchesSection('engines')) && (
        <Card id="section-engines" className="scroll-mt-20 p-5 lg:col-span-2">
          {/* 1.25.0 (D2a): the Engines container itself collapses now
              (id 'engines', in the collapse-all lists). Collapsing it
              hides the whole block including the filter; the engine
              rows keep their own stored state underneath, untouched. */}
          <div className="mb-3 flex items-start gap-3">
            <button
              type="button"
              onClick={() => toggleSection('engines')}
              aria-expanded={!effectiveCollapsed('engines')}
              aria-label={effectiveCollapsed('engines') ? 'Expand Engines' : 'Collapse Engines'}
              title={effectiveCollapsed('engines') ? 'Expand Engines' : 'Collapse Engines'}
              className="flex min-w-0 items-center gap-2 text-left"
            >
              <svg
                className={`h-4 w-4 shrink-0 text-slate-500 transition-transform dark:text-slate-400 ${effectiveCollapsed('engines') ? '' : 'rotate-90'}`}
                fill="none"
                viewBox="0 0 24 24"
                stroke="currentColor"
                strokeWidth={2}
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M9 6l6 6-6 6" />
              </svg>
              <h2 className="text-base font-semibold">Engines</h2>
            </button>
          </div>
          {!effectiveCollapsed('engines') && (
          <>
          <div className="mb-3">
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Each engine is off until you enable it — its page shows an “enable it in Settings” notice while it is off. Defaults below are the
              values a run starts with; the run form can change them per run. There are no caps anywhere. SNMP communities are a masked
              secret — shown as {MASKED_SECRET} once saved, and sending that back keeps them unchanged.
            </p>
          </div>
          {/* 1.17.13 §3.6: in-page engine filter — name or summary,
              live, never persisted, never changes collapse state. */}
          <div className="mb-3">
            <input
              type="search"
              className={inputCls}
              placeholder="Find an engine…"
              value={engineFilter}
              onChange={(e) => setEngineFilter(e.target.value)}
              aria-label="Find an engine"
            />
            {engineFilter.trim() !== '' && (
              <p className="mt-1 text-sm text-slate-500 dark:text-slate-400" role="status">
                {visibleEngineRows.length} of {ENGINE_ROWS.length} engines shown
              </p>
            )}
          </div>
          {visibleEngineRows.length === 0 ? (
            <div className="flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
              <span>No engines match “{engineFilter.trim()}”.</span>
              <Button type="button" variant="secondary" onClick={() => setEngineFilter('')}>
                Clear filter
              </Button>
            </div>
          ) : (
            <div className="space-y-2">
              {visibleEngineIds.has('engine-harvester') && (
                <EngineRow {...engineRowProps({ id: 'engine-harvester', name: 'theHarvester', enabledKey: 'harvester_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default sources" htmlFor="set-harvester-sources" hint="Comma-separated source names used when a run does not pick its own.">
                <input id="set-harvester-sources" className={`${inputCls} font-mono`} value={eng('harvester_default_sources')} onChange={(e) => setEng('harvester_default_sources', e.target.value)} />
              </Field>
              <Field dense label="Results per source" htmlFor="set-harvester-limit" hint="1–5000.">
                <input id="set-harvester-limit" type="number" min={1} max={5000} className={inputCls} value={eng('harvester_limit_per_source')} onChange={(e) => setEng('harvester_limit_per_source', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-harvester-timeout" hint="Hard bound on one theHarvester run (60–7200).">
                <input id="set-harvester-timeout" type="number" min={60} max={7200} className={inputCls} value={eng('harvester_timeout_seconds')} onChange={(e) => setEng('harvester_timeout_seconds', e.target.value)} />
              </Field>
              <label className="flex items-center gap-2 self-end text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('harvester_dns_lookup')} onChange={(e) => setEngBool('harvester_dns_lookup', e.target.checked)} />
                Resolve found names to IPs by default
              </label>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-masscan') && (
                <EngineRow {...engineRowProps({ id: 'engine-masscan', name: 'Masscan', enabledKey: 'masscan_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default rate (packets/sec)" htmlFor="set-masscan-rate" hint="Pre-filled on the run form. No upper bound — a high rate can flood a small local network.">
                <input id="set-masscan-rate" type="number" min={1} className={inputCls} value={eng('masscan_default_rate')} onChange={(e) => setEng('masscan_default_rate', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-masscan-timeout" hint="0 = no time limit (the default) — MosNIC never stops a masscan run. Set a number of seconds to stop a run after that long. No upper bound.">
                <input id="set-masscan-timeout" type="number" min={0} className={inputCls} value={eng('masscan_timeout_seconds')} onChange={(e) => setEng('masscan_timeout_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-amass') && (
                <EngineRow {...engineRowProps({ id: 'engine-amass', name: 'Amass', enabledKey: 'amass_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Timeout (minutes)" htmlFor="set-amass-timeout" hint="1–1440. Amass is slow and thorough — a full run can take many minutes.">
                <input id="set-amass-timeout" type="number" min={1} max={1440} className={inputCls} value={eng('amass_timeout_minutes')} onChange={(e) => setEng('amass_timeout_minutes', e.target.value)} />
              </Field>
            </div>
            <div className="mt-3 flex flex-wrap gap-4">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('amass_passive')} onChange={(e) => setEngBool('amass_passive', e.target.checked)} />
                Passive sources by default
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('amass_brute')} onChange={(e) => setEngBool('amass_brute', e.target.checked)} />
                Brute-force subdomains by default
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('amass_active')} onChange={(e) => setEngBool('amass_active', e.target.checked)} />
                Active techniques by default
              </label>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-whatweb') && (
                <EngineRow {...engineRowProps({ id: 'engine-whatweb', name: 'WhatWeb', enabledKey: 'whatweb_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Aggression" htmlFor="set-whatweb-aggression" hint="1 stealthy, 2 normal, 3 aggressive, 4 heavy. 3–4 make many requests per target.">
                <select id="set-whatweb-aggression" className={inputCls} value={eng('whatweb_aggression')} onChange={(e) => setEng('whatweb_aggression', e.target.value)}>
                  <option value="1">1 — Stealthy</option>
                  <option value="2">2 — Normal</option>
                  <option value="3">3 — Aggressive</option>
                  <option value="4">4 — Heavy</option>
                </select>
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-nikto') && (
                <EngineRow {...engineRowProps({ id: 'engine-nikto', name: 'Nikto', enabledKey: 'nikto_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default tuning categories" htmlFor="set-nikto-tuning" hint="Optional — e.g. 89 for XSS + SQL injection. Blank means all checks.">
                <input id="set-nikto-tuning" className={`${inputCls} font-mono`} value={eng('nikto_tuning')} onChange={(e) => setEng('nikto_tuning', e.target.value)} placeholder="Leave blank for all checks" />
              </Field>
              <Field dense label="Timeout per request (seconds)" htmlFor="set-nikto-timeout" hint="1–120.">
                <input id="set-nikto-timeout" type="number" min={1} max={120} className={inputCls} value={eng('nikto_timeout_seconds')} onChange={(e) => setEng('nikto_timeout_seconds', e.target.value)} />
              </Field>
            </div>
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">Nikto has no CVSS scores — MosNIC never invents one; the UI says so.</p>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-gobuster') && (
                <EngineRow {...engineRowProps({ id: 'engine-gobuster', name: 'Gobuster', enabledKey: 'gobuster_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default threads" htmlFor="set-gobuster-threads" hint="How many requests run at once. No cap.">
                <input id="set-gobuster-threads" type="number" min={1} className={inputCls} value={eng('gobuster_threads')} onChange={(e) => setEng('gobuster_threads', e.target.value)} />
              </Field>
              <Field dense label="Default wordlist" htmlFor="set-gobuster-wordlist" hint="Name of an uploaded wordlist, or “default” for the built-in list.">
                <input id="set-gobuster-wordlist" className={inputCls} value={eng('gobuster_wordlist')} onChange={(e) => setEng('gobuster_wordlist', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-ffuf') && (
                <EngineRow {...engineRowProps({ id: 'engine-ffuf', name: 'ffuf', enabledKey: 'ffuf_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default threads" htmlFor="set-ffuf-threads" hint="How many requests run at once. ffuf’s own default is 40; no cap.">
                <input id="set-ffuf-threads" type="number" min={1} className={inputCls} value={eng('ffuf_threads')} onChange={(e) => setEng('ffuf_threads', e.target.value)} />
              </Field>
              <Field dense label="Default match codes" htmlFor="set-ffuf-codes" hint="Status codes (or ranges like 200-299) kept as hits.">
                <input id="set-ffuf-codes" className={`${inputCls} font-mono`} value={eng('ffuf_match_codes')} onChange={(e) => setEng('ffuf_match_codes', e.target.value)} />
              </Field>
              <Field dense label="Default wordlist" htmlFor="set-ffuf-wordlist" hint="Name of an uploaded wordlist, or “default” for the built-in list.">
                <input id="set-ffuf-wordlist" className={inputCls} value={eng('ffuf_wordlist')} onChange={(e) => setEng('ffuf_wordlist', e.target.value)} />
              </Field>
              <label className="flex items-center gap-2 self-end text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('ffuf_auto_calibrate')} onChange={(e) => setEngBool('ffuf_auto_calibrate', e.target.checked)} />
                Auto-calibration (-ac) by default
              </label>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-snmp') && (
                <EngineRow {...engineRowProps({ id: 'engine-snmp', name: 'SNMP', enabledKey: 'snmp_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="SNMP version" htmlFor="set-snmp-version" hint="SNMPv3 needs auth settings the runner does not send yet — it will fail loudly.">
                <select id="set-snmp-version" className={inputCls} value={eng('snmp_version')} onChange={(e) => setEng('snmp_version', e.target.value)}>
                  <option value="2c">SNMPv2c</option>
                  <option value="1">SNMPv1</option>
                  <option value="3">SNMPv3</option>
                </select>
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-snmp-timeout" hint="1–60 per request.">
                <input id="set-snmp-timeout" type="number" min={1} max={60} className={inputCls} value={eng('snmp_timeout_seconds')} onChange={(e) => setEng('snmp_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Retries" htmlFor="set-snmp-retries" hint="0–10.">
                <input id="set-snmp-retries" type="number" min={0} max={10} className={inputCls} value={eng('snmp_retries')} onChange={(e) => setEng('snmp_retries', e.target.value)} />
              </Field>
              <div className="rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700">
                <span className="font-medium">Saved communities</span>
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  Managed in <a className="font-medium text-teal-700 underline dark:text-teal-300" href="#section-engine-credentials">Credentials</a> below (kind “SNMP — community (v2c)”) — the old list here is kept, inert, and was copied into the vault on startup.
                </span>
              </div>
              <Field dense label="MIB groups" htmlFor="set-snmp-mib" hint="JSON list of the §2.1 groups the deep walk covers. All on by default — edit the list on the SNMP page's MIB groups tab instead.">
                <input id="set-snmp-mib" className={`${inputCls} font-mono text-xs`} value={eng('snmp_mib_groups')} onChange={(e) => setEng('snmp_mib_groups', e.target.value)} />
              </Field>
              <Field dense label="SNMPv3 default user (vault ref)" htmlFor="set-snmp-v3" hint="The vault reference for the default v3 user (username, auth/priv protocols, security level, context, engine ID). The secret itself lives only in the vault.">
                <input id="set-snmp-v3" className={inputCls} value={eng('snmp_v3_default_user')} onChange={(e) => setEng('snmp_v3_default_user', e.target.value)} placeholder="Vault credential name" />
              </Field>
              <Field dense label="Poll interval (minutes)" htmlFor="set-snmp-poll" hint="How often SNMP polling re-reads interfaces, routes, ARP, FDB and VLANs. Default 5.">
                <input id="set-snmp-poll" type="number" min={1} className={inputCls} value={eng('snmp_poll_minutes')} onChange={(e) => setEng('snmp_poll_minutes', e.target.value)} />
              </Field>
              <Field dense label="Trap port" htmlFor="set-snmp-trap-port" hint="UDP port the trap listener binds (162). Traps are informational in v1 — they create timeline events, not findings.">
                <input id="set-snmp-trap-port" type="number" min={1} max={65535} className={inputCls} value={eng('snmp_trap_port')} onChange={(e) => setEng('snmp_trap_port', e.target.value)} />
              </Field>
              <label className="flex items-center gap-2 self-end text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('snmp_trap_listener')} onChange={(e) => setEngBool('snmp_trap_listener', e.target.checked)} />
                SNMP trap listener on
              </label>
            </div>
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Deep discovery extends this engine in place — same nav entry, same tables, same credentials. “Timeout:
              No Response” is a completed run with 0 results for that host, never an error. A host that answers with
              a default community is a high-severity finding.
            </p>
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
              Which credential wins: a community entered on the run form is tried first, then the well-known defaults (only if the run asked for them), then the vault communities for that host — device-scoped, then tag-scoped, then engine-scoped (“snmp”), then global (only if the run asked for them). The neighbours engine tries the same list, with engine scope “neighbours” instead of “snmp” — and its “Also use saved communities” is on by default.
            </p>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-zmap') && (
                <EngineRow {...engineRowProps({ id: 'engine-zmap', name: 'ZMap', enabledKey: 'zmap_enabled' })}>

            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default rate (packets/sec)" htmlFor="set-zmap-rate" hint="Pre-filled on the run form. No upper bound — a high rate can flood a small local network.">
                <input id="set-zmap-rate" type="number" min={1} className={inputCls} value={eng('zmap_default_rate')} onChange={(e) => setEng('zmap_default_rate', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-zmap-timeout" hint="0 = no time limit (the default) — MosNIC never stops a ZMap run. Set a number of seconds to stop a run after that long. No upper bound.">
                <input id="set-zmap-timeout" type="number" min={0} className={inputCls} value={eng('zmap_timeout_seconds')} onChange={(e) => setEng('zmap_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Max runtime (seconds)" htmlFor="set-zmap-runtime" hint="ZMap's own -t cap. 0 = no cap (the default). ZMap can hang without either this or the timeout above — a hung run is stopped by cancelling it.">
                <input id="set-zmap-runtime" type="number" min={0} className={inputCls} value={eng('zmap_max_runtime_seconds')} onChange={(e) => setEng('zmap_max_runtime_seconds', e.target.value)} />
              </Field>
              <Field dense label="Cooldown (seconds)" htmlFor="set-zmap-cooldown" hint="Wait after the sweep for late responses (0–300).">
                <input id="set-zmap-cooldown" type="number" min={0} max={300} className={inputCls} value={eng('zmap_cooldown_seconds')} onChange={(e) => setEng('zmap_cooldown_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-prowler') && (
                <EngineRow {...engineRowProps({ id: 'engine-prowler', name: 'Prowler', enabledKey: 'prowler_enabled' })}>

            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              When off, the Prowler page disappears from the sidebar and its API returns 403. Prowler reads your
              cloud accounts with a read-only credential — it never writes anything to them.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default severity filter" htmlFor="set-prowler-severity" hint="Blank = all severities. Pre-filled on the run form.">
                <select id="set-prowler-severity" className={inputCls} value={eng('prowler_default_severity')} onChange={(e) => setEng('prowler_default_severity', e.target.value)}>
                  <option value="">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="informational">Informational</option>
                </select>
              </Field>
              <Field dense label="Providers" htmlFor="set-prowler-providers" hint="Comma-separated: aws, azure, gcp.">
                <input id="set-prowler-providers" className={inputCls} value={eng('prowler_providers')} onChange={(e) => setEng('prowler_providers', e.target.value)} placeholder="aws,azure,gcp" />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-prowler-timeout" hint="0 = no time limit. A full-account scan is long — the default is 3600 seconds.">
                <input id="set-prowler-timeout" type="number" min={0} className={inputCls} value={eng('prowler_timeout_seconds')} onChange={(e) => setEng('prowler_timeout_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-massdns') && (
                <EngineRow {...engineRowProps({ id: 'engine-massdns', name: 'massdns', enabledKey: 'massdns_enabled' })}>

            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              When off, the massdns page disappears from the sidebar and its API returns 403. massdns resolves
              names only — it never scans a host.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Resolvers" htmlFor="set-massdns-resolvers" hint="System = the LAN DNS (the polite default). Public resolvers at high volume can look like abuse from the home IP.">
                <select id="set-massdns-resolvers" className={inputCls} value={eng('massdns_resolvers')} onChange={(e) => setEng('massdns_resolvers', e.target.value)}>
                  <option value="system">System (LAN DNS)</option>
                  <option value="public">Public (1.1.1.1, 8.8.8.8, 9.9.9.9)</option>
                  <option value="custom">Custom (your list below)</option>
                </select>
              </Field>
              <Field dense label="Default record types" htmlFor="set-massdns-types" hint="Comma-separated: A, AAAA, CNAME, MX, TXT, NS.">
                <input id="set-massdns-types" className={inputCls} value={eng('massdns_record_types')} onChange={(e) => setEng('massdns_record_types', e.target.value)} placeholder="A,AAAA" />
              </Field>
              <Field dense label="Resolve attempts per name" htmlFor="set-massdns-retries" hint="How many times massdns tries a name before giving up (tool default 50).">
                <input id="set-massdns-retries" type="number" min={0} className={inputCls} value={eng('massdns_retries')} onChange={(e) => setEng('massdns_retries', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-massdns-timeout" hint="0 = no time limit (the default) — MosNIC never stops a massdns run.">
                <input id="set-massdns-timeout" type="number" min={0} className={inputCls} value={eng('massdns_timeout_seconds')} onChange={(e) => setEng('massdns_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Custom resolvers" htmlFor="set-massdns-custom" hint="One IP per line — used when Resolvers is Custom.">
                <textarea id="set-massdns-custom" rows={3} className={inputCls} value={eng('massdns_custom_resolvers')} onChange={(e) => setEng('massdns_custom_resolvers', e.target.value)} placeholder={'1.1.1.1\n8.8.8.8'} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-subfinder') && (
                <EngineRow {...engineRowProps({ id: 'engine-subfinder', name: 'subfinder', enabledKey: 'subfinder_enabled' })}>

            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              When off, the subfinder page disappears from the sidebar and its API returns 403. subfinder asks
              passive sources for subdomains — it never sends a packet to the target.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('subfinder_all')} onChange={(e) => setEngBool('subfinder_all', e.target.checked)} />
                Use all sources by default (slow)
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('subfinder_recursive')} onChange={(e) => setEngBool('subfinder_recursive', e.target.checked)} />
                Recursive enumeration by default
              </label>
              <Field dense label="Default sources" htmlFor="set-subfinder-sources" hint="Comma-separated source names. Leave blank for the fast set. 12 sources work without a key; the rest need one in Credentials below.">
                <input id="set-subfinder-sources" className={inputCls} value={eng('subfinder_sources')} onChange={(e) => setEng('subfinder_sources', e.target.value)} placeholder="crtsh, anubis, waybackarchive" />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-subfinder-timeout" hint="0 = no time limit (the default) — MosNIC never stops a subfinder run.">
                <input id="set-subfinder-timeout" type="number" min={0} className={inputCls} value={eng('subfinder_timeout_seconds')} onChange={(e) => setEng('subfinder_timeout_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-neighbours') && (
                <EngineRow {...engineRowProps({ id: 'engine-neighbours', name: 'Neighbours', enabledKey: 'neighbours_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              CDP / LLDP neighbours — what each device says about the device plugged into it. Neighbour links are
              CONFIRMED in the topology. When off, the Neighbours page disappears from the sidebar and its API returns 403.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('neighbours_cdp')} onChange={(e) => setEngBool('neighbours_cdp', e.target.checked)} />
                CDP (Cisco)
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('neighbours_lldp')} onChange={(e) => setEngBool('neighbours_lldp', e.target.checked)} />
                LLDP
              </label>
              <Field dense label="Max hops" htmlFor="set-neighbours-hops" hint="How many hops out from a seed device to follow neighbours.">
                <input id="set-neighbours-hops" type="number" min={1} max={10} className={inputCls} value={eng('neighbours_max_hops')} onChange={(e) => setEng('neighbours_max_hops', e.target.value)} />
              </Field>
              <Field dense label="Max hosts" htmlFor="set-neighbours-hosts" hint="Cap on hosts followed in one run.">
                <input id="set-neighbours-hosts" type="number" min={1} className={inputCls} value={eng('neighbours_max_hosts')} onChange={(e) => setEng('neighbours_max_hosts', e.target.value)} />
              </Field>
            </div>
            <label className="mt-3 flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={engBool('neighbours_capture_helper')} onChange={(e) => setEngBool('neighbours_capture_helper', e.target.checked)} />
              <span>
                Host capture helper installed
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  Off until the helper daemon is installed on server-01. Raw CDP/LLDP frames cannot reach the
                  scanner from the Docker network — until it is installed, neighbours come from SNMP only and the
                  Neighbours page says so.
                </span>
              </span>
            </label>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-wmi') && (
                <EngineRow {...engineRowProps({ id: 'engine-wmi', name: 'WMI', enabledKey: 'wmi_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Windows inventory over WMI / WinRM / CIM / PowerShell remoting — read-only. Needs a Windows account
              from the vault: a domain account in no admin group, or a local account with remote WMI rights only.
              When off, the WMI page disappears and its API returns 403.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <div className="rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-700 sm:col-span-2">
                <span className="font-medium">Windows login</span>
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  Managed in <a className="font-medium text-teal-700 underline dark:text-teal-300" href="#section-engine-credentials">Credentials</a> below (kind “WMI — Windows login”, username + optional domain) — the old fields here are kept, inert. Which login wins: the run form first, then device-scoped, then tag-scoped, then engine-scoped (“wmi”), then global.
                </span>
              </div>
              <Field dense label="Transport preference" htmlFor="set-wmi-transport" hint="Tried in order; the transport that answered is recorded on the run.">
                <input id="set-wmi-transport" className={`${inputCls} font-mono`} value={eng('wmi_transport_preference')} onChange={(e) => setEng('wmi_transport_preference', e.target.value)} />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-wmi-timeout" hint="Per-host timeout.">
                <input id="set-wmi-timeout" type="number" min={1} max={120} className={inputCls} value={eng('wmi_timeout_seconds')} onChange={(e) => setEng('wmi_timeout_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-ssh') && (
                <EngineRow {...engineRowProps({ id: 'engine-ssh', name: 'SSH', enabledKey: 'ssh_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Linux inventory over SSH — OS and patch level, installed packages, running services, SSH server config and listening services.
              Read-only: it never installs anything or changes a config. The SSH username and password live in Credentials below (password-only
              in v1 — no key login). When off, the SSH page disappears and its API returns 403.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Connect timeout (seconds)" htmlFor="set-ssh-connect-timeout" hint="How long to wait for the SSH login to answer.">
                <input id="set-ssh-connect-timeout" type="number" min={1} max={120} className={inputCls} value={eng('ssh_connect_timeout_seconds')} onChange={(e) => setEng('ssh_connect_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Per-command timeout (seconds)" htmlFor="set-ssh-command-timeout" hint="How long one command (package list, service list) may run before it is cut off and recorded as failed.">
                <input id="set-ssh-command-timeout" type="number" min={1} max={300} className={inputCls} value={eng('ssh_command_timeout_seconds')} onChange={(e) => setEng('ssh_command_timeout_seconds', e.target.value)} />
              </Field>
            </div>
            <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
              Steps that need sudo — reading the SSH server config and listing listening services — run with sudo where the account has it;
              without sudo they are reported as “not collected — needs sudo”, never silently missing.
            </p>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-sweep') && (
                <EngineRow {...engineRowProps({ id: 'engine-sweep', name: 'LAN sweep', enabledKey: 'sweep_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              The fast census: ARP + ICMP + DNS + NetBIOS + DHCP. ARP data comes from polling ARP tables over SNMP —
              a direct ARP sweep cannot reach the home LAN from the scanner container — and every ARP row is labelled
              with its source. When off, the sweep page disappears and its API returns 403.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Seed targets" htmlFor="set-sweep-seeds" hint="IPs, ranges or CIDRs to census, one per line.">
                <textarea id="set-sweep-seeds" rows={2} className={inputCls} value={eng('sweep_seeds')} onChange={(e) => setEng('sweep_seeds', e.target.value)} placeholder="192.168.1.0/24" />
              </Field>
              <Field dense label="Exclusions" htmlFor="set-sweep-exclusions" hint="Addresses to leave out, one per line.">
                <textarea id="set-sweep-exclusions" rows={2} className={inputCls} value={eng('sweep_exclusions')} onChange={(e) => setEng('sweep_exclusions', e.target.value)} />
              </Field>
              <Field dense label="Max hosts" htmlFor="set-sweep-max" hint="The house cap is 1024 hosts per sweep.">
                <input id="set-sweep-max" type="number" min={1} max={1024} className={inputCls} value={eng('sweep_max_hosts')} onChange={(e) => setEng('sweep_max_hosts', e.target.value)} />
              </Field>
            </div>
            <div className="mt-3 flex flex-wrap gap-4">
              {(['sweep_arp', 'sweep_icmp', 'sweep_dns', 'sweep_netbios', 'sweep_dhcp'] as const).map((k) => (
                <label key={k} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool(k)} onChange={(e) => setEngBool(k, e.target.checked)} />
                  {k.replace('sweep_', '').toUpperCase()}
                </label>
              ))}
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-zeroconf') && (
                <EngineRow {...engineRowProps({ id: 'engine-zeroconf', name: 'mDNS / SSDP', enabledKey: 'zeroconf_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Advertised services (mDNS / Bonjour, SSDP / UPnP) — a timed listen, not a scan. Multicast does not
              reach the scanner container, so without the host capture helper this reports “not visible from this
              container” and offers no results. When off, the page disappears and its API returns 403.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Listen time (seconds)" htmlFor="set-zeroconf-listen" hint="How long each run listens for advertisements. Default 30.">
                <input id="set-zeroconf-listen" type="number" min={5} max={600} className={inputCls} value={eng('zeroconf_listen_seconds')} onChange={(e) => setEng('zeroconf_listen_seconds', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-banner') && (
                <EngineRow {...engineRowProps({ id: 'engine-banner', name: 'Banner', enabledKey: 'banner_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              SSH banner + host-key fingerprint and HTTP(S) banner + favicon hash — fingerprinting without logging
              in. No login is ever attempted here. When off, the page disappears and its API returns 403.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="SSH ports" htmlFor="set-banner-ssh" hint="Comma-separated.">
                <input id="set-banner-ssh" className={inputCls} value={eng('banner_ssh_ports')} onChange={(e) => setEng('banner_ssh_ports', e.target.value)} />
              </Field>
              <Field dense label="HTTP ports" htmlFor="set-banner-http" hint="Comma-separated.">
                <input id="set-banner-http" className={inputCls} value={eng('banner_http_ports')} onChange={(e) => setEng('banner_http_ports', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('traffic') && (
                <EngineRow {...engineRowProps({ id: 'traffic', name: 'Traffic (NetFlow)', enabledKey: 'traffic_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              NetFlow / sFlow / IPFIX traffic analysis — the UDP listener and the 5-minute rollup aggregator share
              this one toggle, so they can never disagree. Flows enrich the topology; they never replace
              SNMP/CDP/LLDP truth. The Traffic page shows the exact collector address to configure on exporters.
              When off, the Traffic page greys out and its API returns 403; rollups already made stay as history.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Ports" htmlFor="set-traffic-ports" hint="Comma-separated: NetFlow 2055, sFlow 6343, IPFIX 4739 by default.">
                <input id="set-traffic-ports" className={inputCls} value={eng('flow_ports')} onChange={(e) => setEng('flow_ports', e.target.value)} />
              </Field>
              <Field dense label="5-minute rollup retention (days)" htmlFor="set-traffic-5m" hint="How long the 5-minute rollups are kept.">
                <input id="set-traffic-5m" type="number" min={1} className={inputCls} value={eng('traffic_5m_retention_days')} onChange={(e) => setEng('traffic_5m_retention_days', e.target.value)} />
              </Field>
              <Field dense label="Hourly rollup retention (days)" htmlFor="set-traffic-hourly" hint="How long the hourly rollups are kept.">
                <input id="set-traffic-hourly" type="number" min={1} className={inputCls} value={eng('traffic_hourly_retention_days')} onChange={(e) => setEng('traffic_hourly_retention_days', e.target.value)} />
              </Field>
              <Field dense label="Raw ring retention (hours)" htmlFor="set-traffic-raw-hours" hint="Raw flow records are a bounded ring — 168 hours (7 days) by default, matching the live ring.">
                <input id="set-traffic-raw-hours" type="number" min={1} className={inputCls} value={eng('traffic_raw_retention_hours')} onChange={(e) => setEng('traffic_raw_retention_hours', e.target.value)} />
              </Field>
              <Field dense label="Raw ring cap (rows)" htmlFor="set-traffic-raw-cap" hint="Ring cap — 1,000,000 rows by default; whichever comes first, hours or rows.">
                <input id="set-traffic-raw-cap" type="number" min={1000} className={inputCls} value={eng('traffic_raw_cap_rows')} onChange={(e) => setEng('traffic_raw_cap_rows', e.target.value)} />
              </Field>
              <Field dense label="IOC matching on flows" htmlFor="set-traffic-ioc" hint="Match flow destinations against the threat-feed cache — only when the threat-intel feature itself is on.">
                <select id="set-traffic-ioc" className={inputCls} value={eng('traffic_ioc_matching')} onChange={(e) => setEng('traffic_ioc_matching', e.target.value)}>
                  <option value="true">On</option>
                  <option value="false">Off</option>
                </select>
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-firewall') && (
                <EngineRow {...engineRowProps({ id: 'engine-firewall', name: 'Firewall', enabledKey: 'firewall_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Multi-vendor firewall discovery — rules, NAT, objects and VPN, read-only. MosNIC NEVER pushes, edits,
              deletes or reorders a rule. Rule contents are senior/manager/superadmin only (firewall.rules).
              When off, the Firewall pages disappear and the API returns 403.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Vendor" htmlFor="set-firewall-vendor" hint="Default vendor. Pick per box on the run form, or per device in firewall_vendor_by_device.">
                <select id="set-firewall-vendor" className={inputCls} value={eng('firewall_vendor')} onChange={(e) => setEng('firewall_vendor', e.target.value)}>
                                    <option value="opnsense">OPNsense</option>
                  <option value="paloalto">Palo Alto PAN-OS</option>
                  <option value="fortios">Fortinet FortiOS</option>
                  <option value="asa">Cisco ASA</option>
                  <option value="ftd">Cisco FTD (FMC)</option>
                  <option value="srx">Juniper SRX</option>
                  <option value="checkpoint">Check Point</option>
                  <option value="sophos">Sophos Firewall</option>
                  <option value="sonicwall">SonicWall SonicOS</option>
                  <option value="watchguard">WatchGuard Firebox</option>
                  <option value="meraki">Meraki MX</option>
                  <option value="pfsense">pfSense</option>
                </select>
              </Field>
              <Field dense label="Collection methods" htmlFor="set-firewall-collection" hint="Tried in order: API, then SNMP, then read-only SSH.">
                <input id="set-firewall-collection" className={inputCls} value={eng('firewall_collection')} onChange={(e) => setEng('firewall_collection', e.target.value)} />
              </Field>
              <Field dense label="Unused rule window (days)" htmlFor="set-firewall-unused" hint="A rule with 0 hits in this window is flagged unused.">
                <input id="set-firewall-unused" type="number" min={1} className={inputCls} value={eng('firewall_unused_days')} onChange={(e) => setEng('firewall_unused_days', e.target.value)} />
              </Field>
              <Field dense label="Poll interval (minutes)" htmlFor="set-firewall-poll" hint="Rules change rarely — hourly, not every 5 minutes.">
                <input id="set-firewall-poll" type="number" min={5} className={inputCls} value={eng('firewall_poll_minutes')} onChange={(e) => setEng('firewall_poll_minutes', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-netexec') && (
                <EngineRow {...engineRowProps({ id: 'engine-netexec', name: 'NetExec', enabledKey: 'netexec_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Windows / Active Directory auditor in plain language: shares, users, sessions and
              weak logins on your own network only. It is <strong>off by default</strong>. Check
              reads only; Prove tries the one login supplied; <strong>Full checks for weak /
              common passwords and can lock an account</strong> if it guesses wrong too many
              times — use a test account, not a real one. Saved logins belong in Credentials
              below and should be test accounts; a typed login is never stored.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default tier" htmlFor="set-netexec-tier" hint="Check is the safe default — reads only, no supplied login tried.">
                <select id="set-netexec-tier" className={inputCls} value={eng('netexec_default_tier')} onChange={(e) => setEng('netexec_default_tier', e.target.value)}>
                  <option value="check">Check — reads only</option>
                  <option value="prove">Prove — tries the supplied login</option>
                  <option value="full">Full — weak-password check (can lock accounts)</option>
                </select>
              </Field>
              <Field dense label="Threads" htmlFor="set-netexec-threads" hint="Blank uses the tool’s own default. There is no cap.">
                <input id="set-netexec-threads" type="number" min={1} className={inputCls} value={eng('netexec_default_threads')} onChange={(e) => setEng('netexec_default_threads', e.target.value)} placeholder="0" />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-netexec-timeout" hint="0 = no time limit. A weak-password check across many computers is slow by design.">
                <input id="set-netexec-timeout" type="number" min={0} className={inputCls} value={eng('netexec_timeout_seconds')} onChange={(e) => setEng('netexec_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Common-password list" htmlFor="set-netexec-wordlist" hint="Name of the list the weak-password check uses. “default” is the built-in short list.">
                <input id="set-netexec-wordlist" className={inputCls} value={eng('netexec_wordlist')} onChange={(e) => setEng('netexec_wordlist', e.target.value)} />
              </Field>
              <Field dense label="Stop after failed logins (overall)" htmlFor="set-netexec-gfail" hint="Safety default 3 — raising it raises the chance of locking an account.">
                <input id="set-netexec-gfail" type="number" min={0} className={inputCls} value={eng('netexec_spray_gfail_limit')} onChange={(e) => setEng('netexec_spray_gfail_limit', e.target.value)} />
              </Field>
              <Field dense label="Stop after failed logins (per account)" htmlFor="set-netexec-ufail" hint="Safety default 3 — raising it raises the chance of locking that account.">
                <input id="set-netexec-ufail" type="number" min={0} className={inputCls} value={eng('netexec_spray_ufail_limit')} onChange={(e) => setEng('netexec_spray_ufail_limit', e.target.value)} />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-bloodhound') && (
                <EngineRow {...engineRowProps({ id: 'engine-bloodhound', name: 'BloodHound', enabledKey: 'bloodhound_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Active Directory map in plain language: who can become Domain Admin, and how. It is{' '}
              <strong>off by default</strong> and read-only — it never changes the domain. The graph
              it builds is a complete map of who can become Domain Admin, so treat it as sensitive:
              executive reports carry counts only, never account names or full paths. Turning it off
              does not delete the collected graph. Domains are managed on the BloodHound page; a
              scheduled re-collect needs a saved read-only login for that domain (Credentials below)
              — never a Domain Admin login.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <Field dense label="Default collect scope" htmlFor="set-bloodhound-scope" hint="Domain controllers only is the quiet default. Deep contacts every computer and needs confirmation per run.">
                <select id="set-bloodhound-scope" className={inputCls} value={eng('bloodhound_default_scope')} onChange={(e) => setEng('bloodhound_default_scope', e.target.value)}>
                  <option value="dc_only">Domain controllers only</option>
                  <option value="standard">Standard</option>
                  <option value="deep">Deep</option>
                </select>
              </Field>
              <Field dense label="Scheduled re-collect" htmlFor="set-bloodhound-schedule" hint="Default for domains without their own schedule. Off unless a domain has a saved login.">
                <select id="set-bloodhound-schedule" className={inputCls} value={eng('bloodhound_schedule')} onChange={(e) => setEng('bloodhound_schedule', e.target.value)}>
                  <option value="off">Off</option>
                  <option value="nightly">Nightly</option>
                  <option value="weekly">Weekly</option>
                </select>
              </Field>
              <Field dense label="Graph database memory (Neo4j heap)" htmlFor="set-bloodhound-heap" hint="For example 1G or 512M. Applies when the graph database container restarts.">
                <input id="set-bloodhound-heap" className={inputCls} value={eng('bloodhound_neo4j_heap')} onChange={(e) => setEng('bloodhound_neo4j_heap', e.target.value)} placeholder="512m" />
              </Field>
              <Field dense label="Timeout (seconds)" htmlFor="set-bloodhound-timeout" hint="0 = no time limit. A deep collect across a domain is long.">
                <input id="set-bloodhound-timeout" type="number" min={0} className={inputCls} value={eng('bloodhound_timeout_seconds')} onChange={(e) => setEng('bloodhound_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Collect throttle (milliseconds)" htmlFor="set-bloodhound-throttle" hint="Blank uses the tool’s own default.">
                <input id="set-bloodhound-throttle" type="number" min={0} className={inputCls} value={eng('bloodhound_collect_throttle_ms')} onChange={(e) => setEng('bloodhound_collect_throttle_ms', e.target.value)} placeholder="0" />
              </Field>
            </div>
                        </EngineRow>
              )}
              {visibleEngineIds.has('engine-traceroute') && (
                <EngineRow {...engineRowProps({ id: 'engine-traceroute', name: 'Traceroute', enabledKey: 'traceroute_enabled' })}>
            <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
              Traffic path hop by hop: which routers packets pass through, who operates them,
              and where delay or probe-reply loss appears. It <strong>sends probe packets</strong>{' '}
              but logs in nowhere and exploits nothing, and it is <strong>off by default</strong>.
              Public internet destinations stay off until you switch them on below, and even
              then a run needs the <span className="font-mono text-xs">traceroute.run.public</span>{' '}
              permission plus a typed confirmation naming the destination.
            </p>
            <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5 h-4 w-4 shrink-0 accent-teal-600" checked={engBool('traceroute_public_enabled')} onChange={(e) => setEngBool('traceroute_public_enabled', e.target.checked)} />
                <span>
                  <span className="block font-medium">Allow public destinations</span>
                  <span className="block text-xs text-slate-500 dark:text-slate-400">Off by default. LAN destinations work without this.</span>
                </span>
              </label>
              <Field dense label="Default probe type" htmlFor="set-traceroute-probe-type" hint="What the run form starts with. HTTP/HTTPS are TCP probes to ports 80/443 — no page is fetched.">
                <select id="set-traceroute-probe-type" className={inputCls} value={eng('traceroute_default_probe_type')} onChange={(e) => setEng('traceroute_default_probe_type', e.target.value)}>
                  <option value="icmp">ICMP</option>
                  <option value="udp">UDP</option>
                  <option value="tcp">TCP</option>
                  <option value="http">HTTP (TCP/80)</option>
                  <option value="https">HTTPS (TCP/443)</option>
                  <option value="dns">DNS (port 53)</option>
                </select>
              </Field>
              <Field dense label="Default max hops" htmlFor="set-traceroute-max-hops" hint="1–64.">
                <input id="set-traceroute-max-hops" type="number" min={1} max={64} className={inputCls} value={eng('traceroute_default_max_hops')} onChange={(e) => setEng('traceroute_default_max_hops', e.target.value)} />
              </Field>
              <Field dense label="Default probes per hop" htmlFor="set-traceroute-probes" hint="1–200. More probes make loss and jitter more trustworthy.">
                <input id="set-traceroute-probes" type="number" min={1} max={200} className={inputCls} value={eng('traceroute_default_probes_per_hop')} onChange={(e) => setEng('traceroute_default_probes_per_hop', e.target.value)} />
              </Field>
              <Field dense label="Default timeout (seconds)" htmlFor="set-traceroute-timeout" hint="0.2–5 seconds per probe.">
                <input id="set-traceroute-timeout" type="number" min={0} step="0.1" className={inputCls} value={eng('traceroute_default_timeout_seconds')} onChange={(e) => setEng('traceroute_default_timeout_seconds', e.target.value)} />
              </Field>
              <Field dense label="Default probe interval (milliseconds)" htmlFor="set-traceroute-interval" hint="Gap between probes to the same destination.">
                <input id="set-traceroute-interval" type="number" min={0} className={inputCls} value={eng('traceroute_default_interval_ms')} onChange={(e) => setEng('traceroute_default_interval_ms', e.target.value)} />
              </Field>
              <Field dense label="Default packet size (bytes)" htmlFor="set-traceroute-packet-size" hint="28–512 bytes.">
                <input id="set-traceroute-packet-size" type="number" min={28} max={512} className={inputCls} value={eng('traceroute_default_packet_size')} onChange={(e) => setEng('traceroute_default_packet_size', e.target.value)} />
              </Field>
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5 h-4 w-4 shrink-0 accent-teal-600" checked={engBool('traceroute_paris_mode')} onChange={(e) => setEngBool('traceroute_paris_mode', e.target.checked)} />
                <span>
                  <span className="block font-medium">Paris mode by default</span>
                  <span className="block text-xs text-slate-500 dark:text-slate-400">Keeps probes on one path where load balancing would mix parallel routes.</span>
                </span>
              </label>
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5 h-4 w-4 shrink-0 accent-teal-600" checked={engBool('traceroute_reverse_dns')} onChange={(e) => setEngBool('traceroute_reverse_dns', e.target.checked)} />
                <span>
                  <span className="block font-medium">Reverse DNS names by default</span>
                  <span className="block text-xs text-slate-500 dark:text-slate-400">Look up a name for each responding hop.</span>
                </span>
              </label>
            </div>
                        </EngineRow>
              )}
            </div>
          )}
          </>
          )}
        </Card>
        )}
        <SectionCard title="Correlation" {...sectionProps('discovery-correlation')}>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            The Correlation Engine cross-checks IP, MAC, hostname, vendor/OS and neighbours from every engine, and
            can do the same on its own from its own MAC/ARP suck, SNMP and CDP/LLDP. Merge key, in order: MAC,
            then IP, then hostname. Nothing auto-resolves in v1 — every disagreement waits in the review queue
            for a human (Accept new / Keep old / Merge / Dismiss).
          </p>
          <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('correlation_enabled')} onChange={(e) => setEngBool('correlation_enabled', e.target.checked)} />
              Correlation enabled (runs on every ingest)
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('correlation_run_on_ingest')} onChange={(e) => setEngBool('correlation_run_on_ingest', e.target.checked)} />
              Run on every ingest
            </label>
            <Field dense label="Device disappeared after (polls)" htmlFor="set-corr-disappeared" hint="A device not seen for this many polls is a “device disappeared” conflict — never on a single missed poll.">
              <input id="set-corr-disappeared" type="number" min={1} max={20} className={inputCls} value={eng('correlation_disappeared_polls')} onChange={(e) => setEng('correlation_disappeared_polls', e.target.value)} />
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={engBool('correlation_auto_resolve_dhcp_churn')} onChange={(e) => setEngBool('correlation_auto_resolve_dhcp_churn', e.target.checked)} />
              <span>
                Auto-resolve DHCP churn (mac_moved_ip)
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  OFF in v1 — Mo’s decision is “ask every time”. Leave this off unless he asks for it.
                </span>
              </span>
            </label>
          </div>
        </SectionCard>
        <SectionCard title="Discovery polling" {...sectionProps('discovery-polling')}>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            Continuous discovery polling: re-polls the seed targets on a schedule, snapshots interfaces/VLANs/
            routes/neighbours, and writes one change row per difference (new device, port up/down, VLAN change,
            neighbour change, firmware change, firewall rule change, VPN down). Traps and flow anomalies may
            suggest a change, but a change is only recorded when a poll confirms it.
          </p>
          <div className="mt-3 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={engBool('discovery_poll_enabled')} onChange={(e) => setEngBool('discovery_poll_enabled', e.target.checked)} />
              Discovery polling enabled (off by default)
            </label>
            <Field dense label="Poll interval (minutes)" htmlFor="set-poll-interval" hint="How often the seed targets are re-polled. Default 5.">
              <input id="set-poll-interval" type="number" min={1} className={inputCls} value={eng('discovery_poll_interval_minutes')} onChange={(e) => setEng('discovery_poll_interval_minutes', e.target.value)} />
            </Field>
            <Field dense label="Poll targets" htmlFor="set-poll-targets" hint="Seed list — defaults to the sweep seeds. One target per line.">
              <textarea id="set-poll-targets" rows={2} className={inputCls} value={eng('discovery_poll_targets')} onChange={(e) => setEng('discovery_poll_targets', e.target.value)} placeholder="192.168.1.1&#10;192.168.1.0/24" />
            </Field>
          </div>
        </SectionCard>
        <SectionCard title="Appearance" {...sectionProps('appearance')} onSave={() => setSectionFeedback((prev) => ({ ...prev, appearance: { kind: 'success', text: 'Appearance is saved by the picker itself (your own settings).' } }))}>
          <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
            Your theme and topology icon set — yours only, never another user’s. The theme picker applies to the
            whole of MosNIC, not just Deep Discovery pages.
          </p>
          <AppearancePicker />
        </SectionCard>
        <SectionCard title="Credentials" {...sectionProps('engine-credentials')} onSave={() => void saveCredDraft()} saveDisabled={!credDraft}>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            The one home for every credential: read-only cloud keys for Prowler, API keys for subfinder’s keyed sources, SSH password logins
            for the Linux collector, SNMP communities and SNMPv3 users, WMI Windows logins, and the OPNsense API credential. Secrets are encrypted in the vault and are never shown back — not even
            to a superadmin. The old homes (the community and Windows login in Seed discovery, the saved-communities list in SNMP) are gone from the UI — their stored values were copied into the vault on startup and the old rows are kept, inert. A credential that has never
            been tested shows “not tested”; Test runs a real probe from the scanner queue (no probe exists
            for SSH, SNMP or WMI logins yet, so their Test is off).
          </p>
          <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
            Which credential wins: a credential entered on the run form is tried first, then a credential scoped to that device, then one scoped to the device’s tag, then one scoped to the engine, then the global credential. Seed discovery is a scan stage, not an engine, so no engine-scoped credential applies there. A “group” is a tag — tags are the only way MosNIC groups devices, so a group-scoped credential applies to every device carrying that tag.
          </p>
          {credError && <ErrorBox message={credError} />}
          {credLoading ? (
            <Skeleton className="mt-3 h-10 w-full" />
          ) : credentials.length === 0 ? (
            <p className="mt-3 text-sm text-slate-500">No credentials yet — add the first one below. Without a credential, Prowler cannot run at all.</p>
          ) : (
            <ul className="mt-3 space-y-2">
              {credentials.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-700">
                  <div className="min-w-0 flex-1">
                    <span className="font-medium">{c.name}</span>
                    <span className="ml-2 text-sm text-slate-500">{CRED_KIND_LABELS[c.kind as CredKind] ?? c.kind} · {c.provider}</span>
                    <span className="ml-2 text-sm text-slate-500">{credScopeLabel(c)}</span>
                    <span className="ml-2 text-xs text-slate-400">
                      {c.last_used_at ? (c.last_used_ok ? `last test passed ${formatDateTime(c.last_used_at)}` : `last test failed ${formatDateTime(c.last_used_at)}`) : 'not tested'}
                    </span>
                    {c.fingerprint && <span className="ml-2 font-mono text-xs text-slate-400">…{c.fingerprint}</span>}
                  </div>
                  <Button type="button" variant="secondary" disabled={credTestBusy[c.id] || c.kind === 'ssh_password' || c.kind.startsWith('firewall_') || c.kind === 'snmp_v1v2c' || c.kind === 'snmp_v3' || c.kind === 'wmi' || c.kind === 'netexec' || c.kind === 'bloodhound'} title={c.kind === 'ssh_password' ? 'No connection probe exists for SSH logins yet' : c.kind.startsWith('firewall_') ? 'No connection probe exists for firewall credentials yet — run a firewall discovery to test it' : c.kind === 'snmp_v1v2c' || c.kind === 'snmp_v3' ? 'No connection probe exists for SNMP credentials yet — run an SNMP discovery to test it' : c.kind === 'wmi' ? 'No connection probe exists for WMI logins yet — run a WMI discovery to test it' : c.kind === 'netexec' ? 'No connection probe exists for NetExec logins yet — run a NetExec Prove check to test it' : c.kind === 'bloodhound' ? 'No connection probe exists for BloodHound logins yet — run a BloodHound collect to test it' : undefined} onClick={() => void testCredential(c)}>
                    {credTestBusy[c.id] ? 'Testing…' : 'Test'}
                  </Button>
                  <Button type="button" variant="secondary" onClick={() => setCredDraft(credDraftFromRow(c))}>Edit</Button>
                  <Button type="button" variant="ghost" onClick={() => setCredDeleteTarget(c)}>Delete</Button>
                </li>
              ))}
            </ul>
          )}
          {credDraft && (
            <div className="mt-4 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
              <h3 className="mb-3 text-sm font-medium">{credDraft.id ? `Edit ${credDraft.name}` : 'New credential'}</h3>
              <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
                <Field dense label="Name" htmlFor="cred-name" hint="Anything memorable — e.g. “AWS read-only”.">
                  <input id="cred-name" className={inputCls} value={credDraft.name} onChange={(e) => setCredDraft({ ...credDraft, name: e.target.value })} placeholder="AWS read-only" />
                </Field>
                <Field dense label="Kind" htmlFor="cred-kind">
                  <select id="cred-kind" className={inputCls} value={credDraft.kind} onChange={(e) => onCredKindChange(e.target.value as CredKind)}>
                    {(Object.keys(CRED_KIND_LABELS) as CredKind[]).map((k) => (
                      <option key={k} value={k}>{CRED_KIND_LABELS[k]}</option>
                    ))}
                  </select>
                </Field>
                {credDraft.kind === 'subfinder' && (
                  <Field dense label="Source" htmlFor="cred-provider" hint="Which source this API key belongs to.">
                    <select id="cred-provider" className={inputCls} value={credDraft.provider} onChange={(e) => setCredDraft({ ...credDraft, provider: e.target.value })}>
                      {SUBFINDER_SOURCES.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </select>
                  </Field>
                )}
                {credDraft.kind === 'prowler_aws' && (
                  <>
                    <Field dense label="Access key id" htmlFor="cred-access-key" hint="The AWS access key id (stored in plain text — it is an identifier, not a secret).">
                      <input id="cred-access-key" className={inputCls} value={credDraft.access_key_id} onChange={(e) => setCredDraft({ ...credDraft, access_key_id: e.target.value })} autoComplete="off" placeholder="AKIA…" />
                    </Field>
                    <Field dense label="Session token (optional)" htmlFor="cred-session-token" hint="Only for temporary credentials — leave blank for a permanent key.">
                      <input id="cred-session-token" type="password" className={inputCls} value={credDraft.session_token} onChange={(e) => setCredDraft({ ...credDraft, session_token: e.target.value })} autoComplete="off" />
                    </Field>
                  </>
                )}
                {credDraft.kind === 'prowler_azure' && (
                  <>
                    <Field dense label="Tenant id" htmlFor="cred-tenant">
                      <input id="cred-tenant" className={inputCls} value={credDraft.tenant_id} onChange={(e) => setCredDraft({ ...credDraft, tenant_id: e.target.value })} autoComplete="off" />
                    </Field>
                    <Field dense label="Client id" htmlFor="cred-client">
                      <input id="cred-client" className={inputCls} value={credDraft.client_id} onChange={(e) => setCredDraft({ ...credDraft, client_id: e.target.value })} autoComplete="off" />
                    </Field>
                    <Field dense label="Subscription id" htmlFor="cred-subscription">
                      <input id="cred-subscription" className={inputCls} value={credDraft.subscription_id} onChange={(e) => setCredDraft({ ...credDraft, subscription_id: e.target.value })} autoComplete="off" />
                    </Field>
                  </>
                )}
                {(credDraft.kind === 'ssh_password' || credDraft.kind === 'snmp_v3' || credDraft.kind === 'wmi' || credDraft.kind === 'netexec' || credDraft.kind === 'bloodhound') && (
                  <>
                    <Field dense label="Username" htmlFor="cred-username" hint={credDraft.kind === 'ssh_password' ? 'The Linux account (an identifier, not a secret).' : credDraft.kind === 'snmp_v3' ? 'The SNMPv3 user name (an identifier, not a secret).' : 'The Windows account (an identifier, not a secret).'}>
                      <input id="cred-username" className={inputCls} value={credDraft.username} onChange={(e) => setCredDraft({ ...credDraft, username: e.target.value })} autoComplete="off" placeholder={credDraft.kind === 'wmi' || credDraft.kind === 'netexec' || credDraft.kind === 'bloodhound' ? 'e.g. testuser' : 'e.g. mosnic'} />
                    </Field>
                    {(credDraft.kind === 'wmi' || credDraft.kind === 'netexec' || credDraft.kind === 'bloodhound') && (
                      <Field dense label="Domain (optional)" htmlFor="cred-domain" hint="Windows/AD domain for the account. Leave empty for a local account on the target.">
                        <input id="cred-domain" className={inputCls} value={credDraft.domain} onChange={(e) => setCredDraft({ ...credDraft, domain: e.target.value })} autoComplete="off" placeholder="e.g. HOME" />
                      </Field>
                    )}
                  </>
                )}
                {credDraft.kind === 'snmp_v3' && (
                  <p className="rounded-lg border border-slate-200 px-3 py-2 text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400 sm:col-span-2">
                    SNMPv3 users are stored here, but the runners still take v3 users from the run form for now — a v3 login also needs its auth/priv protocols and security level, which the vault row does not model yet.
                  </p>
                )}
                {credDraft.kind === 'snmp_v1v2c' && (
                  <p className="rounded-lg border border-slate-200 px-3 py-2 text-xs text-slate-500 dark:border-slate-700 dark:text-slate-400 sm:col-span-2">
                    One community string per row — add a row per community. The secret below is the community itself.
                  </p>
                )}
                <Field dense label="Scope" htmlFor="cred-scope" hint="Global = the default for everything. Device = only one host. Group = every device carrying one tag. Engine = only that engine's runs. Most specific wins.">
                  <select id="cred-scope" className={inputCls} value={credDraft.scope} onChange={(e) => setCredDraft({ ...credDraft, scope: e.target.value as CredScope, scope_ref: '', scope_ref_text: '' })}>
                    <option value="global">Global — default for everything</option>
                    <option value="device">One device</option>
                    <option value="group">One group (tag)</option>
                    <option value="engine">One engine</option>
                  </select>
                </Field>
                {credDraft.scope === 'device' && (
                  <Field dense label="Device" htmlFor="cred-device" hint="The host this credential applies to.">
                    <select id="cred-device" className={inputCls} value={credDraft.scope_ref} onChange={(e) => setCredDraft({ ...credDraft, scope_ref: e.target.value })}>
                      <option value="">Pick a device…</option>
                      {credDevices.map((d) => (
                        <option key={String(d.id)} value={String(d.id)}>{d.hostname ? `${d.hostname} (${d.ip})` : d.ip}</option>
                      ))}
                    </select>
                  </Field>
                )}
                {credDraft.scope === 'group' && (
                  <Field dense label="Group (tag)" htmlFor="cred-tag" hint="Every device carrying this tag. Tags are the only device grouping in MosNIC.">
                    <select id="cred-tag" className={inputCls} value={credDraft.scope_ref} onChange={(e) => setCredDraft({ ...credDraft, scope_ref: e.target.value })}>
                      <option value="">Pick a tag…</option>
                      {credTags.map((t) => (
                        <option key={String(t.id)} value={String(t.id)}>{t.name} ({t.device_count})</option>
                      ))}
                    </select>
                  </Field>
                )}
                {credDraft.scope === 'engine' && (
                  <Field dense label="Engine" htmlFor="cred-engine" hint="Only this engine's runs use this credential.">
                    <select id="cred-engine" className={inputCls} value={credDraft.scope_ref_text} onChange={(e) => setCredDraft({ ...credDraft, scope_ref_text: e.target.value })}>
                      <option value="">Pick an engine…</option>
                      {CRED_ENGINE_SLUGS.map((e) => (
                        <option key={e.slug} value={e.slug}>{e.label}</option>
                      ))}
                    </select>
                  </Field>
                )}
                {FIREWALL_CRED_KINDS.includes(credDraft.kind) && (
                  <>
                    <Field dense label={credDraft.kind === 'firewall_api' ? 'API key id' : credDraft.kind === 'firewall_watchguard' ? 'Access ID (read-only)' : 'Username'} htmlFor="cred-username" hint="An identifier, not a secret. Use a read-only account — MosNIC never changes firewall rules.">
                      <input id="cred-username" className={inputCls} value={credDraft.username} onChange={(e) => setCredDraft({ ...credDraft, username: e.target.value })} autoComplete="off" />
                    </Field>
                    <Field dense label="Base URL" htmlFor="cred-base-url" hint={credDraft.kind === 'firewall_watchguard' ? 'Regional WatchGuard Cloud API host, e.g. https://api.usa.cloud.watchguard.com' : credDraft.kind === 'firewall_checkpoint' ? 'Management server address (not the gateway).' : credDraft.kind === 'firewall_ftd' ? 'FMC address (FDM is a follow-on).' : "The firewall's web/API address, e.g. https://192.168.1.1"}>
                      <input id="cred-base-url" className={inputCls} value={credDraft.base_url} onChange={(e) => setCredDraft({ ...credDraft, base_url: e.target.value })} autoComplete="off" placeholder="https://192.168.1.1" />
                    </Field>
                    {credDraft.kind === 'firewall_checkpoint' && (
                      <Field dense label="Domain (MDS, optional)" htmlFor="cred-domain">
                        <input id="cred-domain" className={inputCls} value={credDraft.domain} onChange={(e) => setCredDraft({ ...credDraft, domain: e.target.value })} autoComplete="off" />
                      </Field>
                    )}
                    {credDraft.kind === 'firewall_watchguard' && (
                      <>
                        <Field dense label="Account ID" htmlFor="cred-account-id">
                          <input id="cred-account-id" className={inputCls} value={credDraft.account_id} onChange={(e) => setCredDraft({ ...credDraft, account_id: e.target.value })} autoComplete="off" />
                        </Field>
                        <Field dense label="WatchGuard API key" htmlFor="cred-wg-api-key" hint="From WatchGuard Cloud → Administration → Managed Access (identifier).">
                          <input id="cred-wg-api-key" className={inputCls} value={credDraft.wg_api_key} onChange={(e) => setCredDraft({ ...credDraft, wg_api_key: e.target.value })} autoComplete="off" />
                        </Field>
                      </>
                    )}
                    {credDraft.kind === 'firewall_meraki' && (
                      <>
                        <Field dense label="Organisation ID" htmlFor="cred-org-id">
                          <input id="cred-org-id" className={inputCls} value={credDraft.organization_id} onChange={(e) => setCredDraft({ ...credDraft, organization_id: e.target.value })} autoComplete="off" />
                        </Field>
                        <Field dense label="Network ID (optional)" htmlFor="cred-network-id" hint="Leave blank to read every network the key can see.">
                          <input id="cred-network-id" className={inputCls} value={credDraft.network_id} onChange={(e) => setCredDraft({ ...credDraft, network_id: e.target.value })} autoComplete="off" />
                        </Field>
                      </>
                    )}
                  </>
                )}
                <Field
                  label={credDraft.kind === 'prowler_aws' ? 'Secret access key' : credDraft.kind === 'prowler_azure' ? 'Client secret' : credDraft.kind === 'prowler_gcp' ? 'Service account JSON' : credDraft.kind === 'ssh_password' ? 'Password' : FIREWALL_CRED_KINDS.includes(credDraft.kind) ? 'Secret (API key / token / password)' : credDraft.kind === 'snmp_v1v2c' ? 'Community string' : credDraft.kind === 'snmp_v3' ? 'Auth password' : credDraft.kind === 'wmi' || credDraft.kind === 'netexec' || credDraft.kind === 'bloodhound' ? 'Password' : 'API key'}
                  htmlFor="cred-secret"
                  hint={credDraft.id ? 'Leave blank to keep the stored secret.' : 'Stored encrypted in the vault — never shown back.'}
                >
                  {credDraft.kind === 'prowler_gcp' ? (
                    <textarea id="cred-secret" rows={4} className={inputCls} value={credDraft.secret} onChange={(e) => setCredDraft({ ...credDraft, secret: e.target.value })} autoComplete="off" placeholder='{"type": "service_account", …}' />
                  ) : (
                    <input id="cred-secret" type="password" className={inputCls} value={credDraft.secret} onChange={(e) => setCredDraft({ ...credDraft, secret: e.target.value })} autoComplete="off" placeholder={credDraft.id ? 'Leave blank to keep the stored secret' : ''} />
                  )}
                </Field>
              </div>
              <div className="mt-4 flex gap-2">
                <Button type="button" disabled={credSaving} onClick={() => void saveCredDraft()}>
                  {credSaving ? 'Saving…' : credDraft.id ? 'Save changes' : 'Save credential'}
                </Button>
                <Button type="button" variant="secondary" onClick={() => setCredDraft(null)}>Cancel</Button>
              </div>
            </div>
          )}
          {!credDraft && (
            <div className="mt-3">
              <Button type="button" variant="secondary" onClick={() => setCredDraft(newCredDraft())}>Add credential</Button>
            </div>
          )}
          <ConfirmDialog
            open={credDeleteTarget !== null}
            title="Delete credential?"
            message={credDeleteTarget ? `Delete "${credDeleteTarget.name}"? ${credDeleteTarget.kind === 'ssh_password' ? 'SSH runs using this login will fail' : credDeleteTarget.kind.startsWith('firewall_') ? 'Firewall runs using this credential will fall back to SNMP/SSH collection' : credDeleteTarget.kind === 'snmp_v1v2c' || credDeleteTarget.kind === 'snmp_v3' ? 'SNMP runs using this credential will fail' : credDeleteTarget.kind === 'wmi' ? 'WMI runs using this login will fail' : credDeleteTarget.kind === 'netexec' ? 'NetExec runs using this login will fail' : credDeleteTarget.kind === 'bloodhound' ? 'BloodHound collects using this login will fail' : 'Prowler or subfinder runs using it will fail'} — the credential cannot be recovered.` : ''}
            confirmLabel="Delete"
            onClose={() => setCredDeleteTarget(null)}
            onConfirm={() => { if (credDeleteTarget) void deleteCredential(credDeleteTarget) }}
          />
        </SectionCard>
        <SectionCard title="Authentication" {...sectionProps('authentication')} className="lg:col-span-2">
          <h3 className="mb-2 text-sm font-semibold">Local sign-in</h3>
          <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
            Local accounts always work, even when every other method is down. This is the
            fallback that keeps the admin account reachable — local is always tried last
            and cannot be removed. A method that rejects ends sign-in; a method that is
            unreachable falls through to the next one.
          </p>
          <div className="mb-6">
            <h4 className="mb-2 text-sm font-medium">Method order</h4>
            {authMethodOrder.map((method, i) => (
              <div key={method} className="mb-1 flex items-center gap-2 text-sm">
                <span className="w-24 font-medium">{method === 'radius' ? 'RADIUS' : method === 'tacacs' ? 'TACACS+' : 'Local'}</span>
                <Button type="button" variant="ghost" disabled={method === 'local' || i === 0}
                  onClick={() => moveAuthMethod(i, -1)}>Up</Button>
                <Button type="button" variant="ghost" disabled={method === 'local' || i >= authMethodOrder.length - 2}
                  onClick={() => moveAuthMethod(i, 1)}>Down</Button>
                {method === 'local' && <span className="text-slate-500 dark:text-slate-400">(always last)</span>}
              </div>
            ))}
          </div>
          <h3 className="mb-2 border-t border-slate-200 pt-4 text-sm font-semibold dark:border-slate-700">RADIUS</h3>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={radiusEnabled} onChange={(e) => setRadiusEnabled(e.target.checked)} />
            Enable RADIUS authentication
          </label>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            When enabled, sign-in tries the RADIUS server first (PAP). Users accepted by RADIUS are
            auto-provisioned; if the server is unreachable, local login still works.
          </p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="RADIUS server" htmlFor="set-radius-host" hint="Hostname or IP of the RADIUS server.">
              <input id="set-radius-host" className={inputCls} value={radiusHost} onChange={(e) => setRadiusHost(e.target.value)} placeholder="192.168.1.53" disabled={!radiusEnabled} />
            </Field>
            <Field dense label="Port" htmlFor="set-radius-port" hint="Authentication port, usually 1812.">
              <input id="set-radius-port" type="number" min={1} max={65535} className={inputCls} value={radiusPort} onChange={(e) => setRadiusPort(Number(e.target.value))} disabled={!radiusEnabled} />
            </Field>
            <Field dense label="Shared secret" htmlFor="set-radius-secret" hint="Leave the masked value to keep the stored secret.">
              <input id="set-radius-secret" type="password" className={inputCls} value={radiusSecret} onChange={(e) => setRadiusSecret(e.target.value)} autoComplete="off" disabled={!radiusEnabled} />
            </Field>
            <div className="grid grid-cols-2 gap-4 [&>*]:min-w-0">
              <Field dense label="Timeout (s)" htmlFor="set-radius-timeout" hint="Seconds to wait per attempt.">
                <input id="set-radius-timeout" type="number" min={1} max={120} className={inputCls} value={radiusTimeout} onChange={(e) => setRadiusTimeout(Number(e.target.value))} disabled={!radiusEnabled} />
              </Field>
              <Field dense label="Retries" htmlFor="set-radius-retries" hint="Total send attempts.">
                <input id="set-radius-retries" type="number" min={1} max={10} className={inputCls} value={radiusRetries} onChange={(e) => setRadiusRetries(Number(e.target.value))} disabled={!radiusEnabled} />
              </Field>
            </div>
          </div>
          <div className="mt-4">
            <h3 className="mb-2 text-sm font-medium">Role mapping (RADIUS group → MosNIC role)</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              The server&apos;s Filter-Id (or Class) value is looked up here; a value that is itself a
              role name is used directly, and anything unmapped becomes junior.
            </p>
            {roleMapRows.map((row, i) => (
              <div key={i} className="mb-2 flex items-center gap-2">
                <input className={inputCls} value={row.group} placeholder="Group name, e.g. NetAdmins" disabled={!radiusEnabled}
                  onChange={(e) => setRoleMapRows(roleMapRows.map((r, j) => (j === i ? { ...r, group: e.target.value } : r)))} />
                <select className={inputCls} value={row.role} disabled={!radiusEnabled}
                  onChange={(e) => setRoleMapRows(roleMapRows.map((r, j) => (j === i ? { ...r, role: e.target.value } : r)))}>
                  {ROLES.map((r) => (
                    <option key={r} value={r}>{ROLE_LABELS[r]}</option>
                  ))}
                </select>
                <Button type="button" variant="ghost" disabled={!radiusEnabled}
                  onClick={() => setRoleMapRows(roleMapRows.filter((_, j) => j !== i))}>
                  Remove
                </Button>
              </div>
            ))}
            <Button type="button" variant="secondary" disabled={!radiusEnabled}
              onClick={() => setRoleMapRows([...roleMapRows, { group: '', role: 'junior' }])}>
              Add mapping
            </Button>
          </div>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">Test connection</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              Sends a real Access-Request using the <em>saved</em> RADIUS settings — save first if you changed them.
            </p>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-36 flex-1">
                <Field dense label="Test username" htmlFor="set-radius-test-user">
                  <input id="set-radius-test-user" className={inputCls} value={testUser} onChange={(e) => setTestUser(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <div className="min-w-36 flex-1">
                <Field dense label="Test password" htmlFor="set-radius-test-pass">
                  <input id="set-radius-test-pass" type="password" className={inputCls} value={testPass} onChange={(e) => setTestPass(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <Button type="button" variant="secondary" disabled={testBusy || !testUser || !testPass} onClick={testRadius}>
                {testBusy ? 'Testing…' : 'Test connection'}
              </Button>
            </div>
            {testResult && (
              <p className="mt-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-800" role="status">
                {testResult}
              </p>
            )}
          </div>
          <h3 className="mb-2 mt-6 border-t border-slate-200 pt-4 text-sm font-semibold dark:border-slate-700">TACACS+</h3>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={tacacsEnabled} onChange={(e) => setTacacsEnabled(e.target.checked)} />
            Enable TACACS+ authentication
          </label>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Users accepted by TACACS+ are auto-provisioned; if the server is unreachable,
            sign-in falls through. TACACS+ body obfuscation is not encryption — run it on
            a trusted LAN only. The shared secret is stored encrypted; leave the masked
            value to keep it. If the app SECRET_KEY is rotated, re-enter it here.
          </p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="TACACS+ server" htmlFor="set-tacacs-host" hint="Hostname or IP of the TACACS+ server.">
              <input id="set-tacacs-host" className={inputCls} value={tacacsHost} onChange={(e) => setTacacsHost(e.target.value)} placeholder="192.168.1.53" disabled={!tacacsEnabled} />
            </Field>
            <Field dense label="Port" htmlFor="set-tacacs-port" hint="Usually 49.">
              <input id="set-tacacs-port" type="number" min={1} max={65535} className={inputCls} value={tacacsPort} onChange={(e) => setTacacsPort(Number(e.target.value))} disabled={!tacacsEnabled} />
            </Field>
            <Field dense label="Shared secret" htmlFor="set-tacacs-secret" hint="Leave the masked value to keep the stored secret.">
              <input id="set-tacacs-secret" type="password" className={inputCls} value={tacacsSecret} onChange={(e) => setTacacsSecret(e.target.value)} autoComplete="off" disabled={!tacacsEnabled} />
            </Field>
            <Field dense label="Auth type" htmlFor="set-tacacs-auth-type" hint="PAP or ASCII. CHAP is not implemented.">
              <select id="set-tacacs-auth-type" className={inputCls} value={tacacsAuthType} onChange={(e) => setTacacsAuthType(e.target.value)} disabled={!tacacsEnabled}>
                <option value="pap">PAP</option>
                <option value="ascii">ASCII</option>
              </select>
            </Field>
            <div className="grid grid-cols-2 gap-4 [&>*]:min-w-0">
              <Field dense label="Timeout (s)" htmlFor="set-tacacs-timeout" hint="Seconds to wait per attempt.">
                <input id="set-tacacs-timeout" type="number" min={1} max={120} className={inputCls} value={tacacsTimeout} onChange={(e) => setTacacsTimeout(Number(e.target.value))} disabled={!tacacsEnabled} />
              </Field>
              <Field dense label="Retries" htmlFor="set-tacacs-retries" hint="Total attempts.">
                <input id="set-tacacs-retries" type="number" min={1} max={10} className={inputCls} value={tacacsRetries} onChange={(e) => setTacacsRetries(Number(e.target.value))} disabled={!tacacsEnabled} />
              </Field>
            </div>
            <Field dense label="Role attribute" htmlFor="set-tacacs-role-attr" hint="AV pair carrying the role, e.g. mosnic-role.">
              <input id="set-tacacs-role-attr" className={inputCls} value={tacacsRoleAttr} onChange={(e) => setTacacsRoleAttr(e.target.value)} disabled={!tacacsEnabled} />
            </Field>
          </div>
          <div className="mt-4">
            <h4 className="mb-2 text-sm font-medium">Role mapping (role attribute value → MosNIC role)</h4>
            {tacacsRoleMapRows.map((row, i) => (
              <div key={i} className="mb-2 flex items-center gap-2">
                <input className={inputCls} value={row.group} placeholder="Value, e.g. NetAdmins" disabled={!tacacsEnabled}
                  onChange={(e) => setTacacsRoleMapRows(tacacsRoleMapRows.map((r, j) => (j === i ? { ...r, group: e.target.value } : r)))} />
                <select className={inputCls} value={row.role} disabled={!tacacsEnabled}
                  onChange={(e) => setTacacsRoleMapRows(tacacsRoleMapRows.map((r, j) => (j === i ? { ...r, role: e.target.value } : r)))}>
                  {ROLES.map((r) => (<option key={r} value={r}>{ROLE_LABELS[r]}</option>))}
                </select>
                <Button type="button" variant="ghost" disabled={!tacacsEnabled}
                  onClick={() => setTacacsRoleMapRows(tacacsRoleMapRows.filter((_, j) => j !== i))}>Remove</Button>
              </div>
            ))}
            <Button type="button" variant="secondary" disabled={!tacacsEnabled}
              onClick={() => setTacacsRoleMapRows([...tacacsRoleMapRows, { group: '', role: 'junior' }])}>Add mapping</Button>
          </div>
          <div className="mt-4">
            <h4 className="mb-2 text-sm font-medium">priv-lvl mapping (fallback, only when mapped here)</h4>
            {tacacsPrivMapRows.map((row, i) => (
              <div key={i} className="mb-2 flex items-center gap-2">
                <input className={inputCls} value={row.group} placeholder="priv-lvl, e.g. 15" disabled={!tacacsEnabled}
                  onChange={(e) => setTacacsPrivMapRows(tacacsPrivMapRows.map((r, j) => (j === i ? { ...r, group: e.target.value } : r)))} />
                <select className={inputCls} value={row.role} disabled={!tacacsEnabled}
                  onChange={(e) => setTacacsPrivMapRows(tacacsPrivMapRows.map((r, j) => (j === i ? { ...r, role: e.target.value } : r)))}>
                  {ROLES.map((r) => (<option key={r} value={r}>{ROLE_LABELS[r]}</option>))}
                </select>
                <Button type="button" variant="ghost" disabled={!tacacsEnabled}
                  onClick={() => setTacacsPrivMapRows(tacacsPrivMapRows.filter((_, j) => j !== i))}>Remove</Button>
              </div>
            ))}
            <Button type="button" variant="secondary" disabled={!tacacsEnabled}
              onClick={() => setTacacsPrivMapRows([...tacacsPrivMapRows, { group: '', role: 'junior' }])}>Add mapping</Button>
          </div>
          <div className="mt-4">
            <h4 className="mb-2 text-sm font-medium">Test connection</h4>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              Sends a real authentication attempt using the <em>saved</em> TACACS+ settings — save first if you changed them.
            </p>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-36 flex-1">
                <Field dense label="Test username" htmlFor="set-tacacs-test-user">
                  <input id="set-tacacs-test-user" className={inputCls} value={tacacsTestUser} onChange={(e) => setTacacsTestUser(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <div className="min-w-36 flex-1">
                <Field dense label="Test password" htmlFor="set-tacacs-test-pass">
                  <input id="set-tacacs-test-pass" type="password" className={inputCls} value={tacacsTestPass} onChange={(e) => setTacacsTestPass(e.target.value)} autoComplete="off" />
                </Field>
              </div>
              <Button type="button" variant="secondary" disabled={tacacsTestBusy || !tacacsTestUser || !tacacsTestPass} onClick={testTacacs}>
                {tacacsTestBusy ? 'Testing…' : 'Test connection'}
              </Button>
            </div>
            {tacacsTestResult && (
              <p className="mt-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-800" role="status">{tacacsTestResult}</p>
            )}
          </div>
          <h3 className="mb-2 mt-6 border-t border-slate-200 pt-4 text-sm font-semibold dark:border-slate-700">Entra ID SSO</h3>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={entraEnabled} onChange={(e) => setEntraEnabled(e.target.checked)} />
            Enable Microsoft sign-in (Entra ID SSO)
          </label>
          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
            Register MosNIC as a single-tenant Web app in Entra with redirect URI
            {' '}<span className="font-mono">{entraPublicBaseUrl.replace(/\/$/, '')}/auth/entra/callback</span>,
            delegated openid/profile/email, and groupMembershipClaims set to SecurityGroup.
            SSO needs HTTPS — Entra rejects http redirect URIs, so use the :8443 address
            and trust its certificate once in your browser. The client secret is stored
            encrypted; leave the masked value to keep it.
          </p>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="Tenant ID" htmlFor="set-entra-tenant" hint="Directory (tenant) GUID from the app registration.">
              <input id="set-entra-tenant" className={inputCls} value={entraTenantId} onChange={(e) => setEntraTenantId(e.target.value)} autoComplete="off" disabled={!entraEnabled} />
            </Field>
            <Field dense label="Client ID" htmlFor="set-entra-client" hint="Application (client) GUID.">
              <input id="set-entra-client" className={inputCls} value={entraClientId} onChange={(e) => setEntraClientId(e.target.value)} autoComplete="off" disabled={!entraEnabled} />
            </Field>
            <Field dense label="Client secret" htmlFor="set-entra-secret" hint="Leave the masked value to keep the stored secret.">
              <input id="set-entra-secret" type="password" className={inputCls} value={entraClientSecret} onChange={(e) => setEntraClientSecret(e.target.value)} autoComplete="off" disabled={!entraEnabled} />
            </Field>
            <Field dense label="Public base URL" htmlFor="set-entra-base" hint="Must match the redirect URI registered in Entra exactly.">
              <input id="set-entra-base" className={inputCls} value={entraPublicBaseUrl} onChange={(e) => setEntraPublicBaseUrl(e.target.value)} autoComplete="off" disabled={!entraEnabled} />
            </Field>
          </div>
          <div className="mt-4">
            <h4 className="mb-2 text-sm font-medium">Role mapping (Entra group object ID → MosNIC role)</h4>
            {entraRoleMapRows.map((row, i) => (
              <div key={i} className="mb-2 flex items-center gap-2">
                <input className={inputCls} value={row.group} placeholder="Group object ID (GUID)" disabled={!entraEnabled}
                  onChange={(e) => setEntraRoleMapRows(entraRoleMapRows.map((r, j) => (j === i ? { ...r, group: e.target.value } : r)))} />
                <select className={inputCls} value={row.role} disabled={!entraEnabled}
                  onChange={(e) => setEntraRoleMapRows(entraRoleMapRows.map((r, j) => (j === i ? { ...r, role: e.target.value } : r)))}>
                  {ROLES.map((r) => (<option key={r} value={r}>{ROLE_LABELS[r]}</option>))}
                </select>
                <Button type="button" variant="ghost" disabled={!entraEnabled}
                  onClick={() => setEntraRoleMapRows(entraRoleMapRows.filter((_, j) => j !== i))}>Remove</Button>
              </div>
            ))}
            <Button type="button" variant="secondary" disabled={!entraEnabled}
              onClick={() => setEntraRoleMapRows([...entraRoleMapRows, { group: '', role: 'junior' }])}>Add mapping</Button>
          </div>
          <div className="mt-4">
            <Button type="button" variant="secondary" disabled={entraTestBusy} onClick={testEntra}>
              {entraTestBusy ? 'Testing…' : 'Test connection'}
            </Button>
            {entraTestResult && (
              <p className="mt-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-800" role="status">{entraTestResult}</p>
            )}
          </div>
          <h3 className="mb-2 mt-6 border-t border-slate-200 pt-4 text-sm font-semibold dark:border-slate-700">Two-factor authentication</h3>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Roles listed here must have two-factor authentication (TOTP) enabled for
            local-password sign-in. RADIUS, TACACS+ and Microsoft sign-ins skip MosNIC
            TOTP — the external provider owns the second factor.
          </p>
          <Field dense label="Roles that require two-factor authentication" htmlFor="set-totp-roles" hint="Comma-separated role names, e.g. superadmin, senior. Leave empty to require it for nobody.">
            <input id="set-totp-roles" className={inputCls} value={totpRequiredRoles} onChange={(e) => setTotpRequiredRoles(e.target.value)} placeholder="superadmin, senior" />
          </Field>
        </SectionCard>
        <SectionCard title="Email / SMTP" {...sectionProps('email')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Scan and vulnerability alerts are sent from this mailbox. Yahoo is the default — host, port
            and sending address are pre-filled, so the only thing to enter is a Yahoo app password.
            Gmail works the same way with a Google app password.
          </p>
          <Field dense label="Provider" htmlFor="set-smtp-provider" hint="Picking a provider pre-fills host, port and TLS. It never clears a saved app password.">
            <select id="set-smtp-provider" className={inputCls} value={smtpProvider} onChange={(e) => changeSmtpProvider(e.target.value)}>
              <option value="yahoo">Yahoo Mail (default)</option>
              <option value="gmail">Gmail</option>
              <option value="custom">Custom SMTP server</option>
            </select>
          </Field>
          <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="SMTP host" htmlFor="set-smtp-host" hint="Leave empty to disable email sending.">
              <input id="set-smtp-host" className={inputCls} value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.mail.yahoo.com" />
            </Field>
            <Field dense label="Port" htmlFor="set-smtp-port" hint="587 with STARTTLS for Yahoo and Gmail.">
              <input id="set-smtp-port" type="number" min={1} max={65535} className={inputCls} value={smtpPort} onChange={(e) => setSmtpPort(Number(e.target.value))} />
            </Field>
            <Field dense label="Username" htmlFor="set-smtp-user" hint="Usually the full sending address.">
              <input id="set-smtp-user" className={inputCls} value={smtpUser} onChange={(e) => setSmtpUser(e.target.value)} placeholder="you@example.com" autoComplete="off" />
            </Field>
            <Field dense label="App password" htmlFor="set-smtp-password" hint="Leave the masked value to keep the saved password.">
              <input id="set-smtp-password" type="password" className={inputCls} value={smtpPassword} onChange={(e) => setSmtpPassword(e.target.value)} placeholder="Yahoo / Google app password" autoComplete="off" />
            </Field>
          </div>
          <Field dense label="From address" htmlFor="set-smtp-from" hint="The address alerts are sent from.">
            <input id="set-smtp-from" type="email" className={inputCls} value={smtpFrom} onChange={(e) => setSmtpFrom(e.target.value)} placeholder="you@example.com" />
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={smtpUseTls} onChange={(e) => setSmtpUseTls(e.target.checked)} />
            Use STARTTLS (recommended for Yahoo and Gmail)
          </label>
          <p className="mt-3 text-sm text-slate-500 dark:text-slate-400">
            App password, not your main account password: Yahoo — Account Security → App passwords →
            generate one for Mail. Gmail — Google Account → Security → 2-Step Verification → App
            passwords → Mail. MosNIC cannot generate it for you, and never asks for your main password.
          </p>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">Send test email</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              Saves these settings first, then sends a real test email and shows the result — success
              or the actual error from the mail server.
            </p>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-48 flex-1">
                <Field dense label="Test recipient" htmlFor="set-smtp-test-to">
                  <input id="set-smtp-test-to" type="email" className={inputCls} value={emailTestRecipient} onChange={(e) => setEmailTestRecipient(e.target.value)} />
                </Field>
              </div>
              <Button type="button" variant="secondary" disabled={emailTestBusy || !emailTestRecipient.trim()} onClick={testEmail}>
                {emailTestBusy ? 'Sending…' : 'Send test email'}
              </Button>
            </div>
            {emailTestResult && (
              <p className="mt-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm dark:border-slate-700 dark:bg-slate-800" role="status">
                {emailTestResult}
              </p>
            )}
          </div>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">Email notification rows</h3>
            {emailRows.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">
                No email notification rows yet — add one on the{' '}
                <a href="/notifications" className="font-medium text-teal-600 hover:underline">Notifications</a>{' '}
                page (pick channel Email, an event, and recipient addresses).
              </p>
            ) : (
              <ul className="space-y-1 text-sm">
                {emailRows.map((row, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-2">
                    <Badge color={row.enabled ? 'green' : 'slate'}>{row.enabled ? 'Enabled' : 'Disabled'}</Badge>
                    <span className="font-mono text-xs">{row.event_type}</span>
                    <span className="text-slate-500 dark:text-slate-400">{row.recipients || 'no recipient set'}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </SectionCard>
        <SectionCard title="Notifications — system" {...sectionProps('notifications')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            The switch below is the system-wide kill-switch: when it is off, no notification is sent to anyone. Each user&apos;s own
            notification rules and chat ids live in their{' '}
            <a href="/my-settings" className="font-medium text-teal-600 hover:underline">My settings</a> — a superadmin cannot see or change
            another user&apos;s personal notification settings.
          </p>
          <Field dense label="Telegram bot token" htmlFor="set-telegram-token" hint="The shared bot token for every user's Telegram alerts (system-level). Shown as ******** when one is saved; leave it as-is to keep it, or paste a new one to replace it. Each user's own chat id lives in their My settings.">
            <input id="set-telegram-token" type="password" className={inputCls} value={telegramBotToken} onChange={(e) => setTelegramBotToken(e.target.value)} placeholder="123456:ABC-DEF…" autoComplete="off" />
          </Field>
        </SectionCard>
        <SectionCard title="NetBox — system default" {...sectionProps('netbox')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            The shared NetBox connection, used by any user who has not connected their own NetBox in{' '}
            <a href="/my-settings" className="font-medium text-teal-600 hover:underline">My settings</a>. A user with their own connection
            always uses that instead — changing this never affects them.
          </p>
          <Field dense label="NetBox URL" htmlFor="set-netbox-url" hint="Base URL of the shared NetBox, e.g. http://192.168.1.17:8000. Empty = no system default.">
            <input id="set-netbox-url" className={inputCls} value={netboxUrl} onChange={(e) => setNetboxUrl(e.target.value)} placeholder="http://192.168.1.17:8000" />
          </Field>
          <Field dense label="NetBox API token" htmlFor="set-netbox-token" hint="Shown as ******** when one is saved; leave it as-is to keep it, or paste a new one to replace it. The token needs read access to devices and IPAM.">
            <input id="set-netbox-token" type="password" className={inputCls} value={netboxToken} onChange={(e) => setNetboxToken(e.target.value)} placeholder="NetBox API token" autoComplete="off" />
          </Field>
          <label className="mt-4 flex items-start gap-2 text-sm md:col-span-2">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={netboxLookupEnabled} onChange={(e) => setNetboxLookupEnabled(e.target.checked)} />
            <span>
              Enable the IPAM lookup tab under Discovery → NetBox
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                When off, the Lookup tab hides for everyone and the lookup endpoint returns an error. The Devices tab
                is unaffected.
              </span>
            </span>
          </label>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-800 md:col-span-2">
            <h3 className="mb-1 text-sm font-semibold">NetBox write-back (1.35.0)</h3>
            <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
              Write SNMP/CDP/LLDP discoveries back to NetBox. Off by default and review-first:
              dry-run shows the diff, apply needs the approved diff. Sites/tenants are never
              invented from a scan. Nothing is ever deleted.
            </p>
            <label className="mb-3 flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={netboxWb.netbox_writeback_enabled === 'true'} onChange={(e) => setWb('netbox_writeback_enabled', String(e.target.checked))} />
              <span>Enable write-back (apply)<span className="block text-xs text-slate-500 dark:text-slate-400">While off, preflight/dry-run only read NetBox and apply is refused.</span></span>
            </label>
            <div className="grid gap-3 md:grid-cols-2">
              <Field dense label="Mode" htmlFor="set-netbox-wb-mode" hint="Review: assisted bootstrap, apply needs the approved diff. Assisted: auto-apply only if that gate is on. Strict: existing catalogue only.">
                <select id="set-netbox-wb-mode" className={inputCls} value={netboxWb.netbox_writeback_mode} onChange={(e) => setWb('netbox_writeback_mode', e.target.value)}>
                  <option value="review">Review (recommended)</option>
                  <option value="assisted">Assisted</option>
                  <option value="strict">Strict existing-only</option>
                </select>
              </Field>
              <Field dense label="Write URL (optional)" htmlFor="set-netbox-write-url" hint="Empty reuses the system NetBox URL above.">
                <input id="set-netbox-write-url" className={inputCls} value={netboxWb.netbox_write_url} onChange={(e) => setWb('netbox_write_url', e.target.value)} placeholder="http://192.168.1.17:8000" />
              </Field>
              <Field dense label="Write token" htmlFor="set-netbox-write-token" hint="Separate least-privilege token (view/add/change, no delete). Shown as ******** when saved; never returned.">
                <input id="set-netbox-write-token" type="password" className={inputCls} value={netboxWb.netbox_write_token} onChange={(e) => setWb('netbox_write_token', e.target.value)} placeholder="NetBox write token" autoComplete="off" />
              </Field>
              <Field dense label="Tag name" htmlFor="set-netbox-wb-tag-name">
                <input id="set-netbox-wb-tag-name" className={inputCls} value={netboxWb.netbox_writeback_tag_name} onChange={(e) => setWb('netbox_writeback_tag_name', e.target.value)} />
              </Field>
              <Field dense label="Tag slug" htmlFor="set-netbox-wb-tag-slug" hint="Lowercase letters, digits and hyphens. Union-applied; existing tags are kept.">
                <input id="set-netbox-wb-tag-slug" className={inputCls} value={netboxWb.netbox_writeback_tag_slug} onChange={(e) => setWb('netbox_writeback_tag_slug', e.target.value)} />
              </Field>
              <Field dense label="Default site name" htmlFor="set-netbox-wb-site-name">
                <input id="set-netbox-wb-site-name" className={inputCls} value={netboxWb.netbox_writeback_default_site_name} onChange={(e) => setWb('netbox_writeback_default_site_name', e.target.value)} placeholder="Home" />
              </Field>
              <Field dense label="Default site slug" htmlFor="set-netbox-wb-site-slug">
                <input id="set-netbox-wb-site-slug" className={inputCls} value={netboxWb.netbox_writeback_default_site_slug} onChange={(e) => setWb('netbox_writeback_default_site_slug', e.target.value)} placeholder="home" />
              </Field>
              <Field dense label="Default tenant name (optional)" htmlFor="set-netbox-wb-tenant-name" hint="Empty = no tenant. Never invented.">
                <input id="set-netbox-wb-tenant-name" className={inputCls} value={netboxWb.netbox_writeback_default_tenant_name} onChange={(e) => setWb('netbox_writeback_default_tenant_name', e.target.value)} />
              </Field>
              <Field dense label="Default tenant slug" htmlFor="set-netbox-wb-tenant-slug">
                <input id="set-netbox-wb-tenant-slug" className={inputCls} value={netboxWb.netbox_writeback_default_tenant_slug} onChange={(e) => setWb('netbox_writeback_default_tenant_slug', e.target.value)} />
              </Field>
              <Field dense label="Default role name" htmlFor="set-netbox-wb-role-name">
                <input id="set-netbox-wb-role-name" className={inputCls} value={netboxWb.netbox_writeback_default_role_name} onChange={(e) => setWb('netbox_writeback_default_role_name', e.target.value)} />
              </Field>
              <Field dense label="Default role slug" htmlFor="set-netbox-wb-role-slug">
                <input id="set-netbox-wb-role-slug" className={inputCls} value={netboxWb.netbox_writeback_default_role_slug} onChange={(e) => setWb('netbox_writeback_default_role_slug', e.target.value)} />
              </Field>
              <Field dense label="Placeholder manufacturer" htmlFor="set-netbox-wb-mfr">
                <input id="set-netbox-wb-mfr" className={inputCls} value={netboxWb.netbox_writeback_placeholder_manufacturer} onChange={(e) => setWb('netbox_writeback_placeholder_manufacturer', e.target.value)} />
              </Field>
              <Field dense label="Placeholder device type" htmlFor="set-netbox-wb-type">
                <input id="set-netbox-wb-type" className={inputCls} value={netboxWb.netbox_writeback_placeholder_device_type} onChange={(e) => setWb('netbox_writeback_placeholder_device_type', e.target.value)} />
              </Field>
              <Field dense label="Placeholder platform (optional)" htmlFor="set-netbox-wb-platform" hint="Empty = omit platform when unknown.">
                <input id="set-netbox-wb-platform" className={inputCls} value={netboxWb.netbox_writeback_placeholder_platform} onChange={(e) => setWb('netbox_writeback_placeholder_platform', e.target.value)} />
              </Field>
              <Field dense label="Placeholder manufacturer slug" htmlFor="set-netbox-wb-mfr-slug" hint="Empty = derived from the name.">
                <input id="set-netbox-wb-mfr-slug" className={inputCls} value={netboxWb.netbox_writeback_placeholder_manufacturer_slug} onChange={(e) => setWb('netbox_writeback_placeholder_manufacturer_slug', e.target.value)} />
              </Field>
              <Field dense label="Placeholder device type slug" htmlFor="set-netbox-wb-type-slug" hint="Empty = derived from the name.">
                <input id="set-netbox-wb-type-slug" className={inputCls} value={netboxWb.netbox_writeback_placeholder_device_type_slug} onChange={(e) => setWb('netbox_writeback_placeholder_device_type_slug', e.target.value)} />
              </Field>
              <Field dense label="Placeholder platform slug" htmlFor="set-netbox-wb-platform-slug" hint="Empty = derived from the name.">
                <input id="set-netbox-wb-platform-slug" className={inputCls} value={netboxWb.netbox_writeback_placeholder_platform_slug} onChange={(e) => setWb('netbox_writeback_placeholder_platform_slug', e.target.value)} />
              </Field>
            </div>
            <div className="mt-4">
              <h4 className="mb-1 text-sm font-semibold">What to write back</h4>
              <p className="mb-2 text-xs text-slate-500 dark:text-slate-400">
                Pick the discovery/inventory object types to write back. Prerequisites are
                auto-included — for example IP addresses also write their interfaces and
                devices, and cables also write both endpoint interfaces and any
                neighbour-only device.
              </p>
              <NetBoxObjectTypes
                value={netboxWb.netbox_writeback_object_types}
                legacy={{
                  prefix_bootstrap: netboxWb.netbox_writeback_prefix_bootstrap === 'true',
                  neighbour_creation: netboxWb.netbox_writeback_neighbour_creation === 'true',
                  cable_creation: netboxWb.netbox_writeback_cable_creation === 'true',
                }}
                onChange={(value) => {
                  const effective = effectiveObjectTypes(parseObjectTypes(value) ?? [])
                  setNetboxWb((prev) => ({
                    ...prev,
                    netbox_writeback_object_types: value,
                    netbox_writeback_prefix_bootstrap: String(effective.includes('prefixes')),
                    netbox_writeback_neighbour_creation: String(effective.includes('neighbours')),
                    netbox_writeback_cable_creation: String(effective.includes('cables')),
                  }))
                }}
              />
            </div>
            {([
              ['netbox_writeback_use_default_site', 'Use the default site for unmapped devices'],
              ['netbox_writeback_auto_apply', 'Auto-apply gate (assisted mode only)'],
            ] as [string, string][]).map(([key, label]) => (
              <label key={key} className="mt-2 flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={netboxWb[key] === 'true'} onChange={(e) => setWb(key, String(e.target.checked))} />
                <span>{label}</span>
              </label>
            ))}
          </div>
        </SectionCard>
        <SectionCard title="Syslog / SIEM" {...sectionProps('syslog')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Stream MosNIC events to a SIEM as syslog — scans, findings, rogue devices (events channel) and who did what
            in MosNIC (audit channel). Destinations are managed on the{' '}
            <a href="/syslog" className="font-medium text-teal-600 hover:underline">Syslog / SIEM page</a>.
            Syslog sends MosNIC events, not container logs. A SIEM being down never stops scans.
          </p>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={syslogEnabled} onChange={(e) => setSyslogEnabled(e.target.checked)} />
            <span>
              Enable syslog streaming
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Off by default — while off, no destination receives anything, including test events.
              </span>
            </span>
          </label>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="Syslog hostname" htmlFor="set-syslog-hostname" hint="The name your SIEM will see in every message — e.g. mosnic or server-01. Never the Docker container id.">
              <input id="set-syslog-hostname" className={inputCls} value={syslogHostname} onChange={(e) => setSyslogHostname(e.target.value)} placeholder="mosnic" disabled={!syslogEnabled} />
            </Field>
            <Field dense label="IANA PEN (optional)" htmlFor="set-syslog-pen" hint="Digits only. Needed for RFC 5424 structured data — without one the 5424 envelope carries a JSON message instead. MosNIC has no PEN; register one at IANA if you want pure structured data.">
              <input id="set-syslog-pen" className={inputCls} value={syslogPen} onChange={(e) => setSyslogPen(e.target.value)} placeholder="e.g. 32473" disabled={!syslogEnabled} />
            </Field>
            <Field dense label="Queue cap (messages per destination)" htmlFor="set-syslog-max-queued" hint="When a SIEM is down, at most this many messages queue per destination — over the cap new messages are dropped and the drop is written to the audit log.">
              <input id="set-syslog-max-queued" type="number" min={1} className={inputCls} value={syslogMaxQueued} onChange={(e) => setSyslogMaxQueued(Number(e.target.value))} disabled={!syslogEnabled} />
            </Field>
          </div>
        </SectionCard>
        {/* 1.18.0 Syslog ingest (INBOUND): your own devices send logs
            TO MosNIC. Sources are managed on the Syslog ingest page;
            this section holds the kill-switch, what counts as yours,
            retention, caps and alert thresholds. Turning it on with an
            empty owned list seeds /24s from the inventory. */}
        <SectionCard title="Syslog ingest" {...sectionProps('syslog-ingest')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Collect syslog from your own devices (OPNsense, Suricata, Unbound, AegisFW, or anything that speaks
            syslog) into per-minute rollups — raw lines are never kept past a day. Sources are managed on the{' '}
            <a href="/syslog-ingest" className="font-medium text-teal-600 hover:underline">Syslog ingest page</a>.
            Your devices send to port 5514 (UDP or TCP) or 6514 (TLS); the receiver listens on your home network only.
          </p>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={siEnabled} onChange={(e) => setSiEnabled(e.target.checked)} />
            <span>
              Enable syslog ingest
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Off by default — while off, the receiver listens but drops everything and nothing is kept.
              </span>
            </span>
          </label>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="Owned networks" htmlFor="set-si-owned" hint="What counts as yours — one entry per line, e.g. Home: 192.168.1.0/24 or a bare 192.168.1.0/24. An address inside one of these is owned; outside them it is external; an address that matches neither is unknown, never shown as owned or external. Leave empty when turning it on and MosNIC seeds /24s from your inventory.">
              <textarea id="set-si-owned" className={inputCls} rows={4} value={siOwnedNetworks} onChange={(e) => setSiOwnedNetworks(e.target.value)} placeholder={'Home: 192.168.1.0/24\nOffice: 10.0.0.0/24'} disabled={!siEnabled} />
            </Field>
            <Field dense label="Global rate cap (messages/min)" htmlFor="set-si-cap" hint="Enforced per listener — rsyslog ratelimit.interval 60s, burst this value (0 = no cap). There is no per-source cap: rsyslog 8.2302.0 has no per-action rate limiting.">
              <input id="set-si-cap" type="number" min={0} className={inputCls} value={siGlobalRateCap} onChange={(e) => setSiGlobalRateCap(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Raw lines kept (hours)" htmlFor="set-si-raw-hours" hint="Raw log lines are kept at most this long, then dropped. Rollups are the record.">
              <input id="set-si-raw-hours" type="number" min={1} max={168} className={inputCls} value={siRawRetentionHours} onChange={(e) => setSiRawRetentionHours(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Raw lines cap (rows)" htmlFor="set-si-raw-cap" hint="At most this many raw rows in any 24 hours — over the cap the oldest are dropped first.">
              <input id="set-si-raw-cap" type="number" min={0} className={inputCls} value={siRawCapRows} onChange={(e) => setSiRawCapRows(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Minute rollups kept (days)" htmlFor="set-si-min-days" hint="Per-minute rollups are kept this long.">
              <input id="set-si-min-days" type="number" min={1} className={inputCls} value={siMinuteRetentionDays} onChange={(e) => setSiMinuteRetentionDays(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Hourly rollups kept (days)" htmlFor="set-si-hour-days" hint="Hourly rollups are kept this long (a year by default).">
              <input id="set-si-hour-days" type="number" min={1} className={inputCls} value={siHourlyRetentionDays} onChange={(e) => setSiHourlyRetentionDays(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Rate alert threshold (msgs/min)" htmlFor="set-si-rate" hint="A source over this many messages a minute for the window below raises a rate alert.">
              <input id="set-si-rate" type="number" min={0} className={inputCls} value={siRateThreshold} onChange={(e) => setSiRateThreshold(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Rate window (minutes)" htmlFor="set-si-rate-window" hint="How long a source must stay over the rate threshold before the alert fires.">
              <input id="set-si-rate-window" type="number" min={1} className={inputCls} value={siRateWindowMinutes} onChange={(e) => setSiRateWindowMinutes(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Flood threshold (msgs/min)" htmlFor="set-si-flood" hint="A source over this many messages a minute is flooding — it is throttled and an alert is raised.">
              <input id="set-si-flood" type="number" min={0} className={inputCls} value={siFloodThreshold} onChange={(e) => setSiFloodThreshold(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Silence threshold (minutes)" htmlFor="set-si-silent" hint="A source that has sent nothing for this long raises a silent alert.">
              <input id="set-si-silent" type="number" min={0} className={inputCls} value={siSilentMinutes} onChange={(e) => setSiSilentMinutes(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <Field dense label="Alert cooldown (minutes)" htmlFor="set-si-cooldown" hint="At most one notification per alert per this long — a noisy source does not spam you.">
              <input id="set-si-cooldown" type="number" min={0} className={inputCls} value={siAlertCooldownMinutes} onChange={(e) => setSiAlertCooldownMinutes(Number(e.target.value))} disabled={!siEnabled} />
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={siDnsEnabled} onChange={(e) => setSiDnsEnabled(e.target.checked)} disabled={!siEnabled} />
              <span>
                Allow on-demand DNS lookups
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  Nothing is resolved automatically — only when you click Resolve. Turning this off disables even that.
                </span>
              </span>
            </label>
          </div>
          <div className="mt-4">
            <h3 className="text-sm font-semibold">Sources</h3>
            {siSources.length === 0
              ? <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">No sources yet — add one on the <a href="/syslog-ingest" className="font-medium text-teal-600 hover:underline">Syslog ingest page</a>.</p>
              : (
                <ul className="mt-2 space-y-1">
                  {siSources.map((s) => (
                    <li key={s.id} className="flex flex-wrap items-center gap-2 text-sm">
                      <span className="font-medium">{s.name}</span>
                      <Badge color={s.enabled ? 'green' : 'slate'}>{s.enabled ? 'Enabled' : 'Disabled'}</Badge>
                      <Badge color={s.status === 'ok' ? 'green' : s.status === 'never' ? 'slate' : s.status === 'quarantined' ? 'red' : 'amber'}>{s.status}</Badge>
                      <span className="text-slate-500 dark:text-slate-400">{s.kind}</span>
                    </li>
                  ))}
                </ul>
              )}
          </div>
        </SectionCard>
        {/* 1.23.0 Threat intelligence feeds: public lists of known-bad
            addresses and domains, checked nightly against MosNIC's own
            data. A match becomes a finding (source "Known bad
            addresses") and feeds the firewall blocklists below. No
            MISP server is installed — MosNIC only reads the public
            feeds, and nothing about your network is ever sent to a
            feed provider. */}
        <SectionCard title="Threat intelligence feeds" {...sectionProps('threat-intel')} className="lg:col-span-2">
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Public lists of addresses and domains already seen in real attacks. Every night MosNIC downloads the
            enabled feeds and checks them against its own data — findings, scan results and device names. A match
            becomes a finding on that device, and the listed addresses feed the firewall blocklists below. Nothing
            about your network is ever sent to a feed provider — the feeds are downloaded, and the matching happens
            here.
          </p>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={iocEnabled} onChange={(e) => setIocEnabled(e.target.checked)} />
            <span>
              Enable threat intelligence feeds
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                Off by default. Enabling it starts the next nightly update including the threat-feed step — and the
                blocklists below start serving the fetched lists.
              </span>
            </span>
          </label>
          <div className="mt-4">
            <h3 className="mb-2 text-sm font-medium">Feeds</h3>
            <ul className="space-y-3">
              {IOC_FEED_KEYS.map((key) => {
                const feedStatus = iocStatus?.feeds?.find((f) => f.key === key)
                return (
                  <li key={key} className="rounded-lg border border-slate-200 px-3 py-2 dark:border-slate-700">
                    <label className="flex items-start gap-2 text-sm">
                      <input
                        type="checkbox"
                        className="mt-0.5 h-4 w-4 accent-teal-600"
                        checked={iocFeeds[key].enabled}
                        disabled={!iocEnabled}
                        onChange={(e) => setIocFeeds({ ...iocFeeds, [key]: { ...iocFeeds[key], enabled: e.target.checked } })}
                      />
                      <span>
                        <span className="font-medium">{IOC_FEED_LABELS[key]}</span>
                        <span className="block text-xs text-slate-500 dark:text-slate-400">{IOC_FEED_NOTES[key]}</span>
                        <span className="mt-1 flex flex-wrap items-center gap-2 text-xs">
                          {feedStatus ? (
                            <>
                              <Badge color={iocFeedStatusColor(feedStatus.status)}>{iocFeedStatusLabel(feedStatus.status)}</Badge>
                              <span className="text-slate-500 dark:text-slate-400">
                                {feedStatus.fetched_at ? `Last fetched ${formatDateTime(feedStatus.fetched_at)}` : 'Never fetched'}
                                {feedStatus.count != null ? ` · ${feedStatus.count.toLocaleString('en-GB')} known-bad addresses` : ''}
                              </span>
                              {feedStatus.error && <span className="text-red-600 dark:text-red-400">{feedStatus.error}</span>}
                              {feedStatus.note && !feedStatus.error && <span className="text-slate-500 dark:text-slate-400">{feedStatus.note}</span>}
                            </>
                          ) : (
                            <span className="text-slate-500 dark:text-slate-400">Feed status not reported yet — run an update on the Updates page.</span>
                          )}
                        </span>
                      </span>
                    </label>
                  </li>
                )
              })}
            </ul>
            <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
              Known-good lists (public DNS resolvers, your own network ranges, well-known sites) are always on — they
              stop a listed address that is actually harmless from ever becoming a finding.
            </p>
          </div>
          <div className="mt-4 grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
            <Field dense label="Optional abuse.ch key" htmlFor="set-abusech-key" hint="Only fill this in with a key you already have — nothing is signed up for. With a key, the abuse.ch feeds can be added later; without one they stay out. Shown as ******** once saved; leave it as-is to keep it.">
              <input id="set-abusech-key" type="password" className={inputCls} value={abusechAuthKey} onChange={(e) => setAbusechAuthKey(e.target.value)} placeholder="Leave empty unless you already have one" autoComplete="off" disabled={!iocEnabled} />
            </Field>
            <Field dense label="Only use listings from the last (days)" htmlFor="set-ioc-max-age" hint="Listings older than this are ignored — an address listed years ago has usually been reassigned by now, and matching it would be a false positive. Default 730 days (2 years).">
              <input id="set-ioc-max-age" type="number" min={1} className={inputCls} value={iocMaxAgeDays} onChange={(e) => setIocMaxAgeDays(Number(e.target.value))} disabled={!iocEnabled} />
            </Field>
            <Field dense label="Allowlist — addresses judged “not bad”" htmlFor="set-ioc-allowlist" hint="Comma-separated IPs or domains you have judged clean. An allowlisted address never matches again — takes effect at the next nightly update. Existing findings for a newly allowlisted address are archived, never deleted.">
              <textarea id="set-ioc-allowlist" rows={3} className={inputCls} value={iocAllowlist} onChange={(e) => setIocAllowlist(e.target.value)} placeholder="e.g. 203.0.113.45, example.com" disabled={!iocEnabled} />
            </Field>
          </div>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">Firewall blocklists</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              The nightly update rebuilds three lists from the enabled feeds. Your firewall fetches them with a
              token — not with your MosNIC sign-in — so the token below is the only secret the firewall needs.
            </p>
            <p className="mb-3 text-sm">
              {iocBlocklistToken ? (
                <span>
                  <Badge color="green">Token saved</Badge>{' '}
                  <span className="text-slate-500 dark:text-slate-400">A blocklist token is saved. Rotating replaces it — update the firewall addresses below with the new one.</span>
                </span>
              ) : (
                <span className="text-slate-500 dark:text-slate-400">No blocklist token yet — one is made when the feeds are first enabled. Rotate below to make one now.</span>
              )}
            </p>
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="secondary" disabled={rotateBusy} onClick={() => void rotateBlocklistToken()}>
                {rotateBusy ? 'Rotating…' : iocBlocklistToken ? 'Rotate token' : 'Make a token'}
              </Button>
            </div>
            {rotatedToken && (
              <div className="mt-3 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 dark:border-amber-800 dark:bg-amber-950" role="status">
                <p className="text-sm font-medium">New token — shown once, copy it now</p>
                <p className="mt-1 break-all font-mono text-sm">{rotatedToken}</p>
                <Button type="button" variant="secondary" className="mt-2" onClick={() => void copyRotatedToken()}>
                  {tokenCopied ? 'Copied' : 'Copy token'}
                </Button>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                  This token will not be shown again. The addresses below already include it — copy them while it is on screen.
                </p>
              </div>
            )}
            <ul className="mt-3 space-y-2 text-sm">
              <li>
                <span className="font-medium">Blocked addresses (IPs and ranges): </span>
                <span className="break-all font-mono text-xs">{blocklistUrl('blocklist.txt')}</span>
              </li>
              <li>
                <span className="font-medium">Blocked domains: </span>
                <span className="break-all font-mono text-xs">{blocklistUrl('blocklist-domains.txt')}</span>
              </li>
              <li>
                <span className="font-medium">Suricata rules (manual import): </span>
                <span className="break-all font-mono text-xs">{blocklistUrl('suricata.rules')}</span>
              </li>
            </ul>
            <p className="mt-2 text-sm text-slate-500 dark:text-slate-400">
              The addresses above carry the token in the address itself. OPNsense 25.1 and later can use HTTP Basic
              auth instead — the token as the password — entered in the alias&apos;s Authorization field. Older
              releases need the address with the token in it.
            </p>
            <div className="mt-3 text-sm text-slate-600 dark:text-slate-300">
              <p className="font-medium text-slate-700 dark:text-slate-200">Setting it up on OPNsense</p>
              <ol className="mt-1 list-decimal space-y-1 pl-5">
                <li>Firewall &gt; Aliases &gt; add: name <span className="font-mono text-xs">MosNIC_Blocklist</span>, type URL Table (IPs), content the blocked-addresses address above, refresh every hour.</li>
                <li>Firewall &gt; Rules &gt; WAN: block, direction in, source <span className="font-mono text-xs">MosNIC_Blocklist</span>, at the top. Firewall &gt; Rules &gt; LAN: block, destination <span className="font-mono text-xs">MosNIC_Blocklist</span>.</li>
                <li>Services &gt; Unbound DNS &gt; Blocklists: add the blocked-domains address — domains go through Unbound, not through an alias.</li>
                <li>Suricata: the .rules file is a download for manual import into the IDS user-defined rules.</li>
                <li>Check it worked under Firewall &gt; Diagnostics &gt; Aliases — the resolved entry count must match the count at the top of the file.</li>
              </ol>
            </div>
          </div>
          <div className="mt-6 border-t border-slate-200 pt-4 dark:border-slate-700">
            <h3 className="mb-2 text-sm font-medium">CVE watch list</h3>
            <p className="mb-2 text-sm text-slate-500 dark:text-slate-400">
              Shared vendors and products that create alerts. The nightly update checks NVD for new CVEs matching
              these and alerts you — the same alerts as any other new finding. Each user can also choose their own
              vendors and technologies on the CVE watch page to see only related CVEs in their feed; that personal
              selection and their personal page filters (dates, keywords, severity) do not change these shared alerts. CVE watch works while the threat-intelligence feeds above are off —
              it reads NVD, not those feeds. Matching a CVE against the exact version on one of your
              devices is a later step, not this one.
            </p>
            {cveWatchList.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">Nothing watched yet — add a vendor or product below.</p>
            ) : (
              <ul className="mb-2 space-y-1">
                {cveWatchList.map((entry) => (
                  <li key={entry} className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="font-mono text-xs">{entry}</span>
                    <Button type="button" variant="ghost" onClick={() => setCveWatchList(cveWatchList.filter((e) => e !== entry))}>
                      Remove
                    </Button>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-48 flex-1">
                <Field dense label="Vendor or product" htmlFor="set-cve-watch-draft" hint="e.g. “Cisco IOS” or “Apache HTTP Server” — the name as NVD lists it.">
                  <input
                    id="set-cve-watch-draft"
                    className={inputCls}
                    value={cveWatchDraft}
                    onChange={(e) => setCveWatchDraft(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        addCveWatchEntry()
                      }
                    }}
                    placeholder="e.g. Cisco IOS"
                  />
                </Field>
              </div>
              <Button type="button" variant="secondary" disabled={!cveWatchDraft.trim()} onClick={addCveWatchEntry}>
                Add to watch list
              </Button>
            </div>
            <div className="mt-4 max-w-md">
              <Field
                dense
                label="Minimum severity for CVE watch alerts"
                htmlFor="set-cve-watch-min-severity"
                hint="This floor affects alerts only — the CVE watch feed still shows every severity. CVEs below the floor are recorded and shown, just never alerted, and lowering the floor later never sends alerts for CVEs already seen."
              >
                <select
                  id="set-cve-watch-min-severity"
                  className={inputCls}
                  value={cveWatchMinSeverity}
                  onChange={(e) => setCveWatchMinSeverity(e.target.value)}
                >
                  <option value="none">None — alert on every new CVE</option>
                  <option value="low">Low and above</option>
                  <option value="medium">Medium and above</option>
                  <option value="high">High and above</option>
                  <option value="critical">Critical only</option>
                </select>
              </Field>
            </div>
          </div>
        </SectionCard>
        {/* 1.28.0 Updates — patch tracking (the nightly 03:00 advisory
            refresh and the Patch tracking page). No Updates section
            existed before this build; the patch brief §12.2 assumed
            one, so this is the new home for the two patch toggles. */}
        <SectionCard title="Updates" {...sectionProps('updates')}>
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Patch tracking judges the versions MosNIC already holds against NVD advisories, refreshed nightly at 03:00. Turning it off stops the
            refresh, hides Patch tracking from the sidebar, and closes the patch endpoints. The posture-score toggle decides whether a vulnerable
            version moves a device&apos;s security posture score.
          </p>
          <div className="space-y-3">
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={patchTrackingEnabled} onChange={(e) => setPatchTrackingEnabled(e.target.checked)} />
              <span>
                Patch tracking enabled
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  On by default. Off: no advisories are refreshed, the Patch tracking page shows “Patch tracking is off”, and the patch
                  endpoints answer 403.
                </span>
              </span>
            </label>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={patchScoreEnabled} onChange={(e) => setPatchScoreEnabled(e.target.checked)} />
              <span>
                Patch status feeds the posture score
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  On by default. Off: a vulnerable version still shows on the Patch tracking page and the device card, but it does not move the
                  device&apos;s posture score.
                </span>
              </span>
            </label>
          </div>
          <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">
            Advisory health (products covered, advisories cached, last and next refresh) lives on the{' '}
            <a href="/updates" className="font-medium text-teal-600 hover:underline">Updates</a> page.
          </p>
        </SectionCard>
        <SectionCard title="Config drift" {...sectionProps('config-drift')} className="lg:col-span-2">
          <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
            Nightly collection of your network gear&apos;s running config, compared against the approved baseline. Drift never feeds the
            posture score and nothing is ever written back to a device — read-only only. The drift page is under Discovery; approving a
            change as the new baseline happens there, by a manager.
          </p>
          <div className="space-y-3">
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-0.5 h-4 w-4 accent-teal-600" checked={engBool('config_drift_enabled')} onChange={(e) => setEngBool('config_drift_enabled', e.target.checked)} />
              <span>
                Config drift enabled
                <span className="block text-xs text-slate-500 dark:text-slate-400">
                  On by default. Off: no configs are collected, the Config drift page shows “Config drift is off”, and the drift
                  endpoints answer 403.
                </span>
              </span>
            </label>
            {/* 1.30.0 audit (worker flakiness): the nightly time is
                CONFIG_DRIFT_HOUR / CONFIG_DRIFT_MINUTE in .env, read
                by the scheduler at import — the old
                config_drift_hour/minute settings keys are no longer
                read for scheduling (an import-time DB query shared
                one Postgres socket across forked Celery children and
                wedged the worker). The inputs are gone on purpose:
                a field that cannot change the schedule must not sit
                here promising that it does. The keys stay in the
                settings table (API-compatible, inert). */}
            <div className="grid gap-3 sm:grid-cols-3">
              <label className="text-sm">
                <span className="mb-1 block font-medium">Keep configs (days)</span>
                <input type="number" min={1} max={3650} aria-label="Retention days" className={inputCls} value={eng('config_drift_retention_days')} onChange={(e) => setEng('config_drift_retention_days', e.target.value)} />
              </label>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              The nightly run is at 03:30 by default (CONFIG_DRIFT_HOUR / CONFIG_DRIFT_MINUTE in .env — changing
              the time needs a scheduler restart before it takes effect). Old configs are purged after {eng('config_drift_retention_days') || 90} days —
              never a current baseline, and never a config a still-open finding points at.
            </p>
          </div>

          {/* Dedicated config credentials (§5.4 Option A): separate
              from the SSH vault rows. OPNsense reuses the firewall
              engine's firewall_api vault kind instead — no row needed
              here for it. */}
          <h3 className="mb-2 mt-6 text-sm font-semibold">Config credentials</h3>
          {driftLoading ? (
            <Skeleton className="h-24" />
          ) : driftError ? (
            <ErrorBox message={driftError} onRetry={() => void loadDrift()} />
          ) : !canApproveDrift ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">
              Credentials are managed by a manager or superadmin (config.approve). {driftCredentials.length} credential{driftCredentials.length === 1 ? '' : 's'} stored.
            </p>
          ) : (
            <>
              {driftCredentials.length === 0 ? (
                <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                  No config credentials yet. Add one per login the collectors need — one row can cover a whole family, or one box (scope = its IP).
                </p>
              ) : (
                <div className="mb-3 space-y-2">
                  {driftCredentials.map((c) => (
                    <div key={c.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                      <div className="min-w-0 text-sm">
                        <span className="font-semibold">{c.name}</span>
                        <span className="ml-2 text-slate-500 dark:text-slate-400">{c.kind}{c.family ? ` · ${c.family}` : ''}{c.scope ? ` · scope ${c.scope}` : ''}</span>
                        {c.username ? <span className="block text-xs text-slate-500 dark:text-slate-400">Login: {c.username}</span> : null}
                        {c.fingerprint ? <span className="block text-xs text-slate-500 dark:text-slate-400">Secret fingerprint: {c.fingerprint}</span> : null}
                      </div>
                      <div className="flex gap-2">
                        <Button variant="secondary" onClick={() => setDriftCredDraft({ id: c.id, name: c.name, kind: c.kind, family: c.family || '', scope: c.scope || '', username: c.username || '', secret: MASKED_SECRET })}>Edit</Button>
                        <Button variant="danger" onClick={() => setDriftCredDeleteTarget(c)}>Delete</Button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
              {driftCredDraft ? (
                <div className="mb-3 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="Name">
                      <input aria-label="Credential name" className={inputCls} value={driftCredDraft.name} onChange={(e) => setDriftCredDraft({ ...driftCredDraft, name: e.target.value })} placeholder="e.g. cisco-switches" />
                    </Field>
                    <Field label="Kind">
                      <select aria-label="Credential kind" className={inputCls} value={driftCredDraft.kind} onChange={(e) => setDriftCredDraft({ ...driftCredDraft, kind: e.target.value })}>
                        <option value="ssh">SSH login</option>
                        <option value="api_key">API key</option>
                        <option value="api_key_secret">API key + secret</option>
                        <option value="cloud">Cloud account</option>
                      </select>
                    </Field>
                    <Field label="Family (optional — blank = any)">
                      <select aria-label="Credential family" className={inputCls} value={driftCredDraft.family} onChange={(e) => setDriftCredDraft({ ...driftCredDraft, family: e.target.value })}>
                        <option value="">Any family</option>
                        {driftFamilies.map((f) => (
                          <option key={f.key} value={f.key}>{f.label}</option>
                        ))}
                      </select>
                    </Field>
                    <Field label="Scope — one IP, or blank for any box">
                      <input aria-label="Credential scope" className={inputCls} value={driftCredDraft.scope} onChange={(e) => setDriftCredDraft({ ...driftCredDraft, scope: e.target.value })} placeholder="192.168.1.1" />
                    </Field>
                    <Field label="Username">
                      <input aria-label="Credential username" className={inputCls} value={driftCredDraft.username} onChange={(e) => setDriftCredDraft({ ...driftCredDraft, username: e.target.value })} />
                    </Field>
                    <Field label="Secret (blank keeps the stored one when editing)">
                      <input aria-label="Credential secret" type="password" className={inputCls} value={driftCredDraft.secret} onChange={(e) => setDriftCredDraft({ ...driftCredDraft, secret: e.target.value })} placeholder={driftCredDraft.id ? 'Stored — leave blank to keep it' : 'Password / key / token'} />
                    </Field>
                  </div>
                  <div className="mt-3 flex gap-2">
                    <Button disabled={driftCredSaving} onClick={() => void saveDriftCredential()}>{driftCredSaving ? 'Saving…' : 'Save credential'}</Button>
                    <Button variant="secondary" onClick={() => setDriftCredDraft(null)}>Cancel</Button>
                  </div>
                </div>
              ) : (
                <Button variant="secondary" onClick={() => setDriftCredDraft({ name: '', kind: 'ssh', family: '', scope: '', username: '', secret: '' })}>Add credential</Button>
              )}
              <ConfirmDialog
                open={driftCredDeleteTarget !== null}
                title="Delete config credential?"
                message={driftCredDeleteTarget ? `Delete “${driftCredDeleteTarget.name}”? Collectors using it will fail until a replacement is added. This cannot be undone.` : ''}
                confirmLabel="Delete"
                onClose={() => setDriftCredDeleteTarget(null)}
                onConfirm={() => void deleteDriftCredential()}
              />
            </>
          )}

          {/* Per-device collector pick (Q13): the pick IS the path.
              A box with no pick gets NO collector until someone sets
              one here. The suggestion is pre-filled in the dropdown
              — it never collects on its own. */}
          <h3 className="mb-2 mt-6 text-sm font-semibold">Collector per device</h3>
          {driftLoading ? (
            <Skeleton className="h-24" />
          ) : driftError ? (
            <ErrorBox message={driftError} onRetry={() => void loadDrift()} />
          ) : driftAssignments.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">No devices in the inventory yet.</p>
          ) : (
            <div className="max-h-96 space-y-2 overflow-y-auto pr-1">
              {driftAssignments.map((a) => (
                <div key={a.device_id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
                  <div className="min-w-0 text-sm">
                    <span className="font-mono font-medium">{a.ip || a.hostname || a.device_id}</span>
                    {a.hostname && a.ip ? <span className="ml-2 text-slate-500 dark:text-slate-400">{a.hostname}</span> : null}
                    {a.device_type ? <span className="block text-xs text-slate-500 dark:text-slate-400">{a.device_type}{a.mac_vendor ? ` · ${a.mac_vendor}` : ''}</span> : null}
                  </div>
                  <label className="flex items-center gap-2 text-sm">
                    <span className="text-slate-500 dark:text-slate-400">Collector</span>
                    <select
                      aria-label={`Collector for ${a.ip || a.hostname || a.device_id}`}
                      className={inputCls}
                      value={a.collector_family || ''}
                      disabled={!canApproveDrift || driftAssignBusy[a.device_id]}
                      onChange={(e) => void setDriftPick(a.device_id, e.target.value === '' ? null : e.target.value)}
                    >
                      <option value="">No collector — not collected</option>
                      {driftFamilies.map((f) => (
                        <option key={f.key} value={f.key}>
                          {f.label}{f.key === a.suggestion ? ' (suggested)' : ''}{f.collector_registered ? '' : ' — collector not built yet'}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              ))}
            </div>
          )}
          {!canApproveDrift && driftAssignments.length > 0 ? (
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">Collector picks are set by a manager or superadmin (config.approve).</p>
          ) : null}
        </SectionCard>
        {isAdmin && (
          <SectionCard
            title="ARP sources"
            id="arp-sources"
            collapsed={effectiveCollapsed('arp-sources')}
            onToggle={toggleSection}
            onSave={() => void saveArpDraft()}
            saving={arpSaving}
            saveDisabled={!arpDraft}
            feedback={sectionFeedback['arp-sources']}
            hidden={filtering && !matchesSection('arp-sources')}
            className="lg:col-span-2"
          >
            <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
              Routers and firewalls whose ARP tables MosNIC reads so devices gain a MAC (and vendor) without a scan
              ever seeing Layer 2. One source is one device plus one method. Syncs run every 15 minutes by default; a
              source can override that below. The section&apos;s Save button saves the source you are editing; Test and
              Sync now work on sources that are already saved.
            </p>
            {arpLoading ? (
              <Skeleton className="h-40" />
            ) : arpError ? (
              <ErrorBox message={arpError} onRetry={() => void loadArpSources()} />
            ) : (
              <>
                {arpSources.map((s) => {
                  const test = arpTestResults[s.id]
                  const statusColor =
                    s.last_sync_status === 'ok' ? 'green' : s.last_sync_status === 'failed' ? 'red' : 'slate'
                  const statusLabel =
                    s.last_sync_status === 'ok' ? 'OK' : s.last_sync_status === 'failed' ? 'Failed' : 'Never synced'
                  return (
                    <div key={s.id} className="mb-3 rounded-lg border border-slate-200 p-4 dark:border-slate-700">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0">
                          <p className="flex flex-wrap items-center gap-2 text-sm font-semibold">
                            <span>{s.name}</span>
                            <Badge color={s.enabled ? 'green' : 'slate'}>{s.enabled ? 'Enabled' : 'Disabled'}</Badge>
                            <Badge color={statusColor as 'green' | 'red' | 'slate'}>{statusLabel}</Badge>
                            <span className="font-normal text-slate-500 dark:text-slate-400">
                              {ARP_KIND_LABELS[s.kind] ?? s.kind} · {ARP_METHOD_LABELS[s.method] ?? s.method} · {s.host}
                              {s.port ? `:${s.port}` : ''}
                            </span>
                          </p>
                          <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                            {s.last_sync_at ? `Last sync ${formatDateTime(s.last_sync_at)}` : 'Never synced'}
                            {s.last_sync_rows != null ? ` · ${s.last_sync_rows} rows seen` : ''}
                            {s.interval_minutes ? ` · every ${s.interval_minutes} min` : ' · every 15 min (default)'}
                          </p>
                          {s.last_error && (
                            <p className="mt-1 text-sm text-red-600 dark:text-red-400" role="alert">
                              Last error: {s.last_error}
                            </p>
                          )}
                          {s.tls_fingerprint && (
                            <p className="mt-1 break-all font-mono text-xs text-slate-500 dark:text-slate-400">
                              TLS fingerprint: {s.tls_fingerprint}
                            </p>
                          )}
                          {test && (
                            <p
                              className={`mt-1 text-sm ${test.ok ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'}`}
                              role="status"
                            >
                              Test: {test.message}
                              {test.ok ? ` — ${test.rows_would_return} rows would be returned` : ''}
                              {test.endpoint_form ? ` (endpoint: ${test.endpoint_form})` : ''}
                              {test.note ? ` — ${test.note}` : ''}
                            </p>
                          )}
                        </div>
                        <div className="flex flex-wrap gap-2">
                          <Button type="button" variant="secondary" disabled={!!arpTestBusy[s.id]} onClick={() => void testArpSourceById(s)}>
                            {arpTestBusy[s.id] ? 'Testing…' : 'Test'}
                          </Button>
                          <Button type="button" variant="secondary" disabled={!s.enabled || !!arpSyncBusy[s.id]} onClick={() => void syncArpSourceById(s)}>
                            {arpSyncBusy[s.id] ? 'Syncing…' : 'Sync now'}
                          </Button>
                          <Button type="button" variant="secondary" onClick={() => setArpDraft(editArpDraft(s))}>
                            Edit
                          </Button>
                          <Button type="button" variant="danger" onClick={() => setArpDeleteTarget(s)}>
                            Delete
                          </Button>
                        </div>
                      </div>
                    </div>
                  )
                })}
                {arpSources.length === 0 && !arpDraft && (
                  <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                    No ARP sources yet — add the first one below. For OPNsense you need a dedicated API key (a user
                    with only the “Diagnostics: ARP Table” privilege); for a Cisco box, an SNMP read-only community or
                    v3 user, or an SSH user that may run show commands.
                  </p>
                )}
                {arpDraft ? (
                  <div className="rounded-lg border border-teal-600/30 bg-teal-50/50 p-4 dark:bg-teal-900/10">
                    <h3 className="mb-3 text-sm font-semibold">{arpDraft.id ? `Edit ${arpDraft.name}` : 'New ARP source'}</h3>
                    <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
                      <Field dense label="Name" htmlFor="arp-name" hint="e.g. OPNsense firewall, Core switch.">
                        <input id="arp-name" className={inputCls} value={arpDraft.name} onChange={(e) => setArpDraft({ ...arpDraft, name: e.target.value })} placeholder="e.g. OPNsense firewall" autoComplete="off" />
                      </Field>
                      <Field dense label="Device kind" htmlFor="arp-kind" hint="The method list changes with the kind.">
                        <select id="arp-kind" className={inputCls} value={arpDraft.kind} onChange={(e) => onArpKindChange(e.target.value as ArpSourceKind)}>
                          {ARP_KINDS.map((k) => (
                            <option key={k} value={k}>{ARP_KIND_LABELS[k]}</option>
                          ))}
                        </select>
                      </Field>
                      <Field
                        label="Method"
                        htmlFor="arp-method"
                        hint={
                          arpDraft.kind === 'cisco-asa'
                            ? 'Cisco ASA never offers SNMP — its ARP table is not available over SNMP, so SSH is the only method.'
                            : arpDraft.kind === 'cisco-nxos' && arpDraft.method === 'snmp'
                              ? 'SNMP on NX-OS is unverified until tested on a real box — SSH is the proven method here.'
                              : 'How MosNIC reads this device’s ARP table.'
                        }
                      >
                        <select id="arp-method" className={inputCls} value={arpDraft.method} onChange={(e) => onArpMethodChange(e.target.value as ArpSourceMethod)}>
                          {ARP_METHODS_BY_KIND[arpDraft.kind].map((m) => (
                            <option key={m} value={m}>{ARP_METHOD_LABELS[m]}</option>
                          ))}
                        </select>
                      </Field>
                      <Field dense label="Host" htmlFor="arp-host" hint="Management IP or hostname of the device.">
                        <input id="arp-host" className={`${inputCls} font-mono`} value={arpDraft.host} onChange={(e) => setArpDraft({ ...arpDraft, host: e.target.value })} placeholder="e.g. 192.168.1.1" autoComplete="off" />
                      </Field>
                      <Field dense label="Port" htmlFor="arp-port" hint="Pre-filled from the method — API 443, SSH 22, SNMP 161.">
                        <input id="arp-port" type="number" min={1} max={65535} className={inputCls} value={arpDraft.port} onChange={(e) => setArpDraft({ ...arpDraft, port: e.target.value })} />
                      </Field>
                      <Field dense label="Sync interval (minutes, optional)" htmlFor="arp-interval" hint="Overrides the default 15 minutes for this source only. Minimum 5. Blank = default.">
                        <input id="arp-interval" type="number" min={5} className={inputCls} value={arpDraft.interval_minutes} onChange={(e) => setArpDraft({ ...arpDraft, interval_minutes: e.target.value })} placeholder="15" />
                      </Field>
                      <Field dense label="Priority" htmlFor="arp-priority" hint="Order when several sources cover the same device. Lower runs first.">
                        <input id="arp-priority" type="number" min={0} className={inputCls} value={arpDraft.priority} onChange={(e) => setArpDraft({ ...arpDraft, priority: e.target.value })} />
                      </Field>
                      <label className="flex items-center gap-2 self-end text-sm">
                        <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={arpDraft.enabled} onChange={(e) => setArpDraft({ ...arpDraft, enabled: e.target.checked })} />
                        Enabled — syncs run for this source
                      </label>
                    </div>
                    <h4 className="mb-2 mt-5 text-sm font-semibold">Credentials</h4>
                    <p className="mb-3 text-sm text-slate-500 dark:text-slate-400">
                      Stored credentials are shown as {MASKED_SECRET} and are never displayed again — leave the masked
                      value to keep what is stored, or type a new one to replace it. If the app SECRET_KEY is ever
                      rotated, these stored credentials can no longer be decrypted; the recovery is to re-enter them
                      here. The same applies to two-factor secrets.
                    </p>
                    <div className="grid gap-4 sm:grid-cols-2 [&>*]:min-w-0">
                      {arpDraft.method === 'api' && (
                        <>
                          <Field dense label="API key" htmlFor="arp-api-key" hint="OPNsense API key (the username for HTTP Basic auth).">
                            <input id="arp-api-key" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.api_key} onChange={(e) => setArpDraft({ ...arpDraft, api_key: e.target.value })} placeholder="OPNsense API key" />
                          </Field>
                          <Field dense label="API secret" htmlFor="arp-secret" hint="OPNsense API secret — shown once when created, never again.">
                            <input id="arp-secret" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.secret} onChange={(e) => setArpDraft({ ...arpDraft, secret: e.target.value })} placeholder="OPNsense API secret" />
                          </Field>
                        </>
                      )}
                      {arpDraft.method === 'ssh' && (
                        <>
                          <Field dense label="SSH username" htmlFor="arp-username" hint="Read-only user that may run show commands.">
                            <input id="arp-username" className={inputCls} value={arpDraft.username} onChange={(e) => setArpDraft({ ...arpDraft, username: e.target.value })} placeholder="e.g. mosnic" autoComplete="off" />
                          </Field>
                          <Field dense label="SSH password" htmlFor="arp-secret" hint="Leave blank when authenticating with a key instead.">
                            <input id="arp-secret" type="password" autoComplete="new-password" className={inputCls} value={arpDraft.secret} onChange={(e) => setArpDraft({ ...arpDraft, secret: e.target.value })} placeholder="SSH password" />
                          </Field>
                          <Field dense label="SSH private key (optional)" htmlFor="arp-ssh-key" hint="Paste the private key when using key authentication instead of a password.">
                            <textarea id="arp-ssh-key" rows={3} className={`${inputCls} font-mono`} value={arpDraft.ssh_key} onChange={(e) => setArpDraft({ ...arpDraft, ssh_key: e.target.value })} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" autoComplete="off" />
                          </Field>
                        </>
                      )}
                      {arpDraft.method === 'snmp' && (
                        <>
                          <Field dense label="SNMP username / community" htmlFor="arp-username" hint="v2c: the community string goes in the secret field below. v3: the USM username goes here.">
                            <input id="arp-username" className={inputCls} value={arpDraft.username} onChange={(e) => setArpDraft({ ...arpDraft, username: e.target.value })} placeholder="e.g. public, or a v3 username" autoComplete="off" />
                          </Field>
                          <Field dense label="Community string / auth password" htmlFor="arp-secret" hint="v2c community, or the v3 auth password.">
                            <input id="arp-secret" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.secret} onChange={(e) => setArpDraft({ ...arpDraft, secret: e.target.value })} placeholder="Community or auth password" />
                          </Field>
                          <Field dense label="SNMP security level" htmlFor="arp-sec-level" hint="v3 only — ignored for v2c.">
                            <select id="arp-sec-level" className={inputCls} value={arpDraft.security_level} onChange={(e) => setArpDraft({ ...arpDraft, security_level: e.target.value })}>
                              <option value="noAuthNoPriv">noAuthNoPriv</option>
                              <option value="authNoPriv">authNoPriv</option>
                              <option value="authPriv">authPriv</option>
                            </select>
                          </Field>
                          <Field dense label="Auth protocol" htmlFor="arp-auth-proto" hint="v3 only.">
                            <select id="arp-auth-proto" className={inputCls} value={arpDraft.auth_protocol} onChange={(e) => setArpDraft({ ...arpDraft, auth_protocol: e.target.value })}>
                              {['MD5', 'SHA', 'SHA-224', 'SHA-256', 'SHA-384', 'SHA-512'].map((p) => (
                                <option key={p} value={p}>{p}</option>
                              ))}
                            </select>
                          </Field>
                          <Field dense label="Privacy protocol" htmlFor="arp-priv-proto" hint="v3 only (authPriv).">
                            <select id="arp-priv-proto" className={inputCls} value={arpDraft.priv_protocol} onChange={(e) => setArpDraft({ ...arpDraft, priv_protocol: e.target.value })}>
                              {['DES', '3DES', 'AES-128', 'AES-192', 'AES-256'].map((p) => (
                                <option key={p} value={p}>{p}</option>
                              ))}
                            </select>
                          </Field>
                          {arpDraft.security_level === 'authPriv' && (
                            <Field dense label="Privacy password" htmlFor="arp-priv-password" hint="v3 only (authPriv) — the SNMPv3 privacy password.">
                              <input id="arp-priv-password" type="password" autoComplete="new-password" className={`${inputCls} font-mono`} value={arpDraft.priv_password} onChange={(e) => setArpDraft({ ...arpDraft, priv_password: e.target.value })} placeholder="Privacy password" />
                            </Field>
                          )}
                          <Field dense label="SNMP context (optional)" htmlFor="arp-context" hint="v3 context name, when the device uses one.">
                            <input id="arp-context" className={inputCls} value={arpDraft.context} onChange={(e) => setArpDraft({ ...arpDraft, context: e.target.value })} placeholder="Leave blank unless the device needs one" autoComplete="off" />
                          </Field>
                          <Field dense label="SNMP engine ID (optional)" htmlFor="arp-engine-id" hint="v3 engine ID, when the device uses one.">
                            <input id="arp-engine-id" className={`${inputCls} font-mono`} value={arpDraft.engine_id} onChange={(e) => setArpDraft({ ...arpDraft, engine_id: e.target.value })} placeholder="Leave blank unless the device needs one" autoComplete="off" />
                          </Field>
                        </>
                      )}
                      {arpDraft.method === 'api' && (
                        <Field dense label="TLS fingerprint (read-only)" htmlFor="arp-tls" hint="Pinned on the first successful Test — MosNIC refuses to call the API until one is set, and never silently skips verification.">
                          <input id="arp-tls" className={`${inputCls} font-mono`} value={arpDraft.tls_fingerprint} readOnly disabled placeholder="Not set yet — set on first successful Test" />
                        </Field>
                      )}
                    </div>
                    <div className="mt-4 flex flex-wrap gap-2">
                      <Button type="button" disabled={arpSaving} onClick={() => void saveArpDraft()}>
                        {arpSaving ? 'Saving…' : 'Save source'}
                      </Button>
                      <Button type="button" variant="secondary" onClick={() => setArpDraft(null)}>
                        Cancel
                      </Button>
                    </div>
                  </div>
                ) : (
                  <Button type="button" variant="secondary" onClick={() => setArpDraft(newArpDraft())}>
                    Add ARP source
                  </Button>
                )}
                <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
                  Runs and MAC conflicts live on the{' '}
                  <a href="/arp-sync" className="font-medium text-teal-600 hover:underline">ARP sync</a> page. Deleting
                  a source never removes the MACs it already gave devices — they are inventory now, not the
                  source&apos;s property.
                </p>
              </>
            )}
          </SectionCard>
        )}
        {canPurge && (
          <SectionCard title="Data retention — purge" {...sectionProps('purge')} className="lg:col-span-2">
            <p className="mb-4 text-sm text-slate-500 dark:text-slate-400">
              Permanently delete old data, using the same purge rules as the list pages. Purging
              cannot be undone. With no age (and no other filter) a purge deletes
              everything in that category, so it asks you to type PURGE first.
            </p>
            <Field dense label="ARP sync runs to keep, per source" htmlFor="set-arp-runs-keep-last" hint="After each completed ARP sync, only the newest runs are kept for that source — older runs are removed automatically. 0 keeps every run. ARP entries (the devices seen) are never removed by this setting.">
              <input
                id="set-arp-runs-keep-last"
                type="number"
                min={0}
                max={100}
                className={inputCls}
                value={arpRunsKeepLast}
                onChange={(e) => setArpRunsKeepLast(Number(e.target.value))}
              />
            </Field>
            <Field dense label="Older than (days)" htmlFor="set-purge-age" hint="Leave blank to purge everything in the chosen category (typed confirmation required).">
              <input
                id="set-purge-age"
                type="number"
                min={0}
                className={inputCls}
                value={retentionAge}
                onChange={(e) => setRetentionAge(e.target.value)}
                placeholder="e.g. 90"
              />
            </Field>
            <label className="mb-4 flex items-center gap-2 text-sm">
              <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={purgeArchivedOnly} onChange={(e) => setPurgeArchivedOnly(e.target.checked)} />
              Archived only (scans, reports, devices, findings)
            </label>
            <div className="mb-4">
              <label className="mb-1 block text-sm font-medium text-slate-700 dark:text-slate-300" htmlFor="set-purge-severity">
                Findings severity (findings purge only)
              </label>
              <select id="set-purge-severity" className={inputCls} value={purgeSeverity} onChange={(e) => setPurgeSeverity(e.target.value)}>
                <option value="">Any severity</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <div className="flex flex-wrap gap-2">
              {(['scans', 'reports', 'devices', 'findings', 'logs'] as PurgeTarget[]).map((t) => (
                <Button key={t} type="button" variant="danger" onClick={() => setPurgeTarget(t)}>
                  Purge {PURGE_LABELS[t]}
                </Button>
              ))}
            </div>
          </SectionCard>
        )}
        </fieldset>
      </form>
      {/* 1.36.0: the TOTP role policy moved into the unified
          Authentication section; this card keeps only the signed-in
          user's own setup (per-user, outside the form). */}
      {(!filtering || matchesSection('authentication')) && (
      <div className="mt-4">
        <Card id="section-totp-own" className="scroll-mt-20 p-5">
          <div className="mb-4 flex items-start gap-3">
            <button
              type="button"
              onClick={() => toggleSection('totp-own')}
              aria-expanded={!effectiveCollapsed('totp-own')}
              aria-label={effectiveCollapsed('totp-own') ? 'Expand Two-factor authentication — your setup' : 'Collapse Two-factor authentication — your setup'}
              title={effectiveCollapsed('totp-own') ? 'Expand Two-factor authentication — your setup' : 'Collapse Two-factor authentication — your setup'}
              className="flex min-w-0 items-center gap-2 text-left"
            >
              <svg
                className={`h-4 w-4 shrink-0 text-slate-500 transition-transform dark:text-slate-400 ${effectiveCollapsed('totp-own') ? '' : 'rotate-90'}`}
                fill="none"
                viewBox="0 0 24 24"
                stroke="currentColor"
                strokeWidth={2}
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                <path d="M9 6l6 6-6 6" />
              </svg>
              <h2 className="text-base font-semibold">Two-factor authentication — your setup</h2>
            </button>
          </div>
          {!effectiveCollapsed('totp-own') && (
            <div>
              <TotpSection bare />
            </div>
          )}
        </Card>
      </div>
      )}
      <ConfirmDialog
        open={purgeTarget !== null}
        onClose={() => setPurgeTarget(null)}
        onConfirm={runPurge}
        title={`Purge ${purgeTarget ? PURGE_LABELS[purgeTarget] : ''}?`}
        message={purgeDescription()}
        confirmLabel="Purge"
        requireType={purgeNeedsTyping() ? 'PURGE' : undefined}
        requireTypeHint="Purging with no filters deletes everything in this category. Type PURGE to confirm."
      />
      <ConfirmDialog
        open={arpDeleteTarget !== null}
        onClose={() => setArpDeleteTarget(null)}
        onConfirm={() => void deleteArpSourceById()}
        title={`Delete ${arpDeleteTarget?.name ?? 'ARP source'}?`}
        message="Deletes the source and its sync runs. Devices keep the MAC addresses and vendors this source already gave them — they are inventory now, not the source's property."
        confirmLabel="Delete"
      />
    </div>
  )
}

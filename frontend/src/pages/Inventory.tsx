import { Fragment, useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, asArray, buildQuery, deleteInventoryView, getDeviceAggregates, getDeviceGroups, getErrorMessage, getInventoryColumns, listConfigDriftDevices, listInventoryViews, saveBlob, saveInventoryView } from '../api/client'
import { BULK_MAX, bulkDeleteByIds, fetchAllMatching, skippedCount } from '../api/bulk'
import type { AssetClass, ColumnDefinition, Device, DeviceAggregate, DeviceGroup, DeviceHistoryEvent, DevicePort, Finding, FindingsSummary, InventoryColumnKey, InventoryGroupBy, InventoryView, NetworkPosture, SuggestionReview, TagInfo } from '../api/types'
import { DEVICE_TYPES, DRIFT_STATES, DRIFT_STATE_LABELS, PATCH_STATES, PATCH_STATE_LABELS } from '../api/types'
import { Badge, Button, Card, EmptyState, ErrorBox, Field, Modal, Pagination, Skeleton, Spinner, formatDateTime, inputCls, statusColor, useToast } from '../components/ui'
import { ConfirmDialog } from '../components/ConfirmDialog'
import DateRangePicker from '../components/DateRangePicker'
import { LifecycleBar } from '../components/LifecycleBar'
import { FindingsSummaryCards, SeverityBadge, worstSeverity } from '../components/Findings'
import { PermissionNote } from '../components/Access'
import { ScoreBadge } from '../components/Posture'
import { PatchStateBadge } from '../components/PatchStatus'
import { IntelButton } from '../components/IntelLookup'
import { usePermissions } from '../context/AuthContext'
import { PageHeader } from '../components/Layout'
import { HelpGuideLink } from '../components/HelpGuide'

const PAGE_SIZES = [10, 25, 50, 100]
/** Real backend sort keys (GET /devices `sort`): last_seen, first_seen, ip, hostname, os_name, status, mac_vendor. */
const SORT_OPTIONS = [
  { value: 'last_seen', label: 'Last seen' },
  { value: 'first_seen', label: 'First seen' },
  { value: 'ip', label: 'IP address' },
  { value: 'hostname', label: 'Hostname' },
  { value: 'os_name', label: 'Operating system' },
  { value: 'status', label: 'Status' },
  { value: 'mac_vendor', label: 'Vendor' },
]
/** Column chooser (1.17.12): the registry is server-side
 *  (GET /inventory/columns) — the picker renders from it and never
 *  hardcodes its own list. FALLBACK_DEFAULT_COLUMNS is only the
 *  first-paint value before the registry loads; the server's
 *  `default_columns` is authoritative and replaces it on load. */
const FALLBACK_DEFAULT_COLUMNS: InventoryColumnKey[] = ['ip', 'hostname', 'type', 'class', 'os', 'mac_address', 'mac_vendor', 'status', 'open_ports', 'score', 'last_seen', 'tags']
/** Header labels for the first paint before the registry loads —
 *  the server's registry labels are authoritative. */
const FALLBACK_LABELS: Record<InventoryColumnKey, string> = {
  ip: 'IP address', hostname: 'Hostname', first_seen: 'First seen', notes: 'Notes', os: 'OS',
  mac_address: 'MAC address', mac_vendor: 'Vendor', mac_source: 'MAC source', arp_last_seen: 'ARP last seen', arp_interface: 'ARP interface',
  snmp: 'SNMP', wmi: 'WMI', findings: 'Findings', resolved_names: 'Resolved names', subdomains: 'Subdomains',
  score: 'Score', status: 'Status', trusted: 'Trusted', type: 'Type', class: 'Class', tags: 'Tags',
  open_ports: 'Open ports', last_seen: 'Last seen',
}
const COLUMNS_KEY = 'mosnic_inventory_columns'
const DENSITY_KEY = 'mosnic_inventory_density'
/** Parse a /my-settings `inventory_columns` value that may be a JSON
 *  object or a JSON string (the dashboard's parseLayout pattern). */
function parseColumnsSetting(value: unknown): string[] | null {
  try {
    const raw = typeof value === 'string' ? JSON.parse(value) : value
    if (raw && typeof raw === 'object' && Array.isArray((raw as { columns?: unknown }).columns)) {
      return (raw as { columns: unknown[] }).columns.map(String)
    }
    return null
  } catch {
    return null
  }
}
/** Expand the retired `mac` key to its two halves in place (§3.2),
 *  keep only keys the registry offers, dedupe, and make sure `ip`
 *  (always shown) is first. Engine-off columns stay in the list —
 *  they render nothing until the engine comes back (§4.2). */
function importColumns(list: string[], offered: Set<string>): InventoryColumnKey[] {
  const expanded: string[] = []
  for (const key of list) {
    if (key === 'mac') expanded.push('mac_address', 'mac_vendor')
    else expanded.push(key)
  }
  const kept = expanded.filter((k, i) => offered.has(k) && expanded.indexOf(k) === i)
  if (!kept.includes('ip')) kept.unshift('ip')
  return kept as InventoryColumnKey[]
}
/** The one-time localStorage adoption (§3.2): the old local key, if
 *  any, parsed the same way as a server value. */
function loadLegacyLocalColumns(): string[] | null {
  try {
    const raw = localStorage.getItem(COLUMNS_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as unknown
    if (!Array.isArray(parsed)) return null
    return parsed.map(String)
  } catch {
    return null
  }
}
function loadDensity(): 'comfortable' | 'compact' {
  return localStorage.getItem(DENSITY_KEY) === 'compact' ? 'compact' : 'comfortable'
}
/** Group-by options for the grouped view (GET /devices/groups).
 *  "type" is the new device_type column (A6); "trusted" groups
 *  trusted vs unknown devices (rogue-device triage); "class" and
 *  "tag" are the A10 asset-class / tag groupings. */
const GROUP_BY_OPTIONS: { value: '' | InventoryGroupBy; label: string }[] = [
  { value: '', label: 'No grouping — flat list' },
  { value: 'subnet', label: 'Group by subnet (/24)' },
  { value: 'type', label: 'Group by device type' },
  { value: 'class', label: 'Group by asset class' },
  { value: 'tag', label: 'Group by tag' },
  { value: 'vendor', label: 'Group by vendor' },
  { value: 'os', label: 'Group by OS' },
  { value: 'status', label: 'Group by status' },
  { value: 'trusted', label: 'Group by trust (trusted / unknown)' },
  // 1.28.0: group by patch state — the vulnerable set at a glance.
  // 1.30.0: the backend owns the group membership here too
  // (GET /devices/groups group_by=patch is server-side, like drift).
  // The client-side groupKeyOf below only books group-checkbox state.
  { value: 'patch', label: 'Group by patch status' },
  // 1.29.0: group by drift status — same shape as patch (GET
  // /devices/groups group_by=drift is server-side).
  { value: 'drift', label: 'Group by drift status' },
]
/** Second-level grouping options: any key except the primary one. */
const SUBGROUP_OPTIONS: { value: '' | InventoryGroupBy; label: string }[] = [
  { value: '', label: 'No second level' },
  { value: 'subnet', label: 'then by subnet' },
  { value: 'type', label: 'then by device type' },
  { value: 'class', label: 'then by asset class' },
  { value: 'tag', label: 'then by tag' },
  { value: 'vendor', label: 'then by vendor' },
  { value: 'os', label: 'then by OS' },
  { value: 'status', label: 'then by status' },
  { value: 'trusted', label: 'then by trust' },
  { value: 'patch', label: 'then by patch status' },
  { value: 'drift', label: 'then by drift status' },
]

/** Client-side mirror of backend/app/services/inventory_grouping.py
 *  (used only for group-checkbox bookkeeping — the server is the
 *  authority for which rows belong to a group). */
function subnetOf(ip: string): string {
  const parts = ip.split('.')
  return parts.length === 4 && parts.every((p) => /^\d+$/.test(p)) ? `${parts.slice(0, 3).join('.')}.0/24` : 'Unknown'
}
function groupKeyOf(d: Device, groupBy: InventoryGroupBy, patchOf?: (d: Device) => string | null, driftOf?: (d: Device) => string | null): string {
  if (groupBy === 'subnet') return subnetOf(d.ip)
  if (groupBy === 'type') return d.device_type || 'Unclassified'
  if (groupBy === 'class') return d.asset_class || 'Unclassified'
  // A10 tag grouping counts each device once, under its first tag
  // alphabetically (same rule as the backend) — groups still sum to
  // the device total; per-tag totals are on the Tags page.
  if (groupBy === 'tag') return [...(d.tags || [])].sort((a, b) => a.localeCompare(b))[0] || 'Untagged'
  if (groupBy === 'trusted') return d.trusted ? 'Trusted' : 'Unknown device'
  if (groupBy === 'vendor') return d.mac_vendor || 'Unknown'
  if (groupBy === 'os') return d.os_name || 'Unknown'
  // 1.28.0 patch grouping: the device's worst patch state, read off
  // the row itself (GET /devices carries patch_state for patch.view
  // holders since 1.30.0) — "Unknown" when the row carries none
  // (no version data yet is the "unknown" state server-side too).
  if (groupBy === 'patch') {
    const st = patchOf?.(d) ?? d.patch_state ?? null
    return st ? (PATCH_STATE_LABELS as Record<string, string>)[st] ?? st : 'Unknown'
  }
  // 1.29.0 drift grouping: the device's worst open drift severity,
  // or "No drift" when it has no open drift finding (the map is
  // built from GET /config-drift/devices).
  if (groupBy === 'drift') {
    const st = driftOf?.(d) ?? null
    return st ? (DRIFT_STATE_LABELS as Record<string, string>)[st] ?? st : 'No drift'
  }
  return d.status || 'unknown'
}

/** Ports + history for one expanded device row, from real endpoints. */
interface DeviceDetail {
  loading: boolean
  error: string
  ports: DevicePort[]
  history: DeviceHistoryEvent[]
  /** Vulnerability summary for the device (null until loaded / on error).
   *  There is no per-device worst-severity field on GET /devices and no
   *  batched endpoint in the contract, so this is fetched on demand for
   *  the expanded row only — one request per row would hammer the API. */
  findingsSummary: FindingsSummary | null
}

export default function Inventory() {
  const [params, setParams] = useSearchParams()
  const [devices, setDevices] = useState<Device[]>([])
  const [total, setTotal] = useState(0)
  // Filters initialise from the URL so dashboard links such as
  // /inventory?os=Linux or /inventory?status=active land pre-filtered.
  const [search, setSearch] = useState(params.get('search') || '')
  const [status, setStatus] = useState(params.get('status') || '')
  const [osName, setOsName] = useState(params.get('os') || params.get('os_name') || '')
  const [vendor, setVendor] = useState(params.get('vendor') || '')
  const [subnet, setSubnet] = useState(params.get('subnet') || '')
  // A6: device-type filter (exact label; "Unclassified" = no type set).
  const [deviceType, setDeviceType] = useState(params.get('device_type') || '')
  // A10: asset-class + tag filters (class: name or 'Unclassified';
  // tag: exact tag name, case-insensitive server-side).
  const [assetClass, setAssetClass] = useState(params.get('asset_class') || '')
  const [tagFilter, setTagFilter] = useState(params.get('tag') || '')
  // 1.28.0: patch-status filter — server-side param `patch_state`
  // on GET /devices (1.30.0: the backend finally honours it — before
  // that it was silently ignored), from the URL so
  // /inventory?patch_state=vulnerable lands pre-filtered.
  const [patchState, setPatchState] = useState(params.get('patch_state') || '')
  // 1.29.0: drift-status filter — server-side param `drift_state`
  // on GET /devices. From the URL so
  // /inventory?drift_state=critical lands pre-filtered.
  const [driftState, setDriftState] = useState(params.get('drift_state') || '')
  // A10: option lists for the filters / edit modal / bulk classify.
  const [assetClasses, setAssetClasses] = useState<AssetClass[]>([])
  const [allTags, setAllTags] = useState<TagInfo[]>([])
  // A10: class for the row being edited ('' = Unclassified) and the
  // bulk-classify form ('' = leave the class alone).
  const [editClass, setEditClass] = useState('')
  const [bulkClass, setBulkClass] = useState('')
  const [bulkTags, setBulkTags] = useState('')
  // Rogue device alerts (Alembic 0011): untrusted devices are "unknown
  // devices". Initialised from ?trusted=false so dashboard links land
  // pre-filtered.
  const [unknownOnly, setUnknownOnly] = useState(params.get('trusted') === 'false')
  const [sort, setSort] = useState('last_seen')
  // 1.22.0: date filter on first_seen ("First seen") — page state,
  // not URL, like every other filter here.
  const [dateFrom, setDateFrom] = useState<string | undefined>(undefined)
  const [dateTo, setDateTo] = useState<string | undefined>(undefined)
  const [page, setPage] = useState(1)
  // A6 display preferences: page size (server-side, 10/25/50/100),
  // density and visible columns (persisted locally; a saved view
  // restores them too).
  const [pageSize, setPageSize] = useState(25)
  const [density, setDensity] = useState<'comfortable' | 'compact'>(() => loadDensity())
  // 1.17.12: visible columns are server-side (per-user
  // `inventory_columns` in /my-settings). The state starts at the
  // default and is replaced by the server value on load; the
  // registry (columnDefs) is the source of truth for the picker.
  const [visibleColumns, setVisibleColumns] = useState<InventoryColumnKey[]>(FALLBACK_DEFAULT_COLUMNS)
  const [columnDefs, setColumnDefs] = useState<ColumnDefinition[]>([])
  const [defaultColumns, setDefaultColumns] = useState<InventoryColumnKey[]>(FALLBACK_DEFAULT_COLUMNS)
  const [columnsReady, setColumnsReady] = useState(false)
  const [columnsDirty, setColumnsDirty] = useState(false)
  const columnsTimer = useRef<number | null>(null)
  // Batched aggregates for the Findings / Resolved names / Subdomains
  // columns (one GET /devices/aggregates call per page; a failure
  // leaves those cells "—" and never blocks the list).
  const [aggregates, setAggregates] = useState<Record<string, DeviceAggregate>>({})
  const [showColumns, setShowColumns] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  // WS-B posture scores, keyed by device id (one GET /posture call;
  // a failure here leaves the column showing "—", never blocks the list).
  const [scores, setScores] = useState<Record<string, { score: number; band: 'good' | 'fair' | 'poor' | 'critical' }>>({})
  // 1.23.0: devices with a known-bad-address finding (source
  // misp-ioc), keyed by device id and by host IP — a finding whose
  // device link is missing still matches on the host IP. One call,
  // independent of the list, so a failure never blocks inventory;
  // known-bad matches are rare, so the full list fits in one fetch.
  const [iocDevices, setIocDevices] = useState<{ ids: Set<string>; hosts: Set<string> }>({ ids: new Set(), hosts: new Set() })
  const [editing, setEditing] = useState<Device | null>(null)
  const [notes, setNotes] = useState('')
  const [tags, setTags] = useState('')
  // A6: device type for the row being edited ('' = Unclassified).
  const [editType, setEditType] = useState('')
  // Expanded row (ports + services + history without leaving the page).
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [details, setDetails] = useState<Record<string, DeviceDetail>>({})
  // Bulk selection + per-device rescan state. Selection is NOT
  // page-scoped any more: it survives page changes (needed for
  // select-all-in-group across pages) and is cleared only when the
  // filters / group / tab change. selectedIps maps id -> ip so a bulk
  // rescan can target devices that are not on the current page.
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  const [selectedIps, setSelectedIps] = useState<Record<string, string>>({})
  // "Select all N matching" (Round 2, workstream A1): true when the
  // selection is every device matching the current filters, fetched
  // across pages. Cleared by any filter/tab/group change or by
  // unchecking a row (the selection is then just an explicit id set).
  const [allMatchingSelected, setAllMatchingSelected] = useState(false)
  const [rescanning, setRescanning] = useState<Set<string>>(new Set())
  const [bulkBusy, setBulkBusy] = useState(false)
  // 1.10.5: review list for the auto-classifier's suggestions.
  // Checked defaults to the agreeing rows only; a disagreeing row
  // can never be checked (its checkbox is disabled) — a class is
  // only applied where device type and suggestion agree.
  const [suggestions, setSuggestions] = useState<SuggestionReview[]>([])
  const [showSuggestions, setShowSuggestions] = useState(false)
  const [checkedSuggestions, setCheckedSuggestions] = useState<Set<string>>(new Set())
  const [suggestionsBusy, setSuggestionsBusy] = useState(false)
  const { push } = useToast()
  const navigate = useNavigate()
  const { hasPermission, roleName } = usePermissions()
  const canEdit = hasPermission('inventory.edit')
  const canCustomise = hasPermission('inventory.customise')
  const canRescan = hasPermission('inventory.rescan')
  const canArchive = hasPermission('inventory.archive')
  const canDelete = hasPermission('inventory.delete')
  const canPurge = hasPermission('purge.run')
  // 1.28.0: the row's own patch state — GET /devices carries
  // patch_state on every row for patch.view holders (1.30.0), so
  // there is no client-side join any more. The old patchMap
  // (GET /patch/devices, capped at 1000 rows) is retired: beyond
  // 1000 devices it mis-grouped and mis-chipped. A row without a
  // state (no patch.view) shows no chip, never a wrong one.
  const canSeePatch = hasPermission('patch.view')
  function patchStateOf(d: Device): string | null {
    return canSeePatch ? (d.patch_state ?? null) : null
  }
  // 1.29.0: device_id → worst open drift severity, joined from
  // GET /config-drift/devices. Only fetched for config_drift.view
  // holders; a failure leaves the map empty (no chips, never wrong
  // chips). A device with no open drift finding maps to 'none'; a
  // device absent from the map (over the 1000-row fetch) maps to
  // null ("No drift" is only shown for devices the map actually
  // covers — see driftStateOf).
  const canSeeDrift = hasPermission('config_drift.view')
  const [driftMap, setDriftMap] = useState<Record<string, string>>({})
  function driftStateOf(d: Device): string | null {
    return driftMap[String(d.id)] ?? null
  }
  useEffect(() => {
    if (!canSeeDrift) return
    let alive = true
    listConfigDriftDevices({ limit: 1000 })
      .then(({ items }) => {
        if (!alive) return
        const m: Record<string, string> = {}
        const rank = ['critical', 'high', 'medium', 'low', 'info']
        for (const p of items) {
          const counts = p.open_counts || {}
          m[String(p.device_id)] = rank.find((s) => (counts[s] ?? 0) > 0) ?? 'none'
        }
        setDriftMap(m)
      })
      .catch(() => { if (alive) setDriftMap({}) })
    return () => { alive = false }
  }, [canSeeDrift])
  // Bulk delete is superadmin-only (Round 2, workstream A1) — a manager
  // holds inventory.delete for per-row deletes but may not bulk-delete.
  const isSuperadmin = roleName === 'superadmin'
  // Row selection and the bulk bar only make sense when the user can
  // archive, delete or rescan.
  const canManage = canArchive || canDelete
  const canSelect = canManage || canRescan
  // Active / Archived tab. `archived=true` lists archived rows only;
  // the default (no param) lists active rows only.
  const [tab, setTab] = useState<'active' | 'archived'>('active')
  const [counts, setCounts] = useState<{ active: number | null; archived: number | null }>({ active: null, archived: null })
  const [deleting, setDeleting] = useState<Device | null>(null)
  const [bulkDeleting, setBulkDeleting] = useState(false)
  const [lifecycleBusy, setLifecycleBusy] = useState(false)
  // Purge (admin only): age in days by last seen; purging with no
  // filters deletes every device and needs a typed PURGE confirmation.
  const [purgeAge, setPurgeAge] = useState('')
  const [purgeArchivedOnly, setPurgeArchivedOnly] = useState(false)
  const [purgeOpen, setPurgeOpen] = useState(false)
  // --- Grouped view (server-side groups + per-group filter) ---
  const [groupBy, setGroupBy] = useState<'' | InventoryGroupBy>('')
  // A6 second level: group by X, then by Y (subgroup rows under each
  // expanded group, with their own counts + View).
  const [subgroupBy, setSubgroupBy] = useState<'' | InventoryGroupBy>('')
  const [selectedGroup, setSelectedGroup] = useState<string | null>(null)
  const [selectedSubgroup, setSelectedSubgroup] = useState<string | null>(null)
  const [groups, setGroups] = useState<DeviceGroup[]>([])
  const [groupsTotal, setGroupsTotal] = useState(0)
  const [groupsError, setGroupsError] = useState('')
  const [expandedGroups, setExpandedGroups] = useState<Set<string>>(new Set())
  const [groupPreview, setGroupPreview] = useState<Record<string, Device[]>>({})
  const [groupSelectBusy, setGroupSelectBusy] = useState<string | null>(null)
  // Groups whose every device is selected (set by select-all-in-group;
  // cleared for a group when one of its rows is unchecked).
  const [fullySelectedGroups, setFullySelectedGroups] = useState<Set<string>>(new Set())
  // --- Saved views (A6, per-user, GET/POST/DELETE /inventory/views) ---
  const [savedViews, setSavedViews] = useState<InventoryView[]>([])
  const [viewName, setViewName] = useState('')
  const [activeView, setActiveView] = useState<string | null>(null)
  // --- Quick jump (A6): jump to a device by IP/hostname, or to a
  // group/subnet from the group list. ---
  const [jumpText, setJumpText] = useState('')
  const [jumpError, setJumpError] = useState('')

  // 1.10.6: the list query's filter params, shared by the list load
  // and the CSV export — the export sends exactly the filters the
  // list shows, so the file and the page can never disagree. The
  // export adds no skip/limit: GET /devices/export returns every
  // matching row, not just the visible page.
  const filterParams = useCallback(
    () => ({
      search: search || undefined,
      // Backend status values are 'active' / 'inactive' (never 'up'/'down').
      status: status || undefined,
      os_name: osName || undefined,
      vendor: vendor || undefined,
      subnet: subnet || undefined,
      device_type: deviceType || undefined,
      asset_class: assetClass || undefined,
      tag: tagFilter || undefined,
      // 1.28.0: patch-status filter (server-side `patch_state`).
      patch_state: patchState || undefined,
      // 1.29.0: drift-status filter (server-side `drift_state`).
      drift_state: driftState || undefined,
      // Rogue alerts: trusted=false lists unknown devices only.
      trusted: unknownOnly ? false : undefined,
      // 1.22.0: first seen in this range.
      from: dateFrom || undefined,
      to: dateTo || undefined,
      sort,
      archived: tab === 'archived' ? true : undefined,
      // Server-side group filter: when a group is open, the list
      // shows only that group's rows (paged, same as ungrouped).
      group_by: selectedGroup && groupBy ? groupBy : undefined,
      group: selectedGroup && groupBy ? selectedGroup : undefined,
      // A6 second level: a subgroup view shows only its rows.
      subgroup_by: selectedSubgroup && subgroupBy ? subgroupBy : undefined,
      subgroup: selectedSubgroup && subgroupBy ? selectedSubgroup : undefined,
    }),
    [search, status, osName, vendor, subnet, deviceType, assetClass, tagFilter, patchState, driftState, unknownOnly, sort, tab, groupBy, selectedGroup, subgroupBy, selectedSubgroup, dateFrom, dateTo],
  )

  const [exportBusy, setExportBusy] = useState(false)
  async function exportCsv() {
    setExportBusy(true)
    try {
      // 1.17.12 (§8): the export carries the visible columns, in
      // order — the file is the same table the page shows.
      const { blob, filename } = await api.download(`/devices/export${buildQuery({ ...filterParams(), columns: visibleColumns.join(',') })}`)
      saveBlob(blob, filename)
      push('success', `Exported ${total} device${total === 1 ? '' : 's'} to ${filename}`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setExportBusy(false)
    }
  }

  const load = useCallback(() => {
    setLoading(true)
    // Server-side pagination: the backend returns X-Total-Count, so
    // the Pagination footer shows the exact total (thousands of rows
    // stay practical — only one page of 25 is ever fetched).
    api
      .getPage<Device>(
        `/devices${buildQuery({
          ...filterParams(),
          skip: (page - 1) * pageSize,
          limit: pageSize,
        })}`,
      )
      .then(({ items, total: t }) => {
        setDevices(items)
        // Fallback when the backend omits X-Total-Count (older build):
        // the count is then exact only up to the current page.
        setTotal(t ?? (page - 1) * pageSize + items.length + (items.length === pageSize ? 1 : 0))
      })
      .catch((e) => setError(getErrorMessage(e)))
      .finally(() => setLoading(false))
    // Tab counts (X-Total-Count via a 1-row fetch; null when the backend
    // does not send the header — the tabs then show without counts).
    for (const archived of [false, true]) {
      api
        .getPage<Device>(
          `/devices${buildQuery({
            search: search || undefined,
            status: status || undefined,
            os_name: osName || undefined,
            vendor: vendor || undefined,
            subnet: subnet || undefined,
            archived: archived ? true : undefined,
            limit: 1,
          })}`,
        )
        .then(({ total: t }) => setCounts((prev) => ({ ...prev, [archived ? 'archived' : 'active']: t })))
        .catch(() => undefined)
    }
    // Group counts under the same filters (only when grouping is on).
    if (groupBy) {
      getDeviceGroups(groupBy, {
        search: search || undefined,
        status: status || undefined,
        os_name: osName || undefined,
        vendor: vendor || undefined,
        subnet: subnet || undefined,
        device_type: deviceType || undefined,
        asset_class: assetClass || undefined,
        tag: tagFilter || undefined,
        patch_state: patchState || undefined,
        drift_state: driftState || undefined,
        trusted: unknownOnly ? false : undefined,
        archived: tab === 'archived' ? true : undefined,
        subgroup_by: subgroupBy || undefined,
      })
        .then((g) => {
          setGroups(g.groups)
          setGroupsTotal(g.total)
          setGroupsError('')
        })
        .catch((e) => {
          setGroups([])
          setGroupsTotal(0)
          setGroupsError(getErrorMessage(e))
        })
    } else {
      setGroups([])
      setGroupsTotal(0)
      setGroupsError('')
    }
  }, [filterParams, search, status, osName, vendor, subnet, deviceType, assetClass, tagFilter, patchState, driftState, page, pageSize, sort, tab, unknownOnly, groupBy, subgroupBy, selectedGroup, selectedSubgroup])

  // A10: asset classes + tags for the filters / edit modal / bulk
  // classify (one call each; a failure leaves the selects empty,
  // never blocks the list).
  useEffect(() => {
    api.getAssetClasses().then(setAssetClasses).catch(() => undefined)
    api.getTags().then(setAllTags).catch(() => undefined)
    loadSuggestions()
  }, [])

  // Saved views: loaded once (per-user list from the API).
  useEffect(() => {
    listInventoryViews().then(setSavedViews).catch(() => undefined)
  }, [])

  // 1.17.12 (§3): load the column registry + the user's saved
  // choice on mount. Server row wins; otherwise a stale local value
  // is imported once into the server row and the local key is
  // deleted; otherwise the registry default applies. The table never
  // waits on the preference call — it paints with the default first.
  useEffect(() => {
    let cancelled = false
    Promise.all([
      getInventoryColumns().catch(() => null),
      api.get<Record<string, unknown>>('/my-settings').catch(() => null),
    ]).then(([colsRes, settings]) => {
      if (cancelled) return
      const defs = colsRes?.columns || []
      const serverDefault = (colsRes?.default_columns?.length
        ? colsRes.default_columns
        : FALLBACK_DEFAULT_COLUMNS) as InventoryColumnKey[]
      setColumnDefs(defs)
      setDefaultColumns(serverDefault)
      const offered = new Set(defs.map((d) => d.key))
      const stored = parseColumnsSetting(settings?.inventory_columns)
      let next: InventoryColumnKey[] | null = null
      if (stored) {
        next = importColumns(stored, offered)
        try { localStorage.removeItem(COLUMNS_KEY) } catch { /* private mode */ }
      } else {
        const local = loadLegacyLocalColumns()
        if (local && local.length) {
          next = importColumns(local, offered)
          // Import once (§3.2): persist the imported choice so it
          // follows the user between devices, then drop the key.
          if (canCustomise) {
            api.put('/my-settings', { inventory_columns: { columns: next } }).catch(() => undefined)
          }
          try { localStorage.removeItem(COLUMNS_KEY) } catch { /* private mode */ }
        }
      }
      if (!next || next.length === 0) next = serverDefault
      setVisibleColumns(next)
      setColumnsReady(true)
    })
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // 1.17.12 (§3.1): picker changes save to the server, debounced
  // like the dashboard range picker. No separate Save button — the
  // choice applies immediately. Views set columnsDirty=false (a view
  // overrides for this session only, §3.3), so applying one never
  // overwrites the base choice.
  useEffect(() => {
    if (!columnsReady || !columnsDirty || !canCustomise) return
    if (columnsTimer.current !== null) window.clearTimeout(columnsTimer.current)
    columnsTimer.current = window.setTimeout(() => {
      columnsTimer.current = null
      api.put('/my-settings', { inventory_columns: { columns: visibleColumns } })
        .then(() => setColumnsDirty(false))
        .catch((e) => push('error', getErrorMessage(e)))
    }, 500)
    return () => {
      if (columnsTimer.current !== null) window.clearTimeout(columnsTimer.current)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [visibleColumns, columnsDirty, columnsReady, canCustomise])

  // Persist density locally (unchanged by this build — density is
  // still a local preference, not a server one).
  useEffect(() => {
    try { localStorage.setItem(DENSITY_KEY, density) } catch { /* private mode */ }
  }, [density])

  // 1.17.12 (§6.2): batched aggregates for the Findings / Resolved
  // names / Subdomains columns — one call per page, only when at
  // least one aggregate column is visible. A failure leaves those
  // cells "—" and never blocks the list.
  useEffect(() => {
    const needAgg = visibleColumns.some((c) => c === 'findings' || c === 'resolved_names' || c === 'subdomains')
    if (!needAgg || devices.length === 0) return
    let cancelled = false
    getDeviceAggregates(devices.map((d) => d.id))
      .then((rows) => {
        if (cancelled) return
        const map: Record<string, DeviceAggregate> = {}
        for (const r of asArray<DeviceAggregate>(rows)) map[String(r.device_id)] = r
        setAggregates(map)
      })
      .catch(() => { if (!cancelled) setAggregates({}) })
    return () => { cancelled = true }
  }, [devices, visibleColumns])

  useEffect(() => {
    const t = setTimeout(load, 300)
    return () => clearTimeout(t)
  }, [load])

  // WS-B: posture scores for the Score column (one call, independent of
  // the device list so a failure never blocks inventory).
  useEffect(() => {
    api
      .get<NetworkPosture>('/posture')
      .then((p) => {
        const map: Record<string, { score: number; band: 'good' | 'fair' | 'poor' | 'critical' }> = {}
        for (const d of p.devices || []) map[d.device_id] = { score: d.score, band: d.band }
        setScores(map)
      })
      .catch(() => undefined)
  }, [])

  // 1.23.0: which devices have a known-bad-address finding (one
  // fetch of every misp-ioc finding; a failure leaves every row
  // unmarked rather than blocking the list).
  useEffect(() => {
    let cancelled = false
    fetchAllMatching<Finding>('/findings', { source: 'misp-ioc' })
      .then(({ items }) => {
        if (cancelled) return
        const ids = new Set<string>()
        const hosts = new Set<string>()
        for (const f of items) {
          if (f.device_id !== undefined && f.device_id !== null) ids.add(String(f.device_id))
          if (f.host) hosts.add(f.host)
        }
        setIocDevices({ ids, hosts })
      })
      .catch(() => {
        if (!cancelled) setIocDevices({ ids: new Set(), hosts: new Set() })
      })
    return () => {
      cancelled = true
    }
  }, [])

  // Keep the URL in step with the filters (shareable / refreshable
  // filtered view), mirroring Vulnerabilities. Group-by is session
  // state only (not in the URL) — the group counts are re-fetched on
  // every filter change anyway.
  useEffect(() => {
    const next = new URLSearchParams()
    if (search.trim()) next.set('search', search.trim())
    if (status) next.set('status', status)
    if (osName.trim()) next.set('os', osName.trim())
    if (vendor.trim()) next.set('vendor', vendor.trim())
    if (subnet.trim()) next.set('subnet', subnet.trim())
    if (deviceType) next.set('device_type', deviceType)
    if (assetClass) next.set('asset_class', assetClass)
    if (tagFilter) next.set('tag', tagFilter)
    if (patchState) next.set('patch_state', patchState)
    if (driftState) next.set('drift_state', driftState)
    if (unknownOnly) next.set('trusted', 'false')
    if (next.toString() !== params.toString()) setParams(next, { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, status, osName, vendor, subnet, deviceType, assetClass, tagFilter, patchState, driftState, unknownOnly])

  // A new filter / group / tab invalidates the selection (the rows it
  // referred to may no longer match). Page changes do NOT clear it —
  // group select-all spans pages.
  useEffect(() => {
    setSelectedIds(new Set())
    setSelectedIps({})
    setFullySelectedGroups(new Set())
    setAllMatchingSelected(false)
    setExpandedId(null)
  }, [search, status, osName, vendor, subnet, deviceType, assetClass, tagFilter, patchState, driftState, sort, tab, unknownOnly, groupBy, subgroupBy, selectedGroup, selectedSubgroup])

  function openEdit(d: Device) {
    setEditing(d)
    setNotes(d.notes || '')
    setTags((d.tags || []).join(', '))
    setEditType(d.device_type || '')
    setEditClass(d.asset_class || '')
  }

  async function saveEdit() {
    if (!editing) return
    try {
      await api.patch(`/devices/${editing.id}`, {
        notes,
        tags: tags.split(',').map((t) => t.trim()).filter(Boolean),
        device_type: editType,
        // A10: a chosen class is set (source 'manual'); picking
        // "Unclassified" on a classified device clears it.
        ...(editClass
          ? { asset_class: editClass }
          : editing.asset_class
            ? { clear_asset_class: true }
            : {}),
      })
      push('success', 'Device updated')
      setEditing(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  /** A10: accept the auto-classifier's suggestion as this device's
   *  class (source 'manual' — later scans never override it). */
  async function acceptSuggestion() {
    if (!editing || !editing.suggested_asset_class) return
    try {
      await api.patch(`/devices/${editing.id}`, { asset_class: editing.suggested_asset_class })
      push('success', `Class set to ${editing.suggested_asset_class}`)
      setEditing(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  /** A10: bulk-classify the selected devices (class and/or tags).
   *  Class '' means "leave the class alone"; tags are added to the
   *  devices' existing tags. Uses the same selection state as the
   *  other bulk actions. */
  async function classifySelected() {
    if (selectedIds.size === 0) return
    const addTags = bulkTags.split(',').map((t) => t.trim()).filter(Boolean)
    if (!bulkClass && addTags.length === 0) {
      push('error', 'Pick a class or type tags to add first')
      return
    }
    setBulkBusy(true)
    try {
      const res = await api.bulkClassifyDevices({
        ids: [...selectedIds],
        ...(bulkClass ? { asset_class: bulkClass } : {}),
        ...(addTags.length ? { add_tags: addTags } : {}),
      })
      push('success', `Classified ${res.classified} device${res.classified === 1 ? '' : 's'}${res.skipped.length ? ` (${res.skipped.length} skipped)` : ''}`)
      setSelectedIds(new Set())
      setSelectedIps({})
      setBulkClass('')
      setBulkTags('')
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  /** 1.10.5: load the suggestions review list (unclassified devices
   *  with a suggested class). Checked defaults to the agreeing rows
   *  only. A failure (older backend / no permission) leaves the
   *  panel hidden, never blocks the list. */
  async function loadSuggestions() {
    try {
      const rows = await api.getSuggestionReview()
      setSuggestions(rows)
      setCheckedSuggestions(new Set(rows.filter((r) => r.agrees).map((r) => r.device_id)))
    } catch {
      setSuggestions([])
    }
  }

  /** 1.10.5: apply the checked suggestions through the existing
   *  bulk-classify endpoint (one call per suggested class — the
   *  endpoint takes a single class). Only agreeing rows can be
   *  checked, so a disagreeing suggestion is never applied here. */
  async function applyCheckedSuggestions() {
    const chosen = suggestions.filter((r) => checkedSuggestions.has(r.device_id) && r.agrees)
    if (chosen.length === 0) {
      push('error', 'Nothing to apply — only agreeing suggestions can be applied')
      return
    }
    setSuggestionsBusy(true)
    try {
      const byClass = new Map<string, string[]>()
      for (const r of chosen) {
        const cls = r.suggested_asset_class || ''
        byClass.set(cls, [...(byClass.get(cls) || []), r.device_id])
      }
      let done = 0
      for (const [cls, ids] of byClass) {
        const res = await api.bulkClassifyDevices({ ids, asset_class: cls })
        done += res.classified
      }
      push('success', `Applied ${done} suggested class${done === 1 ? '' : 'es'}`)
      loadSuggestions()
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setSuggestionsBusy(false)
    }
  }

  /** Load ports + history for the expanded row (cached per device). */
  function loadDetail(d: Device) {
    const id = String(d.id)
    setDetails((prev) => ({ ...prev, [id]: { loading: true, error: '', ports: [], history: [], findingsSummary: null } }))
    Promise.all([
      api.get(`/devices/${id}/ports`).catch(() => [] as DevicePort[]),
      api.get(`/devices/${id}/history?limit=5`).catch(() => [] as DeviceHistoryEvent[]),
      api.get<FindingsSummary>(`/findings/summary?device_id=${id}`).catch(() => null),
    ])
      .then(([p, h, s]) =>
        setDetails((prev) => ({
          ...prev,
          [id]: { loading: false, error: '', ports: asArray<DevicePort>(p), history: asArray<DeviceHistoryEvent>(h), findingsSummary: s },
        })),
      )
      .catch((e) =>
        setDetails((prev) => ({
          ...prev,
          [id]: { loading: false, error: getErrorMessage(e), ports: [], history: [], findingsSummary: null },
        })),
      )
  }

  function toggleExpand(d: Device) {
    const id = String(d.id)
    if (expandedId === id) {
      setExpandedId(null)
      return
    }
    setExpandedId(id)
    if (!details[id]) loadDetail(d)
  }

  /** Mark one device trusted (rogue alerts, Alembic 0011): it stops
   *  showing as an unknown device. Admin / network admin only. */
  async function trustOne(d: Device) {
    try {
      await api.trustDevice(d.id)
      push('success', `Device ${d.ip} marked trusted`)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  /** Mark all selected devices trusted in one call. */
  async function trustSelected() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setBulkBusy(true)
    try {
      const res = await api.bulkTrustDevices(ids)
      const done = res.trusted ?? ids.length
      push('success', `Marked ${done} device${done === 1 ? '' : 's'} trusted${res.skipped?.length ? ` (${res.skipped.length} skipped)` : ''}`)
      setSelectedIds(new Set())
      setSelectedIps({})
      setFullySelectedGroups(new Set())
      setAllMatchingSelected(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  /** Rescan one device: a real scan of just that IP (service + OS detection). */
  async function rescanDevice(d: Device) {
    const id = String(d.id)
    setRescanning((prev) => new Set(prev).add(id))
    try {
      const scan = await api.post<{ id: string | number }>('/scans', {
        targets: [d.ip],
        scan_type: 'standard',
        os_detection: true,
        service_detection: true,
      })
      push('success', `Rescan of ${d.ip} started (scan ${String(scan.id).slice(0, 8)})`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setRescanning((prev) => {
        const next = new Set(prev)
        next.delete(id)
        return next
      })
    }
  }

  /** Rescan all selected devices in one scan with multiple targets.
   *  Targets come from the selection's recorded IPs, not the current
   *  page — a group select-all spans pages. */
  async function rescanSelected() {
    const targets = [...selectedIds].map((id) => selectedIps[id]).filter(Boolean)
    if (targets.length === 0) return
    setBulkBusy(true)
    try {
      const scan = await api.post<{ id: string | number }>('/scans', {
        targets,
        scan_type: 'standard',
        os_detection: true,
        service_detection: true,
      })
      push('success', `Rescan of ${targets.length} device${targets.length === 1 ? '' : 's'} started (scan ${String(scan.id).slice(0, 8)})`)
      setSelectedIds(new Set())
      setSelectedIps({})
      setFullySelectedGroups(new Set())
      setAllMatchingSelected(false)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  function toggleSelect(id: string) {
    const device = devices.find((d) => String(d.id) === id)
    setAllMatchingSelected(false)
    setSelectedIds((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
    setSelectedIps((prev) => {
      const next = { ...prev }
      if (next[id]) delete next[id]
      else if (device) next[id] = device.ip
      return next
    })
    // Unchecking a row un-marks its group as fully selected.
    if (groupBy && device) {
      const key = groupKeyOf(device, groupBy, patchStateOf, driftStateOf)
      setFullySelectedGroups((prev) => {
        const next = new Set(prev)
        next.delete(key)
        return next
      })
    }
  }

  function toggleSelectPage() {
    setAllMatchingSelected(false)
    setSelectedIds((prev) => {
      const pageIds = devices.map((d) => String(d.id))
      const allSelected = pageIds.length > 0 && pageIds.every((id) => prev.has(id))
      if (allSelected) {
        const next = new Set(prev)
        pageIds.forEach((id) => next.delete(id))
        return next
      }
      return new Set([...prev, ...pageIds])
    })
    setSelectedIps((prev) => {
      const next = { ...prev }
      const pageIds = devices.map((d) => String(d.id))
      const allSelected = pageIds.length > 0 && pageIds.every((id) => prev[id])
      if (allSelected) pageIds.forEach((id) => delete next[id])
      else devices.forEach((d) => { next[String(d.id)] = d.ip })
      return next
    })
  }

  /** Fetch every device id matching the current filters (paged, 500
   *  at a time — the API's limit cap), optionally narrowed to one
   *  group / subgroup. The only place the UI ever pages through a
   *  whole group or filter set; it fetches ids only (each page is
   *  still one cheap list call). Used by select-all-in-group,
   *  select-all-matching and subgroup selection. */
  async function fetchFilteredDevices(groupKey?: string, subgroupKey?: string): Promise<Device[]> {
    const out: Device[] = []
    let skip = 0
    for (;;) {
      const { items, total: t } = await api.getPage<Device>(
        `/devices${buildQuery({
          search: search || undefined,
          status: status || undefined,
          os_name: osName || undefined,
          vendor: vendor || undefined,
          subnet: subnet || undefined,
          device_type: deviceType || undefined,
          trusted: unknownOnly ? false : undefined,
          archived: tab === 'archived' ? true : undefined,
          group_by: groupKey && groupBy ? groupBy : undefined,
          group: groupKey && groupBy ? groupKey : undefined,
          subgroup_by: subgroupKey && subgroupBy ? subgroupBy : undefined,
          subgroup: subgroupKey && subgroupBy ? subgroupKey : undefined,
          skip,
          limit: 500,
        })}`,
      )
      out.push(...items)
      skip += items.length
      if (items.length === 0 || (t !== null && skip >= t)) break
    }
    return out
  }

  async function toggleSelectGroup(groupKey: string, subgroupKey?: string) {
    if (!groupBy || !canSelect) return
    if (groupSelectBusy) return
    const busyKey = subgroupKey ? `${groupKey}::${subgroupKey}` : groupKey
    setGroupSelectBusy(busyKey)
    try {
      const rows = await fetchFilteredDevices(groupKey, subgroupKey)
      const ids = rows.map((d) => String(d.id))
      const mark = subgroupKey ? busyKey : groupKey
      if (fullySelectedGroups.has(mark)) {
        setSelectedIds((prev) => {
          const next = new Set(prev)
          ids.forEach((id) => next.delete(id))
          return next
        })
        setSelectedIps((prev) => {
          const next = { ...prev }
          ids.forEach((id) => delete next[id])
          return next
        })
        setFullySelectedGroups((prev) => {
          const next = new Set(prev)
          next.delete(mark)
          return next
        })
        push('success', `Deselected ${ids.length} device${ids.length === 1 ? '' : 's'} in ${subgroupKey ? `subgroup ${subgroupKey}` : `group ${groupKey}`}`)
      } else {
        setSelectedIds((prev) => new Set([...prev, ...ids]))
        setSelectedIps((prev) => {
          const next = { ...prev }
          rows.forEach((d) => { next[String(d.id)] = d.ip })
          return next
        })
        setFullySelectedGroups((prev) => new Set(prev).add(mark))
        push('success', `Selected ${ids.length} device${ids.length === 1 ? '' : 's'} in ${subgroupKey ? `subgroup ${subgroupKey}` : `group ${groupKey}`}`)
      }
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setGroupSelectBusy(null)
    }
  }

  function toggleGroupCollapsed(groupKey: string) {
    const expanding = !expandedGroups.has(groupKey)
    setExpandedGroups((prev) => {
      const next = new Set(prev)
      if (next.has(groupKey)) next.delete(groupKey)
      else next.add(groupKey)
      return next
    })
    // Expanding a group loads a 5-row preview (cached per group).
    if (!expanding || groupPreview[groupKey]) return
    api
      .getPage<Device>(
        `/devices${buildQuery({
          search: search || undefined,
          status: status || undefined,
          os_name: osName || undefined,
          vendor: vendor || undefined,
          subnet: subnet || undefined,
          device_type: deviceType || undefined,
          trusted: unknownOnly ? false : undefined,
          archived: tab === 'archived' ? true : undefined,
          group_by: groupBy || undefined,
          group: groupKey,
          limit: 5,
        })}`,
      )
      .then(({ items }) => setGroupPreview((prev) => ({ ...prev, [groupKey]: items })))
      .catch(() => undefined)
  }

  async function archiveOne(d: Device) {
    try {
      if (tab === 'archived') {
        await api.restoreDevice(d.id)
        push('success', `Device ${d.ip} restored`)
      } else {
        await api.archiveDevice(d.id)
        push('success', `Device ${d.ip} archived`)
      }
      setSelectedIds((prev) => {
        const next = new Set(prev)
        next.delete(String(d.id))
        return next
      })
      setSelectedIps((prev) => {
        const next = { ...prev }
        delete next[String(d.id)]
        return next
      })
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function removeOne() {
    if (!deleting) return
    try {
      await api.deleteDevice(deleting.id)
      push('success', `Device ${deleting.ip} deleted`)
      setDeleting(null)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  async function bulkArchive() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setLifecycleBusy(true)
    try {
      // No bulk-restore endpoint exists in the contract, so the bulk bar
      // only offers Archive on the Active tab; archived rows are
      // restored one at a time from their row button.
      const res = await api.bulkArchiveDevices(ids)
      const done = res.archived ?? ids.length
      const skipped = res.skipped ?? 0
      push('success', `Archived ${done} device${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setSelectedIps({})
      setFullySelectedGroups(new Set())
      setAllMatchingSelected(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setLifecycleBusy(false)
    }
  }

  async function bulkDelete() {
    const ids = [...selectedIds]
    if (ids.length === 0) return
    setLifecycleBusy(true)
    try {
      // Sends confirmation="DELETE" with the call (server-side gate);
      // the dialog already made the user type DELETE.
      const res = await bulkDeleteByIds('devices', ids)
      const done = res.deleted ?? ids.length
      const skipped = skippedCount(res)
      push('success', `Deleted ${done} device${done === 1 ? '' : 's'}${skipped ? ` (${skipped} skipped)` : ''}`)
      setSelectedIds(new Set())
      setSelectedIps({})
      setFullySelectedGroups(new Set())
      setAllMatchingSelected(false)
      setBulkDeleting(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setLifecycleBusy(false)
    }
  }

  /** Purge description in words (the dialog states exactly what goes). */
  function purgeDescription(): string {
    const age = purgeAge.trim() ? Number(purgeAge) : null
    const what = age !== null && Number.isFinite(age) ? `devices not seen for over ${age} days` : 'ALL devices'
    const archivedPart = purgeArchivedOnly ? ' (archived only)' : ''
    return `Deletes ${what}${archivedPart}. This is permanent and cannot be undone.`
  }

  /** Purging everything (no filters) needs a typed PURGE confirmation. */
  function purgeNeedsTyping(): boolean {
    return !purgeAge.trim() && !purgeArchivedOnly
  }

  async function runPurge() {
    const age = purgeAge.trim() ? Number(purgeAge) : undefined
    if (age !== undefined && (!Number.isFinite(age) || age < 0)) {
      push('error', 'Age must be a number of days (0 or more)')
      return
    }
    try {
      const res = await api.purgeDevices({
        older_than_days: age,
        archived_only: purgeArchivedOnly || undefined,
      })
      push('success', `Purged ${res.deleted} device${res.deleted === 1 ? '' : 's'}`)
      setPurgeOpen(false)
      load()
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  const tabLabel = (t: 'active' | 'archived', label: string) => {
    const n = counts[t]
    return n === null ? label : `${label} (${n})`
  }

  function clearFilters() {
    setSearch('')
    setStatus('')
    setOsName('')
    setVendor('')
    setSubnet('')
    setDeviceType('')
    setAssetClass('')
    setTagFilter('')
    setPatchState('')
    setUnknownOnly(false)
    setSort('last_seen')
    setDateFrom(undefined)
    setDateTo(undefined)
    setPage(1)
    setSelectedGroup(null)
    setSelectedSubgroup(null)
    setActiveView(null)
  }

  /** The current filter + grouping state, in GET /devices key form —
   *  what a saved view stores (and what applyView restores). */
  function currentFilters(): Record<string, unknown> {
    const f: Record<string, unknown> = {}
    if (search.trim()) f.search = search.trim()
    if (status) f.status = status
    if (osName.trim()) f.os_name = osName.trim()
    if (vendor.trim()) f.vendor = vendor.trim()
    if (subnet.trim()) f.subnet = subnet.trim()
    if (deviceType) f.device_type = deviceType
    if (assetClass) f.asset_class = assetClass
    if (tagFilter) f.tag = tagFilter
    if (patchState) f.patch_state = patchState
    if (driftState) f.drift_state = driftState
    if (unknownOnly) f.trusted = false
    if (dateFrom) f.from = dateFrom
    if (dateTo) f.to = dateTo
    if (sort !== 'last_seen') f.sort = sort
    if (tab === 'archived') f.archived = true
    if (groupBy) {
      f.group_by = groupBy
      if (selectedGroup) f.group = selectedGroup
      if (subgroupBy) {
        f.subgroup_by = subgroupBy
        if (selectedSubgroup) f.subgroup = selectedSubgroup
      }
    }
    return f
  }

  async function saveCurrentView() {
    const name = viewName.trim()
    if (!name) {
      push('error', 'Give the view a name first')
      return
    }
    try {
      const v = await saveInventoryView({
        name,
        filters: currentFilters(),
        columns: visibleColumns,
        density,
        page_size: pageSize,
      })
      setSavedViews((prev) => [v, ...prev.filter((x) => x.id !== v.id)])
      setActiveView(v.id)
      setViewName('')
      push('success', `Saved view “${name}”`)
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  /** 1.17.12 (§4): picker helpers — toggle a column (a newly ticked
   *  column lands in registry order), move it up/down (the stored
   *  list order IS the display order), reset to the standard columns.
   *  Every change marks the choice dirty so the debounced save
   *  persists it; a column whose engine is off cannot be ticked. */
  function toggleColumn(key: InventoryColumnKey) {
    if (!canCustomise) return
    const def = columnDefs.find((d) => d.key === key)
    if (def && !def.available && !visibleColumns.includes(key)) return
    setVisibleColumns((prev) => {
      if (prev.includes(key)) return prev.filter((x) => x !== key)
      const next = [...prev, key]
      const order = columnDefs.map((d) => d.key)
      next.sort((a, b) => order.indexOf(a) - order.indexOf(b))
      return next
    })
    setColumnsDirty(true)
  }
  function moveColumn(key: InventoryColumnKey, dir: -1 | 1) {
    if (!canCustomise) return
    setVisibleColumns((prev) => {
      const i = prev.indexOf(key)
      const j = i + dir
      if (i < 0 || j < 0 || j >= prev.length) return prev
      const next = [...prev]
      ;[next[i], next[j]] = [next[j], next[i]]
      return next
    })
    setColumnsDirty(true)
  }
  function resetColumns() {
    if (!canCustomise) return
    setVisibleColumns(defaultColumns)
    setColumnsDirty(true)
  }

  function applyView(v: InventoryView) {
    const f = (v.filters || {}) as Record<string, unknown>
    setSearch(typeof f.search === 'string' ? f.search : '')
    setStatus(typeof f.status === 'string' ? f.status : '')
    setOsName(typeof f.os_name === 'string' ? f.os_name : '')
    setVendor(typeof f.vendor === 'string' ? f.vendor : '')
    setSubnet(typeof f.subnet === 'string' ? f.subnet : '')
    setDeviceType(typeof f.device_type === 'string' ? f.device_type : '')
    setAssetClass(typeof f.asset_class === 'string' ? f.asset_class : '')
    setTagFilter(typeof f.tag === 'string' ? f.tag : '')
    setPatchState(typeof f.patch_state === 'string' ? f.patch_state : '')
    setDriftState(typeof f.drift_state === 'string' ? f.drift_state : '')
    setUnknownOnly(f.trusted === false)
    setDateFrom(typeof f.from === 'string' ? f.from : undefined)
    setDateTo(typeof f.to === 'string' ? f.to : undefined)
    setSort(typeof f.sort === 'string' ? f.sort : 'last_seen')
    setTab(f.archived === true ? 'archived' : 'active')
    setGroupBy(typeof f.group_by === 'string' ? (f.group_by as '' | InventoryGroupBy) : '')
    setSelectedGroup(typeof f.group === 'string' ? f.group : null)
    setSubgroupBy(typeof f.subgroup_by === 'string' ? (f.subgroup_by as '' | InventoryGroupBy) : '')
    setSelectedSubgroup(typeof f.subgroup === 'string' ? f.subgroup : null)
    if (Array.isArray(v.columns) && v.columns.length) {
      // 1.17.12 (§3.3): a view's columns are filtered to registry
      // keys the caller can see (a retired `mac` expands to its two
      // halves); applying a view overrides the columns for this
      // session only — the base choice is untouched, so the pending
      // save is cancelled and the choice is not marked dirty.
      const imported = importColumns(v.columns.map(String), new Set(columnDefs.map((d) => d.key)))
      if (imported.length) {
        if (columnsTimer.current !== null) window.clearTimeout(columnsTimer.current)
        setColumnsDirty(false)
        setVisibleColumns(imported)
      }
    }
    if (v.density === 'compact' || v.density === 'comfortable') setDensity(v.density)
    if (PAGE_SIZES.includes(v.page_size)) setPageSize(v.page_size)
    setActiveView(v.id)
    setPage(1)
    push('success', `Applied view “${v.name}”`)
  }

  async function deleteView(v: InventoryView) {
    try {
      await deleteInventoryView(v.id)
      setSavedViews((prev) => prev.filter((x) => x.id !== v.id))
      if (activeView === v.id) setActiveView(null)
      push('success', `Deleted view “${v.name}”`)
    } catch (e) {
      push('error', getErrorMessage(e))
    }
  }

  /** Quick jump (A6): an exact IP/hostname match opens that host's
   *  detail page; otherwise the text becomes the search filter so
   *  the user sees every partial match. */
  async function jumpToDevice() {
    const q = jumpText.trim()
    if (!q) return
    setJumpError('')
    try {
      const { items } = await api.getPage<Device>(`/devices${buildQuery({ search: q, limit: 5 })}`)
      const exact = items.find((d) => d.ip.toLowerCase() === q.toLowerCase() || (d.hostname || '').toLowerCase() === q.toLowerCase())
      if (exact) {
        navigate(`/devices/${exact.id}`)
        return
      }
      if (items.length === 0) {
        setJumpError(`No device matches “${q}”`)
        return
      }
      setSearch(q)
      setSelectedGroup(null)
      setSelectedSubgroup(null)
      setPage(1)
    } catch (e) {
      setJumpError(getErrorMessage(e))
    }
  }

  /** Select every device matching the current filters (all pages,
   *  ids only, 500 at a time — the same pattern as select-all-in-
   *  group). Selection state only: the bulk ACTIONS are A1's job.
   *  A1: capped at BULK_MAX (1,000) — more matches than that, the
   *  user refines the filters instead of acting on a partial set.
   *  The selection becomes exactly the matching set. */
  async function selectAllMatching() {
    if (!canSelect) return
    setBulkBusy(true)
    try {
      const rows = await fetchFilteredDevices()
      if (rows.length > BULK_MAX) {
        push('error', `${rows.length} devices match the current filters — refine the filters; bulk actions cover at most ${BULK_MAX} at a time`)
        return
      }
      setSelectedIds(new Set(rows.map((d) => String(d.id))))
      setSelectedIps(Object.fromEntries(rows.map((d) => [String(d.id), d.ip])))
      setAllMatchingSelected(true)
      push('success', `Selected ${rows.length} device${rows.length === 1 ? '' : 's'} matching the current filters`)
    } catch (e) {
      push('error', getErrorMessage(e))
    } finally {
      setBulkBusy(false)
    }
  }

  const filtersActive = search !== '' || status !== '' || osName !== '' || vendor !== '' || subnet !== '' || deviceType !== '' || assetClass !== '' || tagFilter !== '' || patchState !== '' || unknownOnly || sort !== 'last_seen' || selectedGroup !== null || selectedSubgroup !== null || subgroupBy !== '' || dateFrom !== undefined || dateTo !== undefined
  const pageIds = devices.map((d) => String(d.id))
  const allPageSelected = pageIds.length > 0 && pageIds.every((id) => selectedIds.has(id))
  const groupByLabel = GROUP_BY_OPTIONS.find((o) => o.value === groupBy)?.label.replace('Group by ', '') || ''
  // A6: density + column chooser state for the table below.
  const cellPad = density === 'compact' ? 'px-3 py-1.5' : 'px-4 py-3'
  // 1.17.12: the table renders from `visibleColumns` in stored
  // order — no hardcoded column list anywhere on this page. The
  // registry supplies the labels; FALLBACK_LABELS covers only the
  // first paint before the registry loads.
  const columnLabel = (key: InventoryColumnKey) =>
    columnDefs.find((d) => d.key === key)?.label ?? FALLBACK_LABELS[key]
  function renderCell(d: Device, key: InventoryColumnKey) {
    const id = String(d.id)
    const agg = aggregates[id]
    switch (key) {
      case 'ip':
        return (
          <td key={key} className={`${cellPad} font-mono text-xs`}>
            <span className="inline-flex items-center gap-1">
              <Link to={`/devices/${d.id}`} className="font-medium hover:text-teal-600" onClick={(e) => e.stopPropagation()}>{d.ip}</Link>
              <IntelButton target={d.ip} kind="ip" />
            </span>
          </td>
        )
      case 'hostname':
        return <td key={key} className={cellPad}>{d.hostname || '—'}</td>
      case 'first_seen':
        return <td key={key} className={`${cellPad} text-xs text-slate-500`}>{formatDateTime(d.first_seen)}</td>
      case 'notes':
        return (
          <td key={key} className={cellPad}>
            {d.notes ? <span className="block max-w-56 truncate" title={d.notes}>{d.notes}</span> : '—'}
          </td>
        )
      case 'os':
        return <td key={key} className={cellPad}>{d.os_name || 'Unknown'}</td>
      case 'mac_address':
        return (
          <td key={key} className={`${cellPad} font-mono text-xs`}>
            <span title={d.mac_address ? undefined : 'no MAC seen yet'}>{d.mac_address || '—'}</span>
          </td>
        )
      case 'mac_vendor':
        return <td key={key} className={`${cellPad} text-xs`}>{d.mac_address ? (d.mac_vendor || 'Unknown vendor') : '—'}</td>
      case 'mac_source':
        return <td key={key} className={cellPad}>{d.arp_source || '—'}</td>
      case 'arp_last_seen':
        return <td key={key} className={`${cellPad} text-xs text-slate-500`}>{formatDateTime(d.arp_last_seen)}</td>
      case 'arp_interface':
        return <td key={key} className={cellPad}>{d.arp_interface || '—'}</td>
      case 'snmp': {
        const text = [d.snmp_sysname, d.snmp_sysdescr].filter(Boolean).join(' — ')
        return (
          <td key={key} className={cellPad}>
            {text ? <span className="block max-w-56 truncate" title={text}>{text}</span> : '—'}
          </td>
        )
      }
      case 'wmi': {
        const text = [d.wmi_hostname, d.wmi_os_name].filter(Boolean).join(' — ')
        return (
          <td key={key} className={cellPad}>
            {text ? <span className="block max-w-56 truncate" title={text}>{text}</span> : '—'}
          </td>
        )
      }
      case 'findings':
        return (
          <td key={key} className={`${cellPad} tabular-nums`}>
            {agg?.findings_total == null ? '—' : (
              <span className="inline-flex items-center gap-1.5">
                <Link to={`/devices/${d.id}`} className="font-medium hover:text-teal-600" onClick={(e) => e.stopPropagation()}>{agg.findings_total}</Link>
                {agg.findings_worst && <SeverityBadge severity={agg.findings_worst} />}
                {/* 1.23.0: a device with a known-bad-address finding
                    gets a marker here — it links to that device's
                    known-bad findings, not to a new column. */}
                {(iocDevices.ids.has(id) || (d.ip && iocDevices.hosts.has(d.ip))) && (
                  <Link
                    to={`/vulnerabilities?source=misp-ioc&device_id=${d.id}`}
                    onClick={(e) => e.stopPropagation()}
                    title="This device has a known-bad-address finding — an address in its data appears on a threat feed. Click to see it."
                  >
                    <Badge color="red">Known bad</Badge>
                  </Link>
                )}
              </span>
            )}
          </td>
        )
      case 'resolved_names':
        return <td key={key} className={`${cellPad} tabular-nums`}>{agg?.resolved_names == null ? '—' : agg.resolved_names}</td>
      case 'subdomains':
        return <td key={key} className={`${cellPad} tabular-nums`}>{agg?.subdomains == null ? '—' : agg.subdomains}</td>
      case 'score':
        return (
          <td key={key} className={cellPad}>
            {scores[id] ? <ScoreBadge score={scores[id].score} band={scores[id].band} /> : '—'}
          </td>
        )
      case 'status':
        return (
          <td key={key} className={cellPad}>
            <Badge color={statusColor(d.status)}>{d.status}</Badge>
            {d.trusted === false && <span className="ml-1"><Badge color="amber">Unknown device</Badge></span>}
            {/* 1.28.0: patch-status chip when a patch state is known
                for this device — never shown as "up to date". */}
            {patchStateOf(d) ? (
              <span className="ml-1" title="Patch status — see Patch tracking for the CVE behind it">
                <PatchStateBadge state={patchStateOf(d)!} />
              </span>
            ) : null}
          </td>
        )
      case 'trusted':
        return (
          <td key={key} className={cellPad}>
            {d.trusted === true
              ? <Badge color="teal">Trusted</Badge>
              : d.trusted === false
                ? <Badge color="amber">Unknown device</Badge>
                : '—'}
          </td>
        )
      case 'type':
        return <td key={key} className={cellPad}>{d.device_type || 'Unclassified'}</td>
      case 'class':
        return (
          <td key={key} className={cellPad}>
            {d.asset_class || 'Unclassified'}
            {d.classification_source === 'auto' && <span className="ml-1"><Badge color="slate">auto</Badge></span>}
            {!d.asset_class && d.suggested_asset_class && (
              <span className="block text-xs text-slate-500">Suggested: {d.suggested_asset_class}{d.suggested_confidence != null ? ` (${Math.round(d.suggested_confidence * 100)}%)` : ''}</span>
            )}
          </td>
        )
      case 'tags':
        return (
          <td key={key} className={cellPad}>
            {(d.tags || []).map((t) => (
              <Badge key={t} color="teal">{t}</Badge>
            ))}
          </td>
        )
      case 'open_ports':
        return <td key={key} className={`${cellPad} tabular-nums`}>{d.open_ports ?? '—'}</td>
      case 'last_seen':
        return <td key={key} className={`${cellPad} text-xs text-slate-500`}>{formatDateTime(d.last_seen)}</td>
    }
  }

  return (
    <div>
      <PageHeader
        title="Inventory"
        sub="Discovered hosts and devices — click a row to open its host detail"
        actions={<><HelpGuideLink guideId="inventory" />{
          <Button variant="secondary" disabled={exportBusy} onClick={() => void exportCsv()}>
            {exportBusy ? 'Exporting…' : 'Export CSV'}
          </Button>
        }</>}
      />
      {(!canEdit || !canRescan || !canArchive || !canDelete || !canPurge || !canCustomise) && (
        <div className="mb-4 space-y-1">
          {!canEdit && <PermissionNote permission="inventory.edit" action="editing devices (notes and tags)" />}
          {!canRescan && <PermissionNote permission="inventory.rescan" action="rescanning devices" />}
          {!canArchive && <PermissionNote permission="inventory.archive" action="archiving devices" />}
          {!canDelete && <PermissionNote permission="inventory.delete" action="deleting devices" />}
          {!canPurge && <PermissionNote permission="purge.run" action="purging devices" />}
          {!canCustomise && <PermissionNote permission="inventory.customise" action="changing your Inventory columns" />}
        </div>
      )}
      <div className="mb-4 flex flex-wrap gap-2">
        <div className="flex rounded-lg border border-slate-300 dark:border-slate-600" role="tablist" aria-label="Active or archived devices">
          {(['active', 'archived'] as const).map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              aria-selected={tab === t}
              onClick={() => {
                setTab(t)
                setPage(1)
              }}
              className={`px-3 py-2 text-sm font-medium ${tab === t ? 'bg-teal-600 text-white' : 'bg-white text-slate-700 hover:bg-slate-100 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'} ${t === 'active' ? 'rounded-l-lg' : 'rounded-r-lg'}`}
            >
              {tabLabel(t, t === 'active' ? 'Active' : 'Archived')}
            </button>
          ))}
        </div>
        <input aria-label="Search devices" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Search IP, hostname, MAC…" value={search} onChange={(e) => { setSearch(e.target.value); setPage(1) }} />
        <select aria-label="Filter by status" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1) }}>
          <option value="">All statuses</option>
          <option value="active">Active</option>
          <option value="inactive">Inactive</option>
        </select>
        {/* 1.28.0: patch-status filter — same pattern as the OS
            filter above. Only for patch.view holders; everyone else
            never sees it. */}
        {canSeePatch && (
          <select aria-label="Filter by patch status" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={patchState} onChange={(e) => { setPatchState(e.target.value); setPage(1) }}>
            <option value="">All patch states</option>
            {PATCH_STATES.map((st) => (
              <option key={st} value={st}>{PATCH_STATE_LABELS[st]}</option>
            ))}
          </select>
        )}
        {/* 1.29.0: drift-status filter — same pattern as the patch
            filter above (GET /devices ?drift_state=). Only for
            config_drift.view holders. */}
        {canSeeDrift && (
          <select aria-label="Filter by drift status" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={driftState} onChange={(e) => { setDriftState(e.target.value); setPage(1) }}>
            <option value="">All drift states</option>
            {DRIFT_STATES.map((st) => (
              <option key={st} value={st}>{DRIFT_STATE_LABELS[st]}</option>
            ))}
          </select>
        )}
        <input aria-label="Filter by OS" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Filter by OS…" value={osName} onChange={(e) => { setOsName(e.target.value); setPage(1) }} />
        <input aria-label="Filter by vendor" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Filter by vendor…" value={vendor} onChange={(e) => { setVendor(e.target.value); setPage(1) }} />
        <input aria-label="Filter by subnet" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Subnet, e.g. 192.168.1.0/24" value={subnet} onChange={(e) => { setSubnet(e.target.value); setPage(1) }} />
        <label className="flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" title="Show only devices not yet marked trusted">
          <input type="checkbox" className="h-4 w-4 accent-amber-600" checked={unknownOnly} onChange={(e) => { setUnknownOnly(e.target.checked); setPage(1) }} />
          Unknown only
        </label>
        <select aria-label="Sort devices" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={sort} onChange={(e) => setSort(e.target.value)}>
          {SORT_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>{o.label}</option>
          ))}
        </select>
        {canEdit && (
          <Button
            variant="secondary"
            title="Fill in the manufacturer for devices that have a MAC address but no vendor yet, from the bundled IEEE OUI list"
            onClick={async () => {
              try {
                const res = await api.backfillVendors()
                push('success', `Vendor backfill: ${res.updated} updated, ${res.already_had_vendor} already had a vendor, ${res.unknown_oui} unknown OUI`)
                load()
              } catch (e) {
                push('error', getErrorMessage(e))
              }
            }}
          >
            Backfill vendors
          </Button>
        )}
        <select aria-label="Group devices by" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={groupBy} onChange={(e) => { setGroupBy(e.target.value as '' | InventoryGroupBy); setSelectedGroup(null); setSelectedSubgroup(null); setSubgroupBy(''); setPage(1) }}>
          {GROUP_BY_OPTIONS.map((o) => (
            <option key={o.value || 'none'} value={o.value}>{o.label}</option>
          ))}
        </select>
        {groupBy && (
          <select aria-label="Second-level grouping" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={subgroupBy} onChange={(e) => { setSubgroupBy(e.target.value as '' | InventoryGroupBy); setSelectedSubgroup(null); setPage(1) }}>
            {SUBGROUP_OPTIONS.filter((o) => o.value === '' || o.value !== groupBy).map((o) => (
              <option key={o.value || 'none'} value={o.value}>{o.label}</option>
            ))}
          </select>
        )}
        <select aria-label="Filter by device type" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={deviceType} onChange={(e) => { setDeviceType(e.target.value); setPage(1) }}>
          <option value="">All device types</option>
          <option value="Unclassified">Unclassified</option>
          {DEVICE_TYPES.map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
        {/* A10: asset-class + tag filters (options from the API). */}
        <select aria-label="Filter by asset class" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={assetClass} onChange={(e) => { setAssetClass(e.target.value); setPage(1) }}>
          <option value="">All asset classes</option>
          <option value="Unclassified">Unclassified</option>
          {assetClasses.map((c) => (
            <option key={c.id} value={c.name}>{c.name}</option>
          ))}
        </select>
        <select aria-label="Filter by tag" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={tagFilter} onChange={(e) => { setTagFilter(e.target.value); setPage(1) }}>
          <option value="">All tags</option>
          {allTags.map((t) => (
            <option key={t.id} value={t.name}>{t.name} ({t.device_count})</option>
          ))}
        </select>
        <select aria-label="Rows per page" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={pageSize} onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1) }}>
          {PAGE_SIZES.map((n) => (
            <option key={n} value={n}>{n} / page</option>
          ))}
        </select>
        <select aria-label="Table density" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={density} onChange={(e) => setDensity(e.target.value as 'comfortable' | 'compact')}>
          <option value="comfortable">Comfortable</option>
          <option value="compact">Compact</option>
        </select>
        <div className="relative">
          <Button variant="secondary" onClick={() => setShowColumns((v) => !v)} aria-expanded={showColumns}>
            {columnsReady ? `Columns (${visibleColumns.length}/${columnDefs.length})` : `Columns (${visibleColumns.length})`}
          </Button>
          {showColumns && (
            <div className="absolute z-20 mt-1 max-h-[70vh] w-72 overflow-y-auto rounded-lg border border-slate-200 bg-white p-3 shadow-lg dark:border-slate-700 dark:bg-slate-900">
              <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Show columns</p>
              {!columnsReady && <p className="py-2 text-sm text-slate-500">Loading columns…</p>}
              {columnDefs.length > 0 && (() => {
                const groups: { name: string; defs: ColumnDefinition[] }[] = []
                for (const d of columnDefs) {
                  const g = groups.find((x) => x.name === d.group)
                  if (g) g.defs.push(d)
                  else groups.push({ name: d.group, defs: [d] })
                }
                return groups.map((g) => (
                  <div key={g.name} className="mb-2">
                    <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">{g.name}</p>
                    {g.defs.map((c) => {
                      const ticked = visibleColumns.includes(c.key)
                      const disabled = !canCustomise || c.key === 'ip' || (!c.available && !ticked)
                      return (
                        <div key={c.key} className={`flex items-center gap-2 py-1 text-sm ${c.available ? '' : 'text-slate-400 dark:text-slate-500'}`}>
                          <input
                            type="checkbox"
                            className="h-4 w-4 accent-teal-600"
                            checked={ticked}
                            disabled={disabled}
                            onChange={() => toggleColumn(c.key)}
                            aria-label={`Show column ${c.label}`}
                          />
                          <span className="min-w-0 flex-1">
                            {c.label}{c.key === 'ip' && ' (always shown)'}
                            {!c.available && c.unavailable_reason && (
                              <span className="block text-xs text-slate-400">{c.unavailable_reason}</span>
                            )}
                          </span>
                          {ticked && c.key !== 'ip' && (
                            <span className="flex shrink-0 gap-0.5">
                              <button type="button" aria-label={`Move ${c.label} up`} disabled={!canCustomise || visibleColumns.indexOf(c.key) <= 1} onClick={() => moveColumn(c.key, -1)} className="rounded px-1 text-slate-500 hover:bg-slate-100 disabled:opacity-30 dark:hover:bg-slate-800">↑</button>
                              <button type="button" aria-label={`Move ${c.label} down`} disabled={!canCustomise || visibleColumns.indexOf(c.key) >= visibleColumns.length - 1} onClick={() => moveColumn(c.key, 1)} className="rounded px-1 text-slate-500 hover:bg-slate-100 disabled:opacity-30 dark:hover:bg-slate-800">↓</button>
                            </span>
                          )}
                        </div>
                      )
                    })}
                  </div>
                ))
              })()}
              <div className="mt-2 flex justify-end gap-2">
                <Button variant="secondary" disabled={!canCustomise} onClick={resetColumns}>Reset to the standard columns</Button>
                <Button onClick={() => setShowColumns(false)}>Done</Button>
              </div>
            </div>
          )}
        </div>
        {/* 1.22.0: date filter on first_seen ("First seen"). */}
        <DateRangePicker
          label="First seen"
          from={dateFrom ?? null}
          to={dateTo ?? null}
          onChange={({ from: f, to: t }) => { setDateFrom(f); setDateTo(t); setPage(1) }}
        />
        {filtersActive && (
          <Button variant="secondary" onClick={clearFilters}>Clear filters</Button>
        )}
      </div>
      {/* Saved views (A6) + quick jump */}
      <div className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900">
        <span className="text-sm font-semibold">Saved views</span>
        <select aria-label="Saved inventory views" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={activeView || ''} onChange={(e) => { const v = savedViews.find((x) => x.id === e.target.value); if (v) applyView(v) }}>
          <option value="">Choose a saved view…</option>
          {savedViews.map((v) => (
            <option key={v.id} value={v.id}>{v.name}</option>
          ))}
        </select>
        <input aria-label="Name for the current view" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Name this view…" value={viewName} onChange={(e) => setViewName(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') saveCurrentView() }} />
        <Button variant="secondary" onClick={saveCurrentView}>Save current view</Button>
        {activeView && (
          <Button variant="secondary" onClick={() => { const v = savedViews.find((x) => x.id === activeView); if (v) deleteView(v) }}>
            Delete view
          </Button>
        )}
        <span className="mx-1 hidden h-6 border-l border-slate-200 dark:border-slate-700 sm:block" />
        <span className="text-sm font-semibold">Quick jump</span>
        <input aria-label="Jump to a device by IP or hostname" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Jump to IP / hostname…" value={jumpText} onChange={(e) => { setJumpText(e.target.value); setJumpError('') }} onKeyDown={(e) => { if (e.key === 'Enter') jumpToDevice() }} />
        <Button variant="secondary" onClick={jumpToDevice}>Jump</Button>
        {jumpError && <span className="text-sm text-red-600">{jumpError}</span>}
        {groupBy && groups.length > 0 && (
          <select aria-label="Jump to a group" className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={selectedGroup || ''} onChange={(e) => { setSelectedGroup(e.target.value || null); setSelectedSubgroup(null); setPage(1) }}>
            <option value="">Jump to a {groupByLabel.toLowerCase()} group…</option>
            {groups.map((g) => (
              <option key={g.key} value={g.key}>{g.label} ({g.count})</option>
            ))}
          </select>
        )}
      </div>
      {groupBy && (
        <Card className="mb-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-5 py-3 dark:border-slate-800">
            <div>
              <h3 className="text-sm font-semibold">Groups by {groupByLabel}{subgroupBy ? `, then by ${SUBGROUP_OPTIONS.find((o) => o.value === subgroupBy)?.label.replace('then by ', '')}` : ''} ({groups.length} groups, {groupsTotal} devices)</h3>
              {/* Reconciliation (A6): the group counts must sum to the
                  flat list total under the same filters — shown
                  honestly so a mismatch is visible, not hidden. */}
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Groups total {groupsTotal} devices
                {selectedGroup === null ? ` — list total ${total} device${total === 1 ? '' : 's'} ${groupsTotal === total ? '✓ reconciles' : '⚠ does not match the list total'}` : ` — viewing group ${selectedGroup}${selectedSubgroup ? ` / ${selectedSubgroup}` : ''} (${total} device${total === 1 ? '' : 's'})`}
              </p>
            </div>
            {selectedGroup !== null && (
              <Button variant="secondary" onClick={() => { setSelectedGroup(null); setSelectedSubgroup(null); setPage(1) }}>
                Show all devices ✕
              </Button>
            )}
          </div>
          {groupsError ? (
            <div className="px-5 py-4"><ErrorBox message={groupsError} onRetry={load} /></div>
          ) : groups.length === 0 ? (
            <p className="px-5 py-4 text-sm text-slate-500">No groups match the current filters.</p>
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {groups.map((g) => {
                const expanded = expandedGroups.has(g.key)
                const isOpen = selectedGroup === g.key
                const preview = groupPreview[g.key] || []
                return (
                  <li key={g.key} className={isOpen ? 'bg-teal-50 dark:bg-teal-950' : ''}>
                    <div className="flex flex-wrap items-center gap-2 px-5 py-2.5 text-sm">
                      <button
                        type="button"
                        aria-label={`${expanded ? 'Collapse' : 'Expand'} group ${g.label}`}
                        aria-expanded={expanded}
                        onClick={() => toggleGroupCollapsed(g.key)}
                        className="w-6 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100"
                      >
                        {expanded ? '▾' : '▸'}
                      </button>
                      {canSelect && (
                        <input
                          type="checkbox"
                          aria-label={`Select all devices in group ${g.label}`}
                          checked={fullySelectedGroups.has(g.key)}
                          disabled={groupSelectBusy !== null}
                          onChange={() => toggleSelectGroup(g.key)}
                        />
                      )}
                      <button type="button" className="font-medium hover:text-teal-600" onClick={() => { setSelectedGroup(g.key); setSelectedSubgroup(null); setPage(1) }}>
                        {g.label}
                      </button>
                      <Badge color={isOpen ? 'teal' : 'slate'}>{g.count} device{g.count === 1 ? '' : 's'}</Badge>
                      {groupSelectBusy === g.key && <span className="text-xs text-slate-500">Selecting…</span>}
                      <span className="ml-auto flex gap-2">
                        <Button variant="secondary" onClick={() => { setSelectedGroup(g.key); setSelectedSubgroup(null); setPage(1) }}>
                          {isOpen ? 'Viewing' : 'View'}
                        </Button>
                      </span>
                    </div>
                    {expanded && preview.length > 0 && (
                      <p className="px-5 pb-3 pl-14 text-xs text-slate-500 dark:text-slate-400">
                        e.g. {preview.map((d) => d.ip).join(', ')}{g.count > preview.length ? ` — and ${g.count - preview.length} more` : ''}
                      </p>
                    )}
                    {/* A6 second level: subgroup rows under the expanded
                        group. Their counts sum to the group's count;
                        View narrows the table to that subgroup, and
                        the checkbox selects the whole subgroup (the
                        bulk ACTIONS on that selection are A1's job). */}
                    {expanded && g.subgroups && g.subgroups.length > 0 && (
                      <ul className="border-t border-slate-100 pb-2 dark:border-slate-800">
                        {g.subgroups.map((sg) => {
                          const subKey = `${g.key}::${sg.key}`
                          const isSubOpen = selectedGroup === g.key && selectedSubgroup === sg.key
                          return (
                            <li key={sg.key} className={`flex flex-wrap items-center gap-2 py-1.5 pl-14 pr-5 text-sm ${isSubOpen ? 'bg-teal-50 dark:bg-teal-950' : ''}`}>
                              {canSelect && (
                                <input
                                  type="checkbox"
                                  aria-label={`Select all devices in subgroup ${sg.label} of ${g.label}`}
                                  checked={fullySelectedGroups.has(subKey)}
                                  disabled={groupSelectBusy !== null}
                                  onChange={() => toggleSelectGroup(g.key, sg.key)}
                                />
                              )}
                              <button type="button" className="font-medium hover:text-teal-600" onClick={() => { setSelectedGroup(g.key); setSelectedSubgroup(sg.key); setPage(1) }}>
                                {sg.label}
                              </button>
                              <Badge color={isSubOpen ? 'teal' : 'slate'}>{sg.count} device{sg.count === 1 ? '' : 's'}</Badge>
                              {groupSelectBusy === subKey && <span className="text-xs text-slate-500">Selecting…</span>}
                              <span className="ml-auto">
                                <Button variant="secondary" onClick={() => { setSelectedGroup(g.key); setSelectedSubgroup(sg.key); setPage(1) }}>
                                  {isSubOpen ? 'Viewing' : 'View'}
                                </Button>
                              </span>
                            </li>
                          )
                        })}
                      </ul>
                    )}
                  </li>
                )
              })}
            </ul>
          )}
        </Card>
      )}
      {canPurge && (
        <div className="mb-4 flex flex-wrap items-end gap-2 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900">
          <span className="text-sm font-semibold">Purge devices</span>
          <label className="text-sm">
            <span className="mr-2 text-slate-500">Not seen for over</span>
            <input
              type="number"
              min={0}
              aria-label="Purge devices not seen for N days"
              className="w-20 rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm dark:border-slate-600 dark:bg-slate-800"
              value={purgeAge}
              onChange={(e) => setPurgeAge(e.target.value)}
              placeholder="days"
            />
            <span className="ml-2 text-slate-500">days</span>
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" className="h-4 w-4 accent-teal-600" checked={purgeArchivedOnly} onChange={(e) => setPurgeArchivedOnly(e.target.checked)} />
            Archived only
          </label>
          <Button variant="danger" onClick={() => setPurgeOpen(true)}>
            Purge devices
          </Button>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Permanently deletes matching devices, their ports, services, findings and history. With no filters it purges every device.
          </span>
        </div>
      )}
      {canEdit && suggestions.length > 0 && (
        <div className="mb-4 rounded-lg border border-slate-200 bg-white px-4 py-3 dark:border-slate-800 dark:bg-slate-900">
          <button
            type="button"
            onClick={() => setShowSuggestions((v) => !v)}
            className="flex w-full items-center justify-between text-left"
            aria-expanded={showSuggestions}
          >
            <span className="text-sm font-semibold">
              Review suggested classes ({suggestions.filter((s) => s.agrees).length} of {suggestions.length} agree with the device type)
            </span>
            <span className="text-sm text-slate-500">{showSuggestions ? 'Hide' : 'Review'}</span>
          </button>
          {showSuggestions && (
            <>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                The scanner suggested a class for these unclassified devices. Only rows where the device type agrees with the suggestion can be applied — the rest stay unclassified for you to decide. Nothing is applied until you press the button below.
              </p>
              <ul className="mt-2 space-y-1">
                {suggestions.map((s) => (
                  <li key={s.device_id} className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                    <input
                      type="checkbox"
                      className="h-4 w-4 accent-teal-600"
                      disabled={!s.agrees || suggestionsBusy}
                      checked={checkedSuggestions.has(s.device_id)}
                      onChange={(e) => {
                        setCheckedSuggestions((prev) => {
                          const next = new Set(prev)
                          if (e.target.checked) next.add(s.device_id)
                          else next.delete(s.device_id)
                          return next
                        })
                      }}
                      aria-label={`Apply suggested class ${s.suggested_asset_class} to ${s.ip}`}
                    />
                    <span className="font-mono">{s.ip}</span>
                    {s.hostname && <span className="text-slate-500">{s.hostname}</span>}
                    <span>
                      Suggested: <strong>{s.suggested_asset_class}</strong>
                      {s.suggested_confidence != null ? ` (${Math.round(s.suggested_confidence * 100)}%)` : ''}
                    </span>
                    <span className="text-slate-500">Type: {s.device_type || 'unknown'}</span>
                    {s.agrees ? (
                      <span className="rounded bg-teal-100 px-1.5 py-0.5 text-xs text-teal-800 dark:bg-teal-900 dark:text-teal-200">Agrees with device type</span>
                    ) : (
                      <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-800 dark:bg-amber-900 dark:text-amber-200">Does not agree — left unclassified</span>
                    )}
                  </li>
                ))}
              </ul>
              <div className="mt-3">
                <Button onClick={applyCheckedSuggestions} disabled={suggestionsBusy || checkedSuggestions.size === 0}>
                  {suggestionsBusy ? 'Applying…' : `Apply ${checkedSuggestions.size} selected`}
                </Button>
              </div>
            </>
          )}
        </div>
      )}
      {selectedIds.size > 0 && canSelect && (
        <LifecycleBar
          count={selectedIds.size}
          onArchive={canArchive && tab === 'active' ? bulkArchive : undefined}
          archiveLabel="Archive"
          onDelete={isSuperadmin && canDelete ? () => setBulkDeleting(true) : undefined}
          onClear={() => { setSelectedIds(new Set()); setSelectedIps({}); setFullySelectedGroups(new Set()); setAllMatchingSelected(false) }}
          busy={bulkBusy || lifecycleBusy}
          matchingTotal={total}
          allMatchingSelected={allMatchingSelected}
          matchingNoun="devices"
          extra={
            <>
              {canRescan && (
                <Button onClick={rescanSelected} disabled={bulkBusy}>
                  {bulkBusy ? 'Starting rescan…' : `Rescan ${selectedIds.size} selected`}
                </Button>
              )}
              {canEdit && (
                <Button variant="secondary" onClick={trustSelected} disabled={bulkBusy}>
                  {bulkBusy ? 'Marking trusted…' : `Mark ${selectedIds.size} selected trusted`}
                </Button>
              )}
              {/* A10: bulk classify — class and/or tags for the selection. */}
              {canEdit && (
                <span className="flex flex-wrap items-center gap-2">
                  <select aria-label="Bulk classify: asset class" className="rounded-lg border border-slate-300 bg-white px-2 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" value={bulkClass} onChange={(e) => setBulkClass(e.target.value)}>
                    <option value="">Keep class</option>
                    {assetClasses.map((c) => (
                      <option key={c.id} value={c.name}>{c.name}</option>
                    ))}
                  </select>
                  <input aria-label="Bulk classify: tags to add" className="w-40 rounded-lg border border-slate-300 bg-white px-2 py-2 text-sm dark:border-slate-600 dark:bg-slate-800" placeholder="Add tags, comma-separated" value={bulkTags} onChange={(e) => setBulkTags(e.target.value)} />
                  <Button variant="secondary" onClick={classifySelected} disabled={bulkBusy}>
                    {bulkBusy ? 'Classifying…' : `Classify ${selectedIds.size} selected`}
                  </Button>
                </span>
              )}
            </>
          }
        />
      )}
      {canDelete && !isSuperadmin && selectedIds.size > 0 && (
        <p className="mb-4 text-xs text-slate-500 dark:text-slate-400">
          Bulk delete is superadmin-only — you can still delete devices one at a time. Ask a superadmin to delete many at once.
        </p>
      )}
      {canSelect && total > devices.length && !loading && !error && (
        <div className="mb-2 flex flex-wrap items-center gap-2 text-sm text-slate-500 dark:text-slate-400">
          <span>{total} devices match — {devices.length} on this page.</span>
          <Button variant="secondary" onClick={selectAllMatching} disabled={bulkBusy}>
            {bulkBusy ? 'Selecting…' : `Select all ${total} matching (all pages)`}
          </Button>
        </div>
      )}
      {error ? (
        <ErrorBox message={error} onRetry={load} />
      ) : loading ? (
        <Skeleton className="h-64" />
      ) : devices.length === 0 ? (
        <Card>
          <EmptyState
            title={tab === 'archived' ? 'No archived devices' : 'No devices found'}
            sub={tab === 'archived' ? 'Archived devices will appear here.' : filtersActive ? 'No devices match the current filters.' : 'Run a scan to discover hosts, or adjust your filters.'}
            action={tab === 'archived' ? undefined : filtersActive ? <Button variant="secondary" onClick={clearFilters}>Clear filters</Button> : undefined}
          />
        </Card>
      ) : (
        <Card>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-slate-200 text-left text-xs uppercase tracking-wide text-slate-500 dark:border-slate-800">
                  {canSelect && (
                    <th className="px-4 py-3">
                      <input
                        type="checkbox"
                        aria-label="Select all devices on this page"
                        checked={allPageSelected}
                        onChange={toggleSelectPage}
                      />
                    </th>
                  )}
                  {visibleColumns.map((c) => (
                    <th key={c} className={cellPad}>{columnLabel(c)}</th>
                  ))}
                  <th className={cellPad}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => {
                  const id = String(d.id)
                  const isExpanded = expandedId === id
                  const detail = details[id]
                  return (
                    <Fragment key={id}>
                      <tr
                        onClick={() => navigate(`/devices/${d.id}`)}
                        className="cursor-pointer border-b border-slate-100 last:border-0 hover:bg-teal-50 dark:border-slate-800 dark:hover:bg-teal-950"
                      >
                        {canSelect && (
                          <td className={cellPad} onClick={(e) => e.stopPropagation()}>
                            <input
                              type="checkbox"
                              aria-label={`Select ${d.ip}`}
                              checked={selectedIds.has(id)}
                              onChange={() => toggleSelect(id)}
                            />
                          </td>
                        )}
                        {visibleColumns.map((c) => renderCell(d, c))}
                        <td className={cellPad} onClick={(e) => e.stopPropagation()}>
                          <div className="flex flex-wrap gap-1">
                            <Button variant="secondary" onClick={() => toggleExpand(d)} aria-expanded={isExpanded}>
                              {isExpanded ? 'Hide' : 'Details'}
                            </Button>
                            {canRescan && (
                              <Button
                                variant="secondary"
                                onClick={() => rescanDevice(d)}
                                disabled={rescanning.has(id)}
                              >
                                {rescanning.has(id) ? 'Scanning…' : 'Rescan'}
                              </Button>
                            )}
                            {canEdit && d.trusted === false && (
                              <Button variant="secondary" onClick={() => trustOne(d)}>
                                Mark trusted
                              </Button>
                            )}
                            {canEdit && <Button variant="secondary" onClick={() => openEdit(d)}>Edit</Button>}
                            {canArchive && (
                              <Button variant="secondary" onClick={() => archiveOne(d)}>
                                {tab === 'archived' ? 'Restore' : 'Archive'}
                              </Button>
                            )}
                            {canDelete && (
                              <Button variant="danger" onClick={() => setDeleting(d)}>Delete</Button>
                            )}
                          </div>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr key={`${id}-detail`} className="border-b border-slate-100 bg-slate-50 dark:border-slate-800 dark:bg-slate-800/50">
                          <td colSpan={visibleColumns.length + (canSelect ? 1 : 0) + 1} className="px-4 py-4">
                            {detail?.loading ? (
                              <div className="flex items-center gap-2 text-sm text-slate-500"><Spinner /> Loading ports and history…</div>
                            ) : detail?.error ? (
                              <ErrorBox message={detail.error} onRetry={() => loadDetail(d)} />
                            ) : detail ? (
                              <>
                              <div className="grid gap-4 lg:grid-cols-2">
                                <div>
                                  <h4 className="text-sm font-semibold">Ports &amp; services ({detail.ports.length})</h4>
                                  {detail.ports.length ? (
                                    <ul className="mt-2 space-y-1 text-sm">
                                      {detail.ports.map((p, i) => (
                                        <li key={p.id ? String(p.id) : i} className="flex flex-wrap items-center gap-2">
                                          <span className="font-mono font-medium">{p.port}/{p.protocol}</span>
                                          <Badge color={statusColor(p.state)}>{p.state}</Badge>
                                          <span>{p.service_name || '—'}</span>
                                          <span className="text-xs text-slate-500">
                                            {[p.service_product, p.service_version].filter(Boolean).join(' ')}
                                          </span>
                                        </li>
                                      ))}
                                    </ul>
                                  ) : (
                                    <p className="mt-2 text-sm text-slate-500">No ports recorded for this host.</p>
                                  )}
                                </div>
                                <div>
                                  <h4 className="text-sm font-semibold">Recent history</h4>
                                  {detail.history.length ? (
                                    <ul className="mt-2 space-y-2 text-sm">
                                      {detail.history.map((h, i) => (
                                        <li key={h.id ? String(h.id) : i}>
                                          <p className="font-medium">
                                            {h.event_type}{h.port ? ` — port ${h.port}${h.protocol ? `/${h.protocol}` : ''}` : ''}
                                          </p>
                                          <p className="text-slate-500 dark:text-slate-400">{h.description}</p>
                                          <p className="text-xs text-slate-500">{formatDateTime(h.created_at)}</p>
                                        </li>
                                      ))}
                                    </ul>
                                  ) : (
                                    <p className="mt-2 text-sm text-slate-500">No history yet — changes detected by future scans will appear here.</p>
                                  )}
                                  {d.notes && (
                                    <p className="mt-3 text-sm"><span className="font-medium">Notes: </span>{d.notes}</p>
                                  )}
                                  <div className="mt-3 flex gap-2">
                                    <Button variant="secondary" onClick={() => navigate(`/devices/${d.id}`)}>Open host detail</Button>
                                    {canEdit && <Button variant="secondary" onClick={() => openEdit(d)}>Edit notes / tags</Button>}
                                  </div>
                                </div>
                              </div>
                              <div className="mt-4 border-t border-slate-200 pt-4 dark:border-slate-700">
                                <h4 className="text-sm font-semibold">
                                  Vulnerabilities
                                  {detail.findingsSummary && detail.findingsSummary.total > 0 && (
                                    <span className="ml-2 align-middle">
                                      <SeverityBadge severity={worstSeverity(detail.findingsSummary) || 'info'} />
                                    </span>
                                  )}
                                </h4>
                                {detail.findingsSummary ? (
                                  detail.findingsSummary.total > 0 ? (
                                    <div className="mt-3">
                                      <FindingsSummaryCards summary={detail.findingsSummary} extraParams={{ device_id: id }} />
                                    </div>
                                  ) : (
                                    <p className="mt-2 text-sm text-slate-500">No vulnerability findings for this host.</p>
                                  )
                                ) : (
                                  <p className="mt-2 text-sm text-slate-500">Vulnerability totals unavailable for this host.</p>
                                )}
                                <div className="mt-3">
                                  <Link to={`/vulnerabilities?device_id=${id}`} className="text-sm font-medium text-teal-600 hover:underline">
                                    View findings
                                  </Link>
                                </div>
                              </div>
                              </>
                            ) : null}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
          <Pagination page={page} pageSize={pageSize} total={total} onPage={setPage} />
        </Card>
      )}

      <Modal open={!!editing} onClose={() => setEditing(null)} title={`Edit ${editing?.ip || ''}`}>
        <Field label="Asset class" htmlFor="dev-class" hint="One class per device; set by hand here (never overridden by later scans). Blank = Unclassified.">
          <select id="dev-class" className={inputCls} value={editClass} onChange={(e) => setEditClass(e.target.value)}>
            <option value="">Unclassified</option>
            {assetClasses.map((c) => (
              <option key={c.id} value={c.name}>{c.name}</option>
            ))}
          </select>
        </Field>
        {editing?.suggested_asset_class && !editing.asset_class && (
          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm dark:border-slate-700 dark:bg-slate-800">
            <span>
              Suggested by the last scan: <strong>{editing.suggested_asset_class}</strong>
              {editing.suggested_confidence != null ? ` (${Math.round(editing.suggested_confidence * 100)}% confident)` : ''}
            </span>
            <Button variant="secondary" onClick={acceptSuggestion}>Accept suggestion</Button>
          </div>
        )}
        <Field label="Device type" htmlFor="dev-type" hint="Used for grouping by device type; blank = Unclassified">
          <select id="dev-type" className={inputCls} value={editType} onChange={(e) => setEditType(e.target.value)}>
            <option value="">Unclassified</option>
            {DEVICE_TYPES.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>
        </Field>
        <Field label="Notes" htmlFor="dev-notes">
          <textarea id="dev-notes" className={`${inputCls} min-h-20`} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="Notes about this device…" />
        </Field>
        <Field label="Tags" htmlFor="dev-tags" hint="Comma-separated, e.g. server, dmz, critical">
          <input id="dev-tags" className={inputCls} value={tags} onChange={(e) => setTags(e.target.value)} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={() => setEditing(null)}>Cancel</Button>
          <Button onClick={saveEdit}>Save</Button>
        </div>
      </Modal>

      <ConfirmDialog
        open={!!deleting}
        onClose={() => setDeleting(null)}
        onConfirm={removeOne}
        title="Delete device?"
        message={`Delete device ${deleting?.ip}${deleting?.hostname ? ` (${deleting.hostname})` : ''}? This also deletes its ports, services, findings and history. This is permanent.`}
      />
      <ConfirmDialog
        open={bulkDeleting}
        onClose={() => setBulkDeleting(false)}
        onConfirm={bulkDelete}
        title="Delete devices?"
        message={
          allMatchingSelected
            ? `Delete all ${selectedIds.size} devices matching the current filters? This also deletes their ports, services, findings and history. This is permanent.`
            : `Delete ${selectedIds.size} selected device${selectedIds.size === 1 ? '' : 's'}? This also deletes their ports, services, findings and history. This is permanent.`
        }
        requireType="DELETE"
        requireTypeHint={`Type DELETE to permanently delete ${selectedIds.size} device${selectedIds.size === 1 ? '' : 's'}.`}
      />
      <ConfirmDialog
        open={purgeOpen}
        onClose={() => setPurgeOpen(false)}
        onConfirm={runPurge}
        title="Purge devices?"
        message={purgeDescription()}
        confirmLabel="Purge"
        requireType={purgeNeedsTyping() ? 'PURGE' : undefined}
        requireTypeHint="Purging with no filters deletes every device. Type PURGE to confirm."
      />
    </div>
  )
}

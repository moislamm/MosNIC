import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { api, listEngines, type EngineInfo } from '../api/client'
import { fetchMyAvatarUrl } from '../api/dashboard'
import type { AppVersionInfo } from '../api/types'
import GlobalSearch from './GlobalSearch'

const iconPaths: Record<string, string> = {
  dashboard: 'M3 12l9-9 9 9M5 10v10h5v-6h4v6h5V10',
  scan: 'M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z',
  live: 'M13 2L3 14h7l-1 8 10-12h-7l1-8z',
  history: 'M12 8v4l3 3M21 12a9 9 0 11-9-9 9 9 0 019 9z',
  inventory: 'M5 12h14M5 12a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v4a2 2 0 01-2 2M5 12a2 2 0 00-2 2v4a2 2 0 002 2h14a2 2 0 002-2v-4a2 2 0 00-2-2',
  ports: 'M8 9l3 3-3 3M13 15h3M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  services: 'M4 7h16M4 12h16M4 17h10',
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM12 8v4M12 15h.01',
  reports: 'M9 17v-6M15 17V7M3 21h18M5 3h14',
  schedules: 'M8 7V3M16 7V3M3 11h18M5 5h14a2 2 0 012 2v14a2 2 0 01-2 2H5a2 2 0 01-2-2V7a2 2 0 012-2z',
  profiles: 'M12 3l2.4 4.9 5.4.8-3.9 3.8.9 5.4-4.8-2.5-4.8 2.5.9-5.4L4.2 8.7l5.4-.8L12 3z',
  bell: 'M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9M10.3 21a2 2 0 003.4 0',
  users: 'M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2M9 11a4 4 0 100-8 4 4 0 000 8zM23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75',
  logs: 'M4 6h16M4 12h16M4 18h10',
  settings: 'M12 15a3 3 0 100-6 3 3 0 000 6zM19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H3a2 2 0 110-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33H9a1.65 1.65 0 001-1.51V3a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V9a1.65 1.65 0 001.51 1H21a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z',
  health: 'M22 12h-4l-3 9L9 3l-3 9H2',
  update: 'M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M7 10l5 5 5-5M12 15V3',
  topology: 'M12 3a2 2 0 100 4 2 2 0 000-4zM5 21a2 2 0 100-4 2 2 0 000 4zM19 21a2 2 0 100-4 2 2 0 000 4zM12 7v3M12 10l-5.5 6M12 10l5.5 6',
  tags: 'M20.59 13.41l-7.17 7.17a2 2 0 01-2.83 0L2 12V2h10l8.59 8.59a2 2 0 010 2.82zM7 7h.01',
}

function Icon({ name, className = 'h-5 w-5' }: { name: string; className?: string }) {
  return (
    <svg className={className} fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={iconPaths[name] || iconPaths.dashboard} />
    </svg>
  )
}

export const NAV_ITEMS: { to: string; label: string; icon: string; perm: string; adminOnly?: boolean; hideWhenOff?: string; desc?: string; subgroup?: string }[] = [
  { to: '/', label: 'Dashboard', icon: 'dashboard', perm: 'dashboard.view' },
  { to: '/scans/new', label: 'New Scan', icon: 'scan', perm: 'scans.create' },
  { to: '/scans', label: 'Live Scans', icon: 'live', perm: 'scans.view' },
  { to: '/history', label: 'Scan History', icon: 'history', perm: 'scans.view' },
  { to: '/inventory', label: 'Inventory', icon: 'inventory', perm: 'inventory.view' },
  { to: '/tags', label: 'Tags & classes', icon: 'tags', perm: 'inventory.view' },
  { to: '/ports', label: 'Port Explorer', icon: 'ports', perm: 'inventory.view' },
  { to: '/services', label: 'Service Discovery', icon: 'services', perm: 'inventory.view' },
  { to: '/timeline', label: 'Timeline', icon: 'history', perm: 'inventory.view' },
  { to: '/topology', label: 'Topology', icon: 'topology', perm: 'inventory.view' },
  { to: '/vulnerabilities', label: 'Vulnerabilities', icon: 'shield', perm: 'findings.view' },
  { to: '/exposure', label: 'External Exposure', icon: 'shield', perm: 'findings.view' },
  // 1.10.0 engines (Discovery group): one page per engine, each
  // guarded by its own <engine>.view permission.
  // 1.17.3: Nmap has no engine page of its own — it IS the New Scan
  // flow, so /nmap renders the same NewScan component (see App.tsx).
  // The thirteen engine rows carry a one-line desc + a subgroup
  // heading (five subgroups, brief §3.5); desc/subgroup sit AFTER
  // perm/hideWhenOff on the same line so the parity test's
  // to/label regex keeps parsing the row.
  { to: '/nmap', label: 'Nmap', icon: 'scan', perm: 'scans.create', desc: 'Port and service scan — the thorough one, host by host', subgroup: 'Port scanning' },
  { to: '/harvester', label: 'theHarvester', icon: 'scan', perm: 'harvester.view', desc: 'Gathers emails, names and hosts about a domain from public sources', subgroup: 'DNS & domains' },
  { to: '/masscan', label: 'Masscan', icon: 'ports', perm: 'masscan.view', desc: 'Very fast port scan — whole subnets in seconds', subgroup: 'Port scanning' },
  { to: '/amass', label: 'Amass', icon: 'topology', perm: 'amass.view', desc: 'Finds subdomains and maps the attack surface of an organisation', subgroup: 'DNS & domains' },
  { to: '/whatweb', label: 'WhatWeb', icon: 'services', perm: 'whatweb.view', desc: 'Identifies what a website is built with', subgroup: 'Web' },
  { to: '/nikto', label: 'Nikto', icon: 'shield', perm: 'nikto.view', desc: 'Checks a web server for known problems', subgroup: 'Web' },
  { to: '/gobuster', label: 'Gobuster', icon: 'scan', perm: 'gobuster.view', desc: 'Finds hidden files, folders and subdomains on a website', subgroup: 'Web' },
  { to: '/ffuf', label: 'ffuf', icon: 'scan', perm: 'ffuf.view', desc: 'Fast web fuzzer — finds hidden pages and parameters', subgroup: 'Web' },
  { to: '/snmp', label: 'SNMP', icon: 'health', perm: 'snmp.view', desc: 'Reads device details over SNMP', subgroup: 'Network' },
  { to: '/zmap', label: 'ZMap', icon: 'ports', perm: 'zmap.view', desc: 'One port across whole networks, very fast', subgroup: 'Port scanning' },
  // 1.14.0 engine pack: the nav entry HIDES when the engine is off
  // (the Master Scan pattern, brief §1) — deliberately different
  // from the nine 1.10.0 engines above, whose entries stay visible
  // with a disabled banner (the user has not decided those yet).
  // `hideWhenOff` names the engine slug; Layout reads GET /engines.
  { to: '/prowler', label: 'Prowler', icon: 'shield', perm: 'prowler.view', hideWhenOff: 'prowler', desc: 'Checks cloud accounts for misconfiguration — AWS, Azure and GCP, read-only', subgroup: 'Cloud' },
  { to: '/massdns', label: 'massdns', icon: 'services', perm: 'massdns.view', hideWhenOff: 'massdns', desc: 'Resolves thousands of names to IP addresses at once', subgroup: 'DNS & domains' },
  { to: '/subfinder', label: 'subfinder', icon: 'topology', perm: 'subfinder.view', hideWhenOff: 'subfinder', desc: 'Finds subdomains from public sources, without touching the target', subgroup: 'DNS & domains' },
  { to: '/reports', label: 'Reports', icon: 'reports', perm: 'reports.view' },
  { to: '/reports/branding', label: 'Report Branding', icon: 'reports', perm: 'reports.view' },
  { to: '/reports/scheduled', label: 'Scheduled Reports', icon: 'reports', perm: 'reports.view' },
  { to: '/integrations', label: 'API', icon: 'settings', perm: 'dashboard.view' },
  { to: '/netbox', label: 'NetBox', icon: 'inventory', perm: 'inventory.view' },
  // 1.10.7 ARP sync: hidden when the user lacks arpsync.view (the
  // nav follows the permission, unlike the 1.10.0 engine toggle
  // deviation — the toggle-off question is still open for engines
  // and is not decided here).
  { to: '/arp-sync', label: 'ARP sync', icon: 'health', perm: 'arpsync.view' },
  // 1.12.0 syslog / SIEM: same pattern — hidden without syslog.view.
  { to: '/syslog', label: 'Syslog / SIEM', icon: 'logs', perm: 'syslog.view' },
  { to: '/schedules', label: 'Scheduled Scans', icon: 'schedules', perm: 'schedules.manage' },
  { to: '/profiles', label: 'Scan Profiles', icon: 'profiles', perm: 'profiles.manage' },
  { to: '/notifications', label: 'Notifications', icon: 'bell', perm: 'notifications.manage' },
  { to: '/users', label: 'User Management', icon: 'users', perm: 'users.view' },
  { to: '/roles', label: 'Roles', icon: 'shield', perm: 'roles.manage' },
  { to: '/logs', label: 'System Logs', icon: 'logs', perm: 'audit.view' },
  { to: '/settings', label: 'System settings', icon: 'settings', perm: 'settings.view' },
  { to: '/my-settings', label: 'My settings', icon: 'settings', perm: 'dashboard.view' },
  { to: '/health', label: 'System Health', icon: 'health', perm: 'system.view' },
  { to: '/updates', label: 'Updates', icon: 'update', perm: 'updates.manage', adminOnly: true },
]

// Sidebar groups. Dashboard stays top-level and ungrouped; every other
// NAV_ITEMS entry belongs to exactly one group, except "My settings",
// which is top-level with the Dashboard (42 items total: 2 top-level +
// 5 + 23 + 3 + 7 + 2 — the groups below cover 40 of them). Routes,
// labels, icons and permissions all come from NAV_ITEMS — groups only
// decide ordering and grouping, so no page can be orphaned by a
// grouping change. Judgement calls:
// - "Port/service discovery under one heading": Port Explorer and Service
//   Discovery sit in Discovery alongside the other discovery pages
//   (Inventory, Topology, Timeline, Vulnerabilities, External Exposure)
//   rather than a tiny two-item group of their own.
// - Vulnerabilities / External Exposure are discovery outputs, so they
//   live in Discovery, not Reports.
// - API (was Integrations) needs only dashboard.view, so it sits in
//   Administration with the other admin pages rather than System.
// - 1.17.3: NetBox + ARP sync moved to Discovery (they are discovery
//   outputs/sources, not admin); the engine paths below are ordered
//   by subgroup — Port scanning, DNS & domains, Web, Network, Cloud —
//   and the subgroup headings are produced by that order, not by a
//   second data structure (see renderNav).
// - "My settings" is top-level, not in Administration: it is every
//   user's own page (dashboard.view), while "System settings" stays in
//   Administration (settings.view, superadmin-only in practice).
const NAV_GROUP_DEFS: { id: string; label: string; icon: string; paths: string[] }[] = [
  { id: 'scans', label: 'Scans', icon: 'scan', paths: ['/scans/new', '/scans', '/history', '/profiles', '/schedules'] },
  { id: 'discovery', label: 'Discovery', icon: 'inventory', paths: ['/inventory', '/tags', '/topology', '/timeline', '/ports', '/services', '/vulnerabilities', '/exposure', '/netbox', '/arp-sync', '/nmap', '/masscan', '/zmap', '/amass', '/subfinder', '/massdns', '/harvester', '/whatweb', '/nikto', '/gobuster', '/ffuf', '/snmp', '/prowler'] },
  { id: 'reports', label: 'Reports', icon: 'reports', paths: ['/reports', '/reports/branding', '/reports/scheduled'] },
  { id: 'admin', label: 'Administration', icon: 'settings', paths: ['/updates', '/notifications', '/users', '/roles', '/settings', '/integrations', '/syslog'] },
  { id: 'system', label: 'System', icon: 'health', paths: ['/logs', '/health'] },
]

export type NavGroup = { id: string; label: string; icon: string; items: typeof NAV_ITEMS }

export const NAV_GROUPS: NavGroup[] = NAV_GROUP_DEFS.map((g) => ({
  id: g.id,
  label: g.label,
  icon: g.icon,
  items: g.paths.map((p) => NAV_ITEMS.find((i) => i.to === p)!).filter(Boolean),
}))

// localStorage key for the remembered sidebar collapsed/expanded
// preference (a UI preference only — no account or scan data).
export const NAV_COLLAPSED_KEY = 'mosnic.navCollapsed'

/** Read the persisted sidebar preference. Defaults to expanded when
 *  nothing is stored or storage is unavailable/corrupt. Exported so
 *  the render test can exercise the same read path the component uses. */
export function readNavCollapsed(): boolean {
  try {
    return localStorage.getItem(NAV_COLLAPSED_KEY) === 'true'
  } catch {
    return false
  }
}

// localStorage key for remembered group open/closed state.
// 1.10.6: v2 key — the default flipped to CLOSED, so everyone
// starts with all groups collapsed (the old v1 key may hold "open"
// entries from before the change; they must not defeat the new
// default). A group holding the active route still auto-expands.
const NAV_GROUPS_KEY = 'mosnic_nav_groups_v2'

// Does this nav item cover the current route? Matches NavLink's default
// (non-`end`) prefix behaviour, so detail pages keep highlighting their
// parent list item (e.g. /scans/:id highlights Live Scans, /devices/:id
// highlights Inventory). '/' only ever matches itself.
function itemMatchesRoute(item: { to: string }, pathname: string): boolean {
  if (item.to === '/') return pathname === '/'
  return pathname === item.to || pathname.startsWith(item.to + '/')
}

function useTheme() {
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem('mosnic_theme')
    if (saved) return saved === 'dark'
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
  })
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
    localStorage.setItem('mosnic_theme', dark ? 'dark' : 'light')
  }, [dark])
  return { dark, toggle: () => setDark((d) => !d) }
}

export default function Layout() {
  const { user, logout, hasPermission, roleName, meLoaded, isAdmin } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const { dark, toggle } = useTheme()
  const [mobileOpen, setMobileOpen] = useState(false)
  // Collapsible desktop sidebar: remembered across reloads in
  // localStorage under NAV_COLLAPSED_KEY. Collapsed = icons only
  // (labels become title tooltips + aria-labels); expanded = full
  // labels. Mobile drawer is always expanded (it has no persisted
  // state and labels are needed at that width).
  const [navCollapsed, setNavCollapsed] = useState<boolean>(readNavCollapsed)
  useEffect(() => {
    try {
      localStorage.setItem(NAV_COLLAPSED_KEY, navCollapsed ? 'true' : 'false')
    } catch {
      // Storage unavailable (e.g. private mode): the preference is
      // simply not remembered; the toggle still works for the session.
    }
  }, [navCollapsed])
  // Collapsed groups are remembered in localStorage; groups default
  // to CLOSED (no stored entry = closed, 1.10.6 — the menu begins
  // fully collapsed and the user opens what they need). A group
  // holding the active route is always expanded, even if the user
  // previously collapsed it.
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>(() => {
    try {
      const saved = localStorage.getItem(NAV_GROUPS_KEY)
      if (saved) return JSON.parse(saved) as Record<string, boolean>
    } catch {
      // Corrupt/unavailable storage: fall back to all groups closed.
    }
    return {}
  })
  useEffect(() => {
    try {
      localStorage.setItem(NAV_GROUPS_KEY, JSON.stringify(openGroups))
    } catch {
      // Storage unavailable (e.g. private mode): collapse state is
      // simply not remembered; the nav still works.
    }
  }, [openGroups])
  const [version, setVersion] = useState<AppVersionInfo | null>(null)
  // 1.13.0: the signed-in user's avatar (blob URL, fetched with auth —
  // a plain <img src> cannot send the Bearer token). Null = initials
  // circle, as before. The sidebar / mobile top bar / login page keep
  // the brand /mo-icon.png (D5) — only this header chip shows the avatar.
  const [avatarUrl, setAvatarUrl] = useState<string | null>(null)
  useEffect(() => {
    let alive = true
    if (!user) {
      setAvatarUrl(null)
      return
    }
    fetchMyAvatarUrl()
      .then((url) => {
        if (alive) setAvatarUrl(url)
      })
      .catch(() => {
        if (alive) setAvatarUrl(null)
      })
    return () => {
      alive = false
    }
  }, [user])
  // App version for the sidebar footer: read once at login from
  // GET /upgrades/version; falls back to 'dev' when the endpoint is
  // not deployed yet — a failed call must never break the layout.
  useEffect(() => {
    let alive = true
    api
      .getVersion()
      .then((v) => {
        if (alive) setVersion(v)
      })
      .catch(() => {
        if (alive) setVersion(null)
      })
    return () => {
      alive = false
    }
  }, [])

  function onLogout() {
    logout()
    navigate('/login')
  }

  // Sidebar entries the user cannot use are hidden entirely. While
  // /auth/me is still loading, show the full nav rather than flashing
  // entries in and out (the route guards still enforce access). A group
  // is hidden entirely when all of its items are hidden.
  // 1.14.0: entries with hideWhenOff also hide while their engine is
  // toggled off (GET /engines, loaded once at login). While that
  // fetch is pending (null), show them — same no-flash principle.
  const [engineStates, setEngineStates] = useState<EngineInfo[] | null>(null)
  useEffect(() => {
    let alive = true
    listEngines()
      .then((rows) => { if (alive) setEngineStates(rows) })
      .catch(() => { if (alive) setEngineStates([]) })
    return () => { alive = false }
  }, [])
  const isVisible = (i: (typeof NAV_ITEMS)[number]) => {
    if (i.hideWhenOff && engineStates !== null) {
      const row = engineStates.find((e) => e.slug === i.hideWhenOff)
      if (row && !row.enabled) return false
    }
    return !meLoaded || hasPermission(i.perm) || (i.adminOnly === true && isAdmin)
  }
  const dashboardItem = NAV_ITEMS.find((i) => i.to === '/')!
  const visibleGroups = NAV_GROUPS.map((g) => ({ ...g, items: g.items.filter(isVisible) })).filter((g) => g.items.length > 0)
  // Top-level items that belong to no group (currently just "My
  // settings"): rendered right after the Dashboard, before the
  // groups, so a page is never orphaned by being left out of every
  // group definition.
  const groupedPaths = new Set(NAV_GROUPS.flatMap((g) => g.items.map((i) => i.to)))
  const topLevelItems = NAV_ITEMS.filter((i) => i.to !== '/' && !groupedPaths.has(i.to)).filter(isVisible)

  function toggleGroup(id: string) {
    setOpenGroups((prev) => ({ ...prev, [id]: !(prev[id] ?? false) }))
  }

  function renderNavItem(item: (typeof NAV_ITEMS)[number], indented: boolean, collapsed: boolean) {
    // 1.17.3: an engine's one-line desc rides in the collapsed
    // tooltip so the item stays identifiable with icons only.
    const fullLabel = item.desc ? `${item.label} — ${item.desc}` : item.label
    if (collapsed) {
      // Icons only: the label survives as a hover tooltip (title) and
      // as the accessible name (aria-label), so the item stays
      // identifiable and screen-reader usable with no visible text.
      // Active highlighting is the same bg tint as in expanded mode.
      return (
        <NavLink
          key={item.to}
          to={item.to}
          end={item.to === '/'}
          onClick={() => setMobileOpen(false)}
          title={fullLabel}
          aria-label={fullLabel}
          className={({ isActive }) =>
            `flex items-center justify-center rounded-lg p-2 transition-colors ${
              isActive
                ? 'bg-teal-600/15 text-teal-700 dark:bg-teal-500/15 dark:text-teal-300'
                : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
            }`
          }
        >
          <Icon name={item.icon} />
        </NavLink>
      )
    }
    return (
      <NavLink
        key={item.to}
        to={item.to}
        end={item.to === '/'}
        onClick={() => setMobileOpen(false)}
        className={({ isActive }) =>
          `flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${indented ? 'ml-4' : ''} ${
            isActive
              ? 'bg-teal-600/15 text-teal-700 dark:bg-teal-500/15 dark:text-teal-300'
              : 'text-slate-600 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
          }`
        }
      >
        <Icon name={item.icon} className="h-5 w-5 shrink-0" />
        <span className="min-w-0">
          <span className="block truncate">{item.label}</span>
          {item.desc && (
            <span className="block truncate text-xs font-normal text-slate-500 dark:text-slate-400">{item.desc}</span>
          )}
        </span>
      </NavLink>
    )
  }

  // `collapsed` is a parameter (not the component state) because the
  // mobile drawer reuses this nav always expanded, while the desktop
  // sidebar passes the persisted preference.
  function renderNav(collapsed: boolean) {
    return (
      <nav className="flex flex-col gap-1 px-3 py-4" aria-label="Main navigation">
        {isVisible(dashboardItem) && renderNavItem(dashboardItem, false, collapsed)}
        {topLevelItems.map((item) => renderNavItem(item, false, collapsed))}
        {visibleGroups.map((group) => {
          // 1.10.6: closed unless explicitly stored open — EXCEPT the
          // group holding the active route, which always expands so
          // the user can see where they are. On first load (Dashboard
          // is top-level, in no group) every group starts collapsed.
          const isOpen = openGroups[group.id] === true || group.items.some((i) => itemMatchesRoute(i, location.pathname))
          const groupHasActive = group.items.some((i) => itemMatchesRoute(i, location.pathname))
          return (
            <div key={group.id} className="mt-2 first:mt-0">
              <button
                type="button"
                onClick={() => toggleGroup(group.id)}
                aria-expanded={isOpen}
                aria-label={`${group.label} group`}
                title={collapsed ? `${group.label} — ${isOpen ? 'collapse group' : 'expand group'}` : undefined}
                className={`flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-xs font-semibold uppercase tracking-wider transition-colors ${
                  collapsed ? 'justify-center px-0' : ''
                } ${
                  groupHasActive
                    ? 'text-teal-700 dark:text-teal-300'
                    : 'text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white'
                }`}
              >
                <Icon name={group.icon} className="h-4 w-4" />
                {!collapsed && (
                  <>
                    <span className="flex-1">{group.label}</span>
                    <svg
                      className={`h-4 w-4 shrink-0 transition-transform ${isOpen ? 'rotate-90' : ''}`}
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
                  </>
                )}
              </button>
              {isOpen && (
                <div className="mt-1 flex flex-col gap-1">
                  {group.items.map((item, idx) => {
                    // 1.17.3: subgroup headings are visual only — a
                    // heading is emitted whenever the subgroup changes
                    // between consecutive (visible) items, so the
                    // headings come from the NAV_GROUP_DEFS order.
                    // Collapsed (icons only) hides them like labels.
                    const prevSubgroup = idx > 0 ? group.items[idx - 1].subgroup : undefined
                    const showSubgroup = !collapsed && item.subgroup && item.subgroup !== prevSubgroup
                    return (
                      <Fragment key={item.to}>
                        {showSubgroup && (
                          <div className="ml-4 mt-2 px-3 text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                            {item.subgroup}
                          </div>
                        )}
                        {renderNavItem(item, true, collapsed)}
                      </Fragment>
                    )
                  })}
                </div>
              )}
            </div>
          )
        })}
      </nav>
    )
  }

  return (
    <div className="flex min-h-screen">
      {/* Desktop sidebar — collapses to icons only (w-[4.25rem]) and
          back to full labels (w-64). The aside is shrink-0 in a flex
          row and the content column is min-w-0 flex-1, so the main
          area reflows when the width changes: no overlap and no
          horizontal scroll is introduced at desktop widths.
          1.10.6: sticky top-0 h-screen — the sidebar is viewport
          height and scrolls INDEPENDENTLY of the main screen (its
          inner nav div is overflow-y-auto); before this the aside
          grew with the page and the whole page scrolled as one. */}
      <aside
        id="mosnic-sidebar"
        className={`sticky top-0 hidden h-screen shrink-0 flex-col overflow-hidden border-r border-slate-200 bg-white transition-[width] duration-200 ease-in-out dark:border-slate-800 dark:bg-slate-900 lg:flex ${
          navCollapsed ? 'w-[4.25rem]' : 'w-64'
        }`}
      >
        <div className={`border-b border-slate-200 py-4 dark:border-slate-800 ${navCollapsed ? 'px-0' : 'px-5'}`}>
          <div className={`flex items-center gap-2 ${navCollapsed ? 'justify-center' : ''}`}>
            <img src="/mo-icon.png" alt="Mo" title={navCollapsed ? "MosNIC — Mo's Network Intelligence Centre" : undefined} className="h-9 w-9 shrink-0 rounded-full object-cover ring-1 ring-slate-200 dark:ring-slate-700" />
            {!navCollapsed && (
              <div>
                <p className="text-base font-bold leading-tight">MosNIC</p>
                <p className="text-[11px] leading-tight text-slate-500 dark:text-slate-400">Mo's Network Intelligence Centre</p>
              </div>
            )}
          </div>
        </div>
        <div className="flex-1 overflow-y-auto">{renderNav(navCollapsed)}</div>
        <div className="border-t border-slate-200 px-3 py-3 dark:border-slate-800">
          <button
            type="button"
            onClick={() => setNavCollapsed((c) => !c)}
            aria-expanded={!navCollapsed}
            aria-controls="mosnic-sidebar"
            aria-label={navCollapsed ? 'Expand navigation menu' : 'Collapse navigation menu'}
            title={navCollapsed ? 'Expand menu' : 'Collapse menu'}
            className={`flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium text-slate-600 transition-colors hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white ${
              navCollapsed ? 'justify-center px-0' : ''
            }`}
          >
            <svg
              className="h-5 w-5 shrink-0"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
              strokeWidth={2}
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              {navCollapsed ? <path d="M9 6l6 6-6 6" /> : <path d="M15 6l-6 6 6 6" />}
            </svg>
            {!navCollapsed && <span>Collapse menu</span>}
          </button>
          {!navCollapsed && (
            <div className="mt-2 px-3 text-xs text-slate-500 dark:text-slate-400">
              <p>Mo's network intelligence</p>
              <p
                className="mt-1"
                title={
                  version?.alembic_revision ?? version?.alembic_head
                    ? `Alembic revision ${version?.alembic_revision ?? version?.alembic_head}${version?.deployed_at ? ` · Deployed ${version.deployed_at}` : ''}`
                    : 'App version — Alembic revision unknown (upgrades API may not be deployed yet)'
                }
              >
                v{version?.version ?? 'dev'}
              </p>
            </div>
          )}
        </div>
      </aside>

      {/* Mobile sidebar — always expanded; the collapse preference
          is a desktop concern only. */}
      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden">
          <div className="absolute inset-0 bg-black/50" onClick={() => setMobileOpen(false)} />
          <aside className="absolute left-0 top-0 h-full w-64 overflow-y-auto bg-white dark:bg-slate-900">{renderNav(false)}</aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-slate-200 bg-white/90 px-4 py-3 backdrop-blur dark:border-slate-800 dark:bg-slate-900/90">
          <button className="rounded-lg p-2 hover:bg-slate-100 dark:hover:bg-slate-800 lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open menu">
            <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <img src="/mo-icon.png" alt="Mo" className="h-7 w-7 shrink-0 rounded-full object-cover lg:hidden" />
            <p className="truncate text-sm font-semibold">Network Operations Centre</p>
          </div>
          {/* 1.17.0 global search: one field, top-right, on every page. */}
          <GlobalSearch />
          <button
            onClick={toggle}
            className="rounded-lg p-2 text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
            aria-label={dark ? 'Switch to light mode' : 'Switch to dark mode'}
            title={dark ? 'Light mode' : 'Dark mode'}
          >
            {dark ? (
              <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.36 6.36l-.71-.71M6.34 6.34l-.71-.71m12.02 0l-.71.71M6.34 17.66l-.71.71M16 12a4 4 0 11-8 0 4 4 0 018 0z" />
              </svg>
            ) : (
              <svg className="h-5 w-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
                <path strokeLinecap="round" strokeLinejoin="round" d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z" />
              </svg>
            )}
          </button>
          {/* 1.13.0: the identity chip is a link to /profile (D5 — the
              sidebar brand icon stays /mo-icon.png and is not a link). */}
          <Link
            to="/profile"
            className="flex items-center gap-2 rounded-lg border border-slate-200 px-3 py-1.5 hover:bg-slate-100 dark:border-slate-700 dark:hover:bg-slate-800"
            aria-label="Your profile"
            title="Your profile"
          >
            {avatarUrl ? (
              <img src={avatarUrl} alt="" className="h-7 w-7 rounded-full object-cover" />
            ) : (
              <span className="flex h-7 w-7 items-center justify-center rounded-full bg-teal-600 text-xs font-bold text-white">
                {(user?.username || 'U').slice(0, 1).toUpperCase()}
              </span>
            )}
            <span className="hidden text-sm sm:block">
              <span className="block font-medium leading-tight">{user?.display_name || user?.username || 'User'}</span>
              <span className="block text-xs capitalize leading-tight text-slate-500 dark:text-slate-400">{roleName || 'user'}</span>
            </span>
          </Link>
          <button onClick={onLogout} className="rounded-lg bg-slate-200 px-3 py-2 text-sm font-medium hover:bg-slate-300 dark:bg-slate-700 dark:hover:bg-slate-600">
            Logout
          </button>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6">
          <Outlet />
        </main>
      </div>
    </div>
  )
}

export function PageHeader({ title, sub, actions }: { title: string; sub?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">{title}</h1>
        {sub && <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{sub}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  )
}

import { Suspense, lazy, useEffect, useState, type ComponentType, type ReactElement } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import Layout from './components/Layout'
import { ErrorBoundary } from './components/ErrorBoundary'
import { RequirePermission } from './components/Access'
import { useAuth } from './context/AuthContext'
import { api } from './api/client'
import Dashboard from './pages/Dashboard'
import Login from './pages/Login'
/* ---------- Route code-splitting (1.35.3) ----------
 * Every page except Dashboard / Login / Layout is a lazy chunk,
 * so first paint parses only the shell + dashboard instead of
 * ~70 pages. A chunk that fails to load almost always means a
 * deploy replaced the hashed assets under an open tab: reload
 * once (sessionStorage-guarded, so a genuinely broken deploy
 * cannot loop) to pick up the fresh index.html. */
const CHUNK_RELOAD_KEY = 'mosnic_chunk_reload_at'

function isChunkError(e: unknown): boolean {
  const msg = e instanceof Error ? e.message : String(e)
  return /dynamically imported module|importing a module script failed|loading chunk|failed to fetch/i.test(msg)
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function lazyPage<T extends ComponentType<any>>(
  load: () => Promise<{ default: T }>,
): T {
  return lazy(async () => {
    try {
      return await load()
    } catch (e) {
      if (isChunkError(e)) {
        try {
          const last = Number(sessionStorage.getItem(CHUNK_RELOAD_KEY) || 0)
          if (Date.now() - last > 30_000) {
            sessionStorage.setItem(CHUNK_RELOAD_KEY, String(Date.now()))
            window.location.reload()
            // Never resolve: the reload replaces this page.
            return new Promise<{ default: T }>(() => undefined)
          }
        } catch {
          // Storage unavailable: fall through to the error boundary.
        }
      }
      throw e
    }
  }) as unknown as T
}

function RouteFallback() {
  return (
    <div className="animate-pulse space-y-4" role="status" aria-label="Loading page">
      <div className="h-8 w-56 rounded bg-slate-200 dark:bg-slate-800" />
      <div className="h-40 rounded-lg bg-slate-200 dark:bg-slate-800" />
    </div>
  )
}

const Tags = lazyPage(() => import('./pages/Tags'))
const Profile = lazyPage(() => import('./pages/Profile'))
const Setup = lazyPage(() => import('./pages/Setup'))
const NewScan = lazyPage(() => import('./pages/NewScan'))
const LiveScans = lazyPage(() => import('./pages/LiveScans'))
const ScanDetail = lazyPage(() => import('./pages/ScanDetail'))
const ScanHistory = lazyPage(() => import('./pages/ScanHistory'))
const Inventory = lazyPage(() => import('./pages/Inventory'))
const HostDetail = lazyPage(() => import('./pages/HostDetail'))
const PortExplorer = lazyPage(() => import('./pages/PortExplorer'))
const ServiceDiscovery = lazyPage(() => import('./pages/ServiceDiscovery'))
const Timeline = lazyPage(() => import('./pages/Timeline'))
const ExternalExposure = lazyPage(() => import('./pages/ExternalExposure'))
const Topology = lazyPage(() => import('./pages/Topology'))
const Vulnerabilities = lazyPage(() => import('./pages/Vulnerabilities'))
const CveWatch = lazyPage(() => import('./pages/CveWatch'))
const PatchTracking = lazyPage(() => import('./pages/PatchTracking'))
const ConfigDrift = lazyPage(() => import('./pages/ConfigDrift'))
const Reports = lazyPage(() => import('./pages/Reports'))
const ReportBranding = lazyPage(() => import('./pages/ReportBranding'))
const ReportBrandingTemplates = lazyPage(() => import('./pages/ReportBrandingTemplates').then((m) => ({ default: m.ReportBrandingTemplates })))
const ScheduledReports = lazyPage(() => import('./pages/ScheduledReports'))
const Integrations = lazyPage(() => import('./pages/Integrations'))
const NetBox = lazyPage(() => import('./pages/NetBox'))
const ScheduledScans = lazyPage(() => import('./pages/ScheduledScans'))
const ScanProfiles = lazyPage(() => import('./pages/ScanProfiles'))
const Notifications = lazyPage(() => import('./pages/Notifications'))
const UserManagement = lazyPage(() => import('./pages/UserManagement'))
const Roles = lazyPage(() => import('./pages/Roles'))
const SystemLogs = lazyPage(() => import('./pages/SystemLogs'))
const Settings = lazyPage(() => import('./pages/Settings'))
const MySettings = lazyPage(() => import('./pages/MySettings'))
const SystemHealth = lazyPage(() => import('./pages/SystemHealth'))
const Updates = lazyPage(() => import('./pages/Updates'))
const Harvester = lazyPage(() => import('./pages/engines/Harvester'))
const Masscan = lazyPage(() => import('./pages/engines/Masscan'))
const Amass = lazyPage(() => import('./pages/engines/Amass'))
const WhatWeb = lazyPage(() => import('./pages/engines/WhatWeb'))
const Nikto = lazyPage(() => import('./pages/engines/Nikto'))
const Gobuster = lazyPage(() => import('./pages/engines/Gobuster'))
const Ffuf = lazyPage(() => import('./pages/engines/Ffuf'))
const Snmp = lazyPage(() => import('./pages/engines/Snmp'))
const ZMap = lazyPage(() => import('./pages/engines/ZMap'))
const Prowler = lazyPage(() => import('./pages/engines/Prowler'))
const Massdns = lazyPage(() => import('./pages/engines/Massdns'))
const Subfinder = lazyPage(() => import('./pages/engines/Subfinder'))
const ArpSync = lazyPage(() => import('./pages/ArpSync'))
const Syslog = lazyPage(() => import('./pages/Syslog'))
const SyslogIngest = lazyPage(() => import('./pages/SyslogIngest'))
const Traffic = lazyPage(() => import('./pages/Traffic'))
const Correlation = lazyPage(() => import('./pages/Correlation'))
const Flow = lazyPage(() => import('./pages/Flow'))
const Firewall = lazyPage(() => import('./pages/firewall/Firewall'))
const FirewallDetail = lazyPage(() => import('./pages/firewall/FirewallDetail'))
const Neighbours = lazyPage(() => import('./pages/engines/Neighbours'))
const Wmi = lazyPage(() => import('./pages/engines/Wmi'))
const Ssh = lazyPage(() => import('./pages/engines/Ssh'))
const Sweep = lazyPage(() => import('./pages/engines/Sweep'))
const Zeroconf = lazyPage(() => import('./pages/engines/Zeroconf'))
const Banner = lazyPage(() => import('./pages/engines/Banner'))
const FirewallEngine = lazyPage(() => import('./pages/engines/FirewallEngine'))
const NetExec = lazyPage(() => import('./pages/engines/NetExec'))
const BloodHound = lazyPage(() => import('./pages/engines/BloodHound'))
const Traceroute = lazyPage(() => import('./pages/engines/Traceroute'))
const RadiusServer = lazyPage(() => import('./pages/RadiusServer'))
const TacacsServer = lazyPage(() => import('./pages/TacacsServer'))
const NotFound = lazyPage(() => import('./pages/NotFound'))
const HelpIndex = lazyPage(() => import('./pages/HelpIndex'))
const MasterScan = lazyPage(() => import('./pages/MasterScan'))
const MasterDetail = lazyPage(() => import('./pages/MasterDetail'))

function Protected({ children }: { children: ReactElement }) {
  const { isAuthenticated } = useAuth()
  const loc = useLocation()
  if (!isAuthenticated) return <Navigate to="/login" state={{ from: loc }} replace />
  return children
}

/** Route-level permission guard: navigating directly to a page the user
 *  cannot view shows the friendly "You don't have access to this" panel
 *  (with the permission needed and who to ask), never a blank page or a
 *  raw 403. */
function Guard({ perm, what, children }: { perm: string; what: string; children: ReactElement }) {
  return (
    <RequirePermission perm={perm} what={what}>
      <Suspense fallback={<RouteFallback />}>{children}</Suspense>
    </RequirePermission>
  )
}

export default function App() {
  const { isAuthenticated } = useAuth()
  const [setupCompleted, setSetupCompleted] = useState<boolean | null>(null)
  useEffect(() => {
    let alive = true
    api
      .get<{ setup_completed?: boolean }>('/setup/status')
      .then((r) => {
        if (alive) setSetupCompleted(r.setup_completed ?? null)
      })
      .catch(() => {
        if (alive) setSetupCompleted(null)
      })
    return () => {
      alive = false
    }
  }, [])
  return (
    <Routes>
      <Route path="/login" element={isAuthenticated ? <Navigate to="/" replace /> : <Login />} />
      <Route path="/setup" element={setupCompleted === true ? <Navigate to="/login" replace /> : <ErrorBoundary><Suspense fallback={<RouteFallback />}><Setup onDone={() => setSetupCompleted(true)} /></Suspense></ErrorBoundary>} />
      <Route element={<Protected><ErrorBoundary><Layout /></ErrorBoundary></Protected>}>
        <Route path="/" element={<Guard perm="dashboard.view" what="the dashboard"><Dashboard /></Guard>} />
        {/* Dashboard tabs (1.17.7): one route per engine tab, each
            under its tab's permission — Nmap is scans.create, the
            rest are <slug>.view. The tab strip links here; the
            dashboard reads the tab from the route pathname (the
            routes are explicit paths with no :slug param, so
            useParams would always be empty). /dashboard is Global —
            the strip navigates there when Global is picked. */}
        <Route path="/dashboard" element={<Guard perm="dashboard.view" what="the dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/nmap" element={<Guard perm="scans.create" what="the Nmap dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/masscan" element={<Guard perm="masscan.view" what="the Masscan dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/zmap" element={<Guard perm="zmap.view" what="the ZMap dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/amass" element={<Guard perm="amass.view" what="the Amass dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/subfinder" element={<Guard perm="subfinder.view" what="the subfinder dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/massdns" element={<Guard perm="massdns.view" what="the massdns dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/harvester" element={<Guard perm="harvester.view" what="the theHarvester dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/whatweb" element={<Guard perm="whatweb.view" what="the WhatWeb dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/nikto" element={<Guard perm="nikto.view" what="the Nikto dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/gobuster" element={<Guard perm="gobuster.view" what="the Gobuster dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/ffuf" element={<Guard perm="ffuf.view" what="the ffuf dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/snmp" element={<Guard perm="snmp.view" what="the SNMP dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/prowler" element={<Guard perm="prowler.view" what="the Prowler dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/netexec" element={<Guard perm="netexec.view" what="the NetExec dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/bloodhound" element={<Guard perm="bloodhound.view" what="the BloodHound dashboard"><Dashboard /></Guard>} />
        <Route path="/dashboard/traceroute" element={<Guard perm="traceroute.view" what="the Traceroute dashboard"><Dashboard /></Guard>} />
        {/* 1.30.1 D2: the single Deep Discovery group tab — gated by
            dashboard.view; its three widgets carry their own perms. */}
        <Route path="/dashboard/deep-discovery" element={<Guard perm="dashboard.view" what="the Deep Discovery dashboard"><Dashboard /></Guard>} />
        <Route path="/scans/new" element={<Guard perm="scans.create" what="starting a scan"><NewScan /></Guard>} />
        {/* 1.30.11 Master Scan: one run chaining every tool in turn. */}
        <Route path="/master-scans" element={<Guard perm="masterscan.view" what="master scans"><MasterScan /></Guard>} />
        <Route path="/master-scans/:id" element={<Guard perm="masterscan.view" what="master scan detail"><MasterDetail /></Guard>} />
        {/* 1.17.3: Nmap IS the New Scan flow — same page, same
            permission, its own nav entry under Discovery. */}
        <Route path="/nmap" element={<Guard perm="scans.create" what="starting a scan"><NewScan /></Guard>} />
        {/* 1.30.12 engine re-arrangement: mode entries render NewScan
            with that mode pre-selected, under the same scans.create
            Guard as /scans/new. The mode permission gates the nav
            entry / search result and the toggle itself (disabled +
            unselected without it) — pre-selection grants nothing. */}
        <Route path="/nuclei-safe" element={<Guard perm="scans.create" what="starting a scan"><NewScan preset="nuclei-safe" /></Guard>} />
        <Route path="/nuclei-full" element={<Guard perm="scans.create" what="starting a scan"><NewScan preset="nuclei-full" /></Guard>} />
        <Route path="/zap-active" element={<Guard perm="scans.create" what="starting a scan"><NewScan preset="zap-active" /></Guard>} />
        <Route path="/metasploit-check" element={<Guard perm="scans.create" what="starting a scan"><NewScan preset="metasploit-check" /></Guard>} />
        <Route path="/metasploit-prove" element={<Guard perm="scans.create" what="starting a scan"><NewScan preset="metasploit-prove" /></Guard>} />
        <Route path="/metasploit-full" element={<Guard perm="scans.create" what="starting a scan"><NewScan preset="metasploit-full" /></Guard>} />
        <Route path="/default-creds" element={<Guard perm="scans.create" what="starting a scan"><NewScan preset="default-creds" /></Guard>} />
        <Route path="/scans" element={<Guard perm="scans.view" what="live scans"><LiveScans /></Guard>} />
        <Route path="/scans/:id" element={<Guard perm="scans.view" what="scan detail"><ScanDetail /></Guard>} />
        <Route path="/history" element={<Guard perm="scans.view" what="scan history"><ScanHistory /></Guard>} />
        <Route path="/inventory" element={<Guard perm="inventory.view" what="the inventory"><Inventory /></Guard>} />
        <Route path="/tags" element={<Guard perm="inventory.view" what="tags and asset classes"><Tags /></Guard>} />
        <Route path="/devices/:id" element={<Guard perm="inventory.view" what="host detail"><HostDetail /></Guard>} />
        <Route path="/ports" element={<Guard perm="inventory.view" what="the port explorer"><PortExplorer /></Guard>} />
        <Route path="/services" element={<Guard perm="inventory.view" what="service discovery"><ServiceDiscovery /></Guard>} />
        <Route path="/timeline" element={<Guard perm="inventory.view" what="the change timeline"><Timeline /></Guard>} />
        <Route path="/topology" element={<Guard perm="inventory.view" what="the topology map"><Topology /></Guard>} />
        <Route path="/vulnerabilities" element={<Guard perm="findings.view" what="vulnerability findings"><Vulnerabilities /></Guard>} />
        <Route path="/cve-watch" element={<Guard perm="findings.view" what="CVE watch"><CveWatch /></Guard>} />
        {/* 1.28.0 patch tracking: core inventory data, not an engine. */}
        <Route path="/patches" element={<Guard perm="patch.view" what="patch tracking"><PatchTracking /></Guard>} />
        {/* 1.29.0 Config drift: core inventory data, not an engine. */}
        <Route path="/config-drift" element={<Guard perm="config_drift.view" what="config drift"><ConfigDrift /></Guard>} />
        <Route path="/exposure" element={<Guard perm="findings.view" what="external exposure"><ExternalExposure /></Guard>} />
        {/* 1.10.0 engines (Discovery group) */}
        <Route path="/harvester" element={<Guard perm="harvester.view" what="theHarvester"><Harvester /></Guard>} />
        <Route path="/masscan" element={<Guard perm="masscan.view" what="masscan"><Masscan /></Guard>} />
        <Route path="/amass" element={<Guard perm="amass.view" what="Amass"><Amass /></Guard>} />
        <Route path="/whatweb" element={<Guard perm="whatweb.view" what="WhatWeb"><WhatWeb /></Guard>} />
        <Route path="/nikto" element={<Guard perm="nikto.view" what="Nikto"><Nikto /></Guard>} />
        <Route path="/gobuster" element={<Guard perm="gobuster.view" what="Gobuster"><Gobuster /></Guard>} />
        <Route path="/ffuf" element={<Guard perm="ffuf.view" what="ffuf"><Ffuf /></Guard>} />
        <Route path="/snmp" element={<Guard perm="snmp.view" what="SNMP"><Snmp /></Guard>} />
        <Route path="/zmap" element={<Guard perm="zmap.view" what="ZMap"><ZMap /></Guard>} />
        {/* 1.14.0 engine pack */}
        <Route path="/prowler" element={<Guard perm="prowler.view" what="Prowler"><Prowler /></Guard>} />
        <Route path="/massdns" element={<Guard perm="massdns.view" what="massdns"><Massdns /></Guard>} />
        <Route path="/subfinder" element={<Guard perm="subfinder.view" what="subfinder"><Subfinder /></Guard>} />
        {/* 1.27.0 Deep Discovery */}
        <Route path="/neighbours" element={<Guard perm="neighbours.view" what="neighbours"><Neighbours /></Guard>} />
        <Route path="/wmi" element={<Guard perm="wmi.view" what="WMI"><Wmi /></Guard>} />
        {/* 1.28.0 SSH collector: Linux inventory over SSH. */}
        <Route path="/ssh" element={<Guard perm="ssh.view" what="SSH"><Ssh /></Guard>} />
        <Route path="/sweep" element={<Guard perm="sweep.view" what="the LAN sweep"><Sweep /></Guard>} />
        <Route path="/zeroconf" element={<Guard perm="zeroconf.view" what="mDNS / SSDP"><Zeroconf /></Guard>} />
        <Route path="/banner" element={<Guard perm="banner.view" what="banner"><Banner /></Guard>} />
        <Route path="/flow" element={<Guard perm="flow.view" what="flow"><Flow /></Guard>} />
        <Route path="/correlation" element={<Guard perm="correlation.view" what="correlation"><Correlation /></Guard>} />
        <Route path="/firewall" element={<Guard perm="firewall.view" what="firewall discovery"><Firewall /></Guard>} />
        <Route path="/firewall/:id" element={<Guard perm="firewall.view" what="firewall detail"><FirewallDetail /></Guard>} />
        <Route path="/firewall-engine" element={<Guard perm="firewall.view" what="firewall discovery"><FirewallEngine /></Guard>} />
        {/* 1.32.0 NetExec: Windows / AD auditor, Active Discovery. */}
        <Route path="/netexec" element={<Guard perm="netexec.view" what="NetExec"><NetExec /></Guard>} />
        {/* 1.33.0 BloodHound CE: AD map, Passive Discovery (read-only). */}
        <Route path="/bloodhound" element={<Guard perm="bloodhound.view" what="BloodHound"><BloodHound /></Guard>} />
        {/* 1.34.0 Traceroute: traffic path, Passive Discovery (sends probes). */}
        <Route path="/traceroute" element={<Guard perm="traceroute.view" what="Traceroute"><Traceroute /></Guard>} />
        <Route path="/reports" element={<Guard perm="reports.view" what="reports"><Reports /></Guard>} />
        <Route path="/reports/branding" element={<Guard perm="reports.view" what="report branding"><ReportBranding /></Guard>} />
        <Route path="/reports/branding/templates" element={<Guard perm="reports.view" what="report branding templates"><ReportBrandingTemplates /></Guard>} />
        <Route path="/reports/scheduled" element={<Guard perm="reports.view" what="scheduled reports"><ScheduledReports /></Guard>} />
        <Route path="/integrations" element={<Guard perm="dashboard.view" what="integrations"><Integrations /></Guard>} />
        <Route path="/netbox" element={<Guard perm="inventory.view" what="the NetBox browser"><NetBox /></Guard>} />
        <Route path="/arp-sync" element={<Guard perm="arpsync.view" what="ARP sync"><ArpSync /></Guard>} />
        {/* RADIUS server (1.37.0): Administration, off by default. */}
        <Route path="/radius-server" element={<Guard perm="radius_server.view" what="the RADIUS server"><RadiusServer /></Guard>} />
        <Route path="/tacacs-server" element={<Guard perm="tacacs.view" what="the TACACS+ server"><TacacsServer /></Guard>} />
        <Route path="/syslog" element={<Guard perm="syslog.view" what="syslog / SIEM"><Syslog /></Guard>} />
        <Route path="/syslog-ingest" element={<Guard perm="syslog_ingest.view" what="syslog ingest"><SyslogIngest /></Guard>} />
        <Route path="/traffic" element={<Guard perm="traffic.view" what="traffic"><Traffic /></Guard>} />
        <Route path="/schedules" element={<Guard perm="schedules.manage" what="scheduled scans"><ScheduledScans /></Guard>} />
        <Route path="/profiles" element={<Guard perm="profiles.manage" what="scan profiles"><ScanProfiles /></Guard>} />
        <Route path="/notifications" element={<Guard perm="notifications.manage" what="notification settings"><Notifications /></Guard>} />
        <Route path="/users" element={<Guard perm="users.view" what="user management"><UserManagement /></Guard>} />
        <Route path="/roles" element={<Guard perm="roles.manage" what="role management"><Roles /></Guard>} />
        <Route path="/logs" element={<Guard perm="audit.view" what="system logs"><SystemLogs /></Guard>} />
        <Route path="/settings" element={<Guard perm="settings.view" what="system settings"><Settings /></Guard>} />
        <Route path="/my-settings" element={<Guard perm="dashboard.view" what="your own settings"><MySettings /></Guard>} />
        {/* 1.13.0 profile page: no left-nav item — reached from the header chip and My Settings. */}
        <Route path="/profile" element={<Guard perm="dashboard.view" what="your profile"><Profile /></Guard>} />
        <Route path="/health" element={<Guard perm="system.view" what="system health"><SystemHealth /></Guard>} />
        <Route path="/updates" element={<Guard perm="updates.manage" what="updates"><Updates /></Guard>} />
        {/* 1.30.4 Help index: every guide in one place. Top-level nav
            item, dashboard.view — help adds no permission of its own. */}
        <Route path="/help" element={<Guard perm="dashboard.view" what="the help index"><HelpIndex /></Guard>} />
      </Route>
      <Route path="*" element={<ErrorBoundary><Suspense fallback={<RouteFallback />}><NotFound /></Suspense></ErrorBoundary>} />
    </Routes>
  )
}

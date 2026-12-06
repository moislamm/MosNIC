import { useEffect, useState, type ReactElement } from 'react'
import { Navigate, Route, Routes, useLocation } from 'react-router-dom'
import Layout from './components/Layout'
import { ErrorBoundary } from './components/ErrorBoundary'
import { RequirePermission } from './components/Access'
import { useAuth } from './context/AuthContext'
import { api } from './api/client'
import Tags from './pages/Tags'
import Dashboard from './pages/Dashboard'
import Login from './pages/Login'
import Profile from './pages/Profile'
import Setup from './pages/Setup'
import NewScan from './pages/NewScan'
import LiveScans from './pages/LiveScans'
import ScanDetail from './pages/ScanDetail'
import ScanHistory from './pages/ScanHistory'
import Inventory from './pages/Inventory'
import HostDetail from './pages/HostDetail'
import PortExplorer from './pages/PortExplorer'
import ServiceDiscovery from './pages/ServiceDiscovery'
import Timeline from './pages/Timeline'
import ExternalExposure from './pages/ExternalExposure'
import Topology from './pages/Topology'
import Vulnerabilities from './pages/Vulnerabilities'
import PatchTracking from './pages/PatchTracking'
import ConfigDrift from './pages/ConfigDrift'
import Reports from './pages/Reports'
import ReportBranding from './pages/ReportBranding'
import { ReportBrandingTemplates } from './pages/ReportBrandingTemplates'
import ScheduledReports from './pages/ScheduledReports'
import Integrations from './pages/Integrations'
import NetBox from './pages/NetBox'
import ScheduledScans from './pages/ScheduledScans'
import ScanProfiles from './pages/ScanProfiles'
import Notifications from './pages/Notifications'
import UserManagement from './pages/UserManagement'
import Roles from './pages/Roles'
import SystemLogs from './pages/SystemLogs'
import Settings from './pages/Settings'
import MySettings from './pages/MySettings'
import SystemHealth from './pages/SystemHealth'
import Updates from './pages/Updates'
import Harvester from './pages/engines/Harvester'
import Masscan from './pages/engines/Masscan'
import Amass from './pages/engines/Amass'
import WhatWeb from './pages/engines/WhatWeb'
import Nikto from './pages/engines/Nikto'
import Gobuster from './pages/engines/Gobuster'
import Ffuf from './pages/engines/Ffuf'
import Snmp from './pages/engines/Snmp'
import ZMap from './pages/engines/ZMap'
import Prowler from './pages/engines/Prowler'
import Massdns from './pages/engines/Massdns'
import Subfinder from './pages/engines/Subfinder'
import ArpSync from './pages/ArpSync'
import Syslog from './pages/Syslog'
import SyslogIngest from './pages/SyslogIngest'
import Traffic from './pages/Traffic'
import Correlation from './pages/Correlation'
import Flow from './pages/Flow'
import Firewall from './pages/firewall/Firewall'
import FirewallDetail from './pages/firewall/FirewallDetail'
import Neighbours from './pages/engines/Neighbours'
import Wmi from './pages/engines/Wmi'
import Ssh from './pages/engines/Ssh'
import Sweep from './pages/engines/Sweep'
import Zeroconf from './pages/engines/Zeroconf'
import Banner from './pages/engines/Banner'
import FirewallEngine from './pages/engines/FirewallEngine'
import NotFound from './pages/NotFound'
import HelpIndex from './pages/HelpIndex'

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
      {children}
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
      <Route path="/setup" element={setupCompleted === true ? <Navigate to="/login" replace /> : <Setup onDone={() => setSetupCompleted(true)} />} />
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
        {/* 1.30.1 D2: the single Deep Discovery group tab — gated by
            dashboard.view; its three widgets carry their own perms. */}
        <Route path="/dashboard/deep-discovery" element={<Guard perm="dashboard.view" what="the Deep Discovery dashboard"><Dashboard /></Guard>} />
        <Route path="/scans/new" element={<Guard perm="scans.create" what="starting a scan"><NewScan /></Guard>} />
        {/* 1.17.3: Nmap IS the New Scan flow — same page, same
            permission, its own nav entry under Discovery. */}
        <Route path="/nmap" element={<Guard perm="scans.create" what="starting a scan"><NewScan /></Guard>} />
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
        <Route path="/reports" element={<Guard perm="reports.view" what="reports"><Reports /></Guard>} />
        <Route path="/reports/branding" element={<Guard perm="reports.view" what="report branding"><ReportBranding /></Guard>} />
        <Route path="/reports/branding/templates" element={<Guard perm="reports.view" what="report branding templates"><ReportBrandingTemplates /></Guard>} />
        <Route path="/reports/scheduled" element={<Guard perm="reports.view" what="scheduled reports"><ScheduledReports /></Guard>} />
        <Route path="/integrations" element={<Guard perm="dashboard.view" what="integrations"><Integrations /></Guard>} />
        <Route path="/netbox" element={<Guard perm="inventory.view" what="the NetBox browser"><NetBox /></Guard>} />
        <Route path="/arp-sync" element={<Guard perm="arpsync.view" what="ARP sync"><ArpSync /></Guard>} />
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
      <Route path="*" element={<NotFound />} />
    </Routes>
  )
}

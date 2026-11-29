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
import Reports from './pages/Reports'
import ReportBranding from './pages/ReportBranding'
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
import NotFound from './pages/NotFound'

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
        <Route path="/scans/new" element={<Guard perm="scans.create" what="starting a scan"><NewScan /></Guard>} />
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
        <Route path="/exposure" element={<Guard perm="findings.view" what="external exposure"><ExternalExposure /></Guard>} />
        <Route path="/reports" element={<Guard perm="reports.view" what="reports"><Reports /></Guard>} />
        <Route path="/reports/branding" element={<Guard perm="reports.view" what="report branding"><ReportBranding /></Guard>} />
        <Route path="/reports/scheduled" element={<Guard perm="reports.view" what="scheduled reports"><ScheduledReports /></Guard>} />
        <Route path="/integrations" element={<Guard perm="dashboard.view" what="integrations"><Integrations /></Guard>} />
        <Route path="/netbox" element={<Guard perm="inventory.view" what="the NetBox browser"><NetBox /></Guard>} />
        <Route path="/schedules" element={<Guard perm="schedules.manage" what="scheduled scans"><ScheduledScans /></Guard>} />
        <Route path="/profiles" element={<Guard perm="profiles.manage" what="scan profiles"><ScanProfiles /></Guard>} />
        <Route path="/notifications" element={<Guard perm="notifications.manage" what="notification settings"><Notifications /></Guard>} />
        <Route path="/users" element={<Guard perm="users.view" what="user management"><UserManagement /></Guard>} />
        <Route path="/roles" element={<Guard perm="roles.manage" what="role management"><Roles /></Guard>} />
        <Route path="/logs" element={<Guard perm="audit.view" what="system logs"><SystemLogs /></Guard>} />
        <Route path="/settings" element={<Guard perm="settings.view" what="system settings"><Settings /></Guard>} />
        <Route path="/my-settings" element={<Guard perm="dashboard.view" what="your own settings"><MySettings /></Guard>} />
        <Route path="/health" element={<Guard perm="system.view" what="system health"><SystemHealth /></Guard>} />
        <Route path="/updates" element={<Updates />} />
      </Route>
      <Route path="*" element={<NotFound />} />
    </Routes>
  )
}

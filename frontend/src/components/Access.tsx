import type { ReactElement } from 'react'
import { Link } from 'react-router-dom'
import { useAuth } from '../context/AuthContext'
import { permissionLabel } from '../api/permissions'
import { Button, Card, Skeleton } from './ui'

/**
 * Shared permission-gating UI.
 *
 * - <RequirePermission perm="scans.view"> wraps a route element: while
 *   /auth/me is still loading it renders a skeleton (never a flash of
 *   "no access"); without the permission it renders <AccessDenied>.
 * - <PermissionNote perm="scans.delete"> renders a short plain-language
 *   explanation next to a disabled/hidden action.
 * - <AccessDenied> is the friendly panel shown when a page is reached
 *   directly without the needed permission — never a blank page or a
 *   raw 403.
 */

/** Friendly "you don't have access" panel. `permission` is the key the
 *  page needs; `what` names the page/feature in plain words. */
export function AccessDenied({ permission, what }: { permission: string; what?: string }) {
  return (
    <div>
      <h1 className="text-2xl font-bold tracking-tight">You don&apos;t have access to this</h1>
      <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
        {what ? `Viewing ${what} needs` : 'This page needs'} the &ldquo;{permissionLabel(permission)}&rdquo; permission
        <span className="font-mono text-xs"> ({permission})</span>.
      </p>
      <Card className="mt-6 max-w-xl p-6">
        <p className="text-sm">
          Your role doesn&apos;t include that permission. Ask a superadmin to change your role, or to do this for you.
        </p>
        <p className="mt-3 text-sm">
          <Link to="/" className="font-medium text-teal-600 hover:underline">
            Back to the dashboard
          </Link>
        </p>
      </Card>
    </div>
  )
}

/** One-line plain explanation shown where an action is unavailable. */
export function PermissionNote({ permission, action }: { permission: string; action?: string }) {
  return (
    <p className="text-xs text-slate-500 dark:text-slate-400">
      {action ? `Your role doesn't include ${action}` : 'Your role doesn\'t include this'} — it needs the &ldquo;{permissionLabel(permission)}&rdquo; permission
      <span className="font-mono"> ({permission})</span>. Ask a superadmin.
    </p>
  )
}

/** Route guard: renders `children` only when the user has `perm`;
 *  otherwise the friendly access panel. Waits for /auth/me first. */
export function RequirePermission({
  perm,
  what,
  children,
}: {
  perm: string
  what?: string
  children: ReactElement
}) {
  const { hasPermission, meLoaded, meError, refreshMe } = useAuth()
  if (!meLoaded && meError) {
    return (
      <Card className="max-w-xl p-6">
        <h1 className="text-xl font-bold tracking-tight">Couldn&apos;t load your permissions</h1>
        <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">
          The backend may be restarting. This is not an access decision — retry in a moment.
        </p>
        <Button className="mt-4" onClick={() => void refreshMe()}>Retry</Button>
      </Card>
    )
  }
  if (!meLoaded) {
    return (
      <div>
        <Skeleton className="h-8 w-64" />
        <Skeleton className="mt-4 h-64" />
      </div>
    )
  }
  if (!hasPermission(perm)) return <AccessDenied permission={perm} what={what} />
  return children
}

import type { ReactNode } from 'react'
import { Button } from './ui'

/**
 * Shared bulk-action bar for the archive/delete lifecycle. Shown
 * whenever one or more rows are selected on a list page:
 * "N selected — Archive | Delete | Clear".
 *
 * `archiveLabel` is "Archive" on the Active tab and "Restore" on the
 * Archived tab; omit `onArchive` when the page has no archive action.
 * Omit `onDelete` to hide the Delete button (e.g. readonly users, or
 * non-superadmins — bulk delete is superadmin-only, Round 2 A1).
 * `extra` slots in page-specific bulk actions (e.g. Inventory's
 * "Rescan N selected") next to the lifecycle buttons.
 *
 * Select-all-matching (Round 2, workstream A1): pass
 * `onSelectAllMatching` + `matchingTotal` and the bar also offers
 * "Select all N matching <noun>" — every row matching the current
 * filters, across all pages (capped at 1,000 by the API). The bar
 * renders for that offer even when nothing is selected yet; once all
 * matching rows are selected it says so instead of offering again.
 */
export function LifecycleBar({
  count,
  onArchive,
  archiveLabel = 'Archive',
  onDelete,
  onClear,
  busy = false,
  extra,
  matchingTotal,
  allMatchingSelected = false,
  onSelectAllMatching,
  selectAllBusy = false,
  matchingNoun = 'items',
}: {
  count: number
  onArchive?: () => void
  archiveLabel?: string
  onDelete?: () => void
  onClear: () => void
  busy?: boolean
  extra?: ReactNode
  matchingTotal?: number | null
  allMatchingSelected?: boolean
  onSelectAllMatching?: () => void
  selectAllBusy?: boolean
  matchingNoun?: string
}) {
  const showSelectAll =
    !!onSelectAllMatching && matchingTotal !== undefined && matchingTotal !== null && matchingTotal > 0
  // The "all matching selected" line is independent of the button: a
  // page may offer select-all-matching with its own control (Inventory
  // does) and still want the bar to state the scope.
  const showAllMatchingSelected =
    allMatchingSelected && matchingTotal !== undefined && matchingTotal !== null && matchingTotal > 0
  if (count === 0 && !showSelectAll) return null
  return (
    <div className="mb-4 space-y-2">
      {count > 0 && (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-teal-600 bg-teal-50 px-4 py-2 text-sm dark:bg-teal-950">
          <span className="font-medium">
            {count} selected
          </span>
          {extra}
          {onArchive && (
            <Button onClick={onArchive} disabled={busy}>
              {busy ? 'Working…' : `${archiveLabel} ${count}`}
            </Button>
          )}
          {onDelete && (
            <Button variant="danger" onClick={onDelete} disabled={busy}>
              {busy ? 'Working…' : `Delete ${count}`}
            </Button>
          )}
          <Button variant="secondary" onClick={onClear} disabled={busy}>
            Clear
          </Button>
        </div>
      )}
      {showSelectAll && !allMatchingSelected && matchingTotal > count && (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <button
            type="button"
            onClick={onSelectAllMatching}
            disabled={selectAllBusy || busy}
            className="font-medium text-teal-700 hover:underline disabled:cursor-not-allowed disabled:opacity-50 dark:text-teal-300"
          >
            {selectAllBusy ? 'Selecting…' : `Select all ${matchingTotal} matching ${matchingNoun}`}
          </button>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Selects every row matching the current filters, across all pages (up to 1,000 at a time).
          </span>
        </div>
      )}
      {showAllMatchingSelected && (
        <p className="text-sm text-slate-600 dark:text-slate-300">
          All {matchingTotal} matching {matchingNoun} selected.
        </p>
      )}
    </div>
  )
}

import { useEffect, useState, type ReactNode } from 'react'
import { Button, Modal, inputCls } from './ui'

/**
 * Shared confirmation dialog for the archive/delete/purge lifecycle,
 * used the same way on every list page.
 *
 * Built on the Modal primitive from ui.tsx (which already ships a
 * basic ConfirmDialog — this one extends it with the typed
 * confirmation the purge flows need, so there is exactly one
 * lifecycle dialog in the app).
 *
 * - Delete: title names the item, `message` says what else goes with
 *   it, red Delete button.
 * - Purge-everything (no filters): pass requireType="PURGE" — the
 *   user must type PURGE to enable the confirm button. With filters
 *   set, leave requireType unset and state the filter in `message`.
 */
export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  message,
  confirmLabel = 'Delete',
  children,
  requireType,
  requireTypeHint,
}: {
  open: boolean
  onClose: () => void
  onConfirm: () => void
  title: string
  message: string
  confirmLabel?: string
  children?: ReactNode
  /** When set, the user must type this exact word to enable confirm. */
  requireType?: string
  requireTypeHint?: string
}) {
  const [typed, setTyped] = useState('')
  // Fresh input every time the dialog opens.
  useEffect(() => {
    if (open) setTyped('')
  }, [open ])

  const needsTyping = !!requireType
  const typeMatches = !needsTyping || typed === requireType

  return (
    <Modal open={open} onClose={onClose} title={title}>
      <p className="text-sm text-slate-600 dark:text-slate-300">{message}</p>
      {children}
      {needsTyping && (
        <div className="mt-4">
          <label htmlFor="confirm-type" className="mb-1 block text-sm font-medium text-slate-700 dark:text-slate-300">
            {requireTypeHint || `Type ${requireType} to confirm`}
          </label>
          <input
            id="confirm-type"
            className={inputCls}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            placeholder={requireType}
            autoComplete="off"
          />
        </div>
      )}
      <div className="mt-6 flex justify-end gap-2">
        <Button variant="secondary" onClick={onClose}>
          Cancel
        </Button>
        <Button
          variant="danger"
          disabled={!typeMatches}
          onClick={() => {
            onConfirm()
            onClose()
          }}
        >
          {confirmLabel}
        </Button>
      </div>
    </Modal>
  )
}

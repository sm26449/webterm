import { useEffect, useRef, useState } from 'react'
import { useI18n } from '../lib/i18n'
import { useFocusTrap } from '../lib/useFocusTrap'
import { navigateDialogButtons } from '../lib/dialogNav'

// Confirmare mică, reutilizabilă (stil AboutModal: glass, focus-trap, Escape/backdrop închid).
// Folosită pentru acţiuni cu cost de revenire — prima: logout-ul (pierzi sesiunea web şi re-auth).
export default function ConfirmModal(props: {
  title: string
  message: string
  confirmLabel?: string
  cancelLabel?: string
  danger?: boolean        // buton de confirmare roşu pentru acţiuni distructive
  // o opţiune a acţiunii confirmate (ex. „instalează tmux dacă lipseşte"); valoarea ajunge la apelant
  check?: { label: string; checked: boolean; onChange: (v: boolean) => void }
  onConfirm: () => void
  onCancel: () => void
}) {
  const { t } = useI18n()
  const dialogRef = useRef<HTMLDivElement>(null)
  const [checked, setChecked] = useState(props.check?.checked ?? false)
  useFocusTrap(dialogRef, props.onCancel)
  // Tab / Shift+Tab şi ← / → mută focusul între cele două butoane, explicit (lib/dialogNav: Tab-ul
  // nativ sare peste butoane în Safari, iar săgeţile nu făceau nimic). În CAPTURE pe dialog, ca să
  // ruleze înaintea capcanei de focus — care lasă în pace un Tab deja consumat (defaultPrevented).
  useEffect(() => {
    const el = dialogRef.current
    if (!el) return
    const onKey = (e: KeyboardEvent) => { navigateDialogButtons(e, el) }
    el.addEventListener('keydown', onKey, true)
    return () => el.removeEventListener('keydown', onKey, true)
  }, [])
  const confirmBtn = props.danger
    ? 'bg-rose-600 text-white hover:bg-rose-700'
    : 'bg-sky-600 text-on-accent hover:bg-sky-700'   // 3.7.1: Petrol pe Phosphor în EverShell

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onClick={props.onCancel}>
      <div
        ref={dialogRef}
        role="alertdialog"
        aria-modal="true"
        aria-label={props.title}
        className="glass w-full max-w-sm rounded-2xl p-6"
        onClick={(e) => e.stopPropagation()}
      >
        <h2 className="text-lg font-semibold leading-tight">{props.title}</h2>
        <p className="mt-3 whitespace-pre-line text-sm leading-relaxed text-slate-300">{props.message}</p>
        {props.check && (
          <label className="mt-4 flex items-start gap-2 text-sm text-slate-300">
            <input type="checkbox" className="mt-0.5" checked={checked}
              onChange={(e) => { setChecked(e.target.checked); props.check?.onChange(e.target.checked) }} />
            <span>{props.check.label}</span>
          </label>
        )}
        <div className="mt-6 flex justify-end gap-2">
          {/* Focusul iniţial: pe Anulează când acţiunea e distructivă — un Enter reflex (sau
              Enter-ul care tocmai a trimis formularul de dinainte) nu trebuie să şteargă ceva;
              pe Confirmă în rest (logout, deconectare), unde reflexul e exact ce vrea userul. */}
          <button
            autoFocus={!!props.danger}
            onClick={props.onCancel}
            className="rounded-md px-3 py-1.5 text-sm text-slate-300 ring-1 ring-ink-700 hover:bg-ink-800"
          >
            {props.cancelLabel ?? t('common.cancel')}
          </button>
          <button
            autoFocus={!props.danger}
            onClick={props.onConfirm}
            className={`rounded-md px-3 py-1.5 text-sm font-medium ${confirmBtn}`}
          >
            {props.confirmLabel ?? t('common.confirm')}
          </button>
        </div>
      </div>
    </div>
  )
}

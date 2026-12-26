import { useEffect, useMemo, useRef, useState } from 'react'
import { api, errText, Host, withAccessReauth, withSecondFactor } from '../lib/api'
import { fetchSelfRow } from './settings/users/shared'
import { notifyError } from '../lib/notify'
import LoadFailed from './LoadFailed'
import { useFocusTrap } from '../lib/useFocusTrap'
import { useI18n } from '../lib/i18n'
import { copyText } from '../lib/clipboard'
import { Button } from './ui'
import { CheckIcon, CloseIcon } from './Icons'

type HistItem = {
  id: number
  host_id: number | null
  host_name: string
  command: string
  exit_code: number | null
  cwd: string
  source: string
  created: number
}

/** Istoric global de comenzi: caută în toate comenzile rulate (interactive + pe
    flotă), pe toate hosturile și sesiunile. E și un audit-log ușor. */
export default function HistoryModal(props: { hosts: Host[]; onClose: () => void }) {
  const { t } = useI18n()
  const tr = t   // în efectul de mai jos `t` e umbrit de timer
  const [q, setQ] = useState('')
  const [hostId, setHostId] = useState<number | null>(null)
  const [items, setItems] = useState<HistItem[] | null>(null)
  // eşecul de încărcare NU e „niciun istoric": stare proprie + Reîncearcă
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [reload, setReload] = useState(0)
  const [copied, setCopied] = useState<number | null>(null)
  const [confirmClear, setConfirmClear] = useState(false)
  const inputRef = useRef<HTMLInputElement>(null)
  const dialogRef = useRef<HTMLDivElement>(null)
  const seq = useRef(0)
  useFocusTrap(dialogRef, props.onClose)

  useEffect(() => { setTimeout(() => inputRef.current?.focus(), 0) }, [])

  // debounce pe căutare + filtru. Generaţie monotonă (F-05): debounce-ul limitează PORNIREA
  // cererilor, nu ordinea sosirii — o căutare lentă pe „a" putea ateriza după cea rapidă pe
  // „apt" şi suprascria lista cu rezultate pentru alt text. Doar răspunsul CEL MAI RECENT contează.
  useEffect(() => {
    const t = setTimeout(() => {
      const my = ++seq.current
      const p = new URLSearchParams()
      if (q.trim()) p.set('q', q.trim())
      if (hostId != null) p.set('host_id', String(hostId))
      p.set('limit', '300')
      api<HistItem[]>(`/api/history?${p.toString()}`)
        .then((r) => { if (my === seq.current) { setLoadErr(null); setItems(r) } })
        .catch((e) => { if (my === seq.current) { setLoadErr(errText(e, tr)); setItems([]) } })
    }, 200)
    return () => clearTimeout(t)
  }, [q, hostId, reload, tr])

  async function copy(it: HistItem) {
    if (!await copyText(it.command)) return      // fără bifă când copierea a eşuat
    setCopied(it.id); setTimeout(() => setCopied((c) => (c === it.id ? null : c)), 1400)
  }
  async function clearAll() {
    setConfirmClear(false)
    // golim lista doar dacă serverul chiar a şters — altfel arătam „gol" peste un istoric intact
    // ştergere globală, ireversibilă → re-auth cu CONTUL (ca „Revocă tot"; 3.5.13): parolă, passkey
    // sau drumul SSO pentru un cont SSO-only (RB-03, 3.6.19 — serverul răspunde history.ssoReauth)
    try {
      const r = await withAccessReauth(t, t('history.clearPassword'), (cred) => withSecondFactor(t, (extra) => api('/api/history', {
        method: 'DELETE', body: JSON.stringify({ ...cred, ...extra }),
      })), { me: await fetchSelfRow().catch(() => null) })
      if (r === null) return
      setItems([])
    } catch (e) { notifyError(t('history.clearAll'), errText(e, t)) }
  }

  // parametrul se numea `t` şi umbrea funcţia de traducere din scope-ul componentei
  const rel = (ts: number) => {
    const s = Math.max(0, Math.floor(Date.now() / 1000 - ts))
    if (s < 60) return `${s}s`
    if (s < 3600) return `${Math.floor(s / 60)}m`
    if (s < 86400) return `${Math.floor(s / 3600)}h`
    return `${Math.floor(s / 86400)}${t('time.d')}`
  }
  const hostsWithHistory = useMemo(() => props.hosts, [props.hosts])

  return (
    <div className="fixed inset-0 z-[60] flex items-start justify-center bg-black/50 p-4 pt-[10vh]">
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-label={t('history.title')}
        className="flex max-h-[80vh] w-full max-w-2xl flex-col overflow-hidden rounded-xl border border-ink-700 bg-ink-900 shadow-2xl">
        <header className="flex items-center gap-2 border-b border-ink-800 px-3 py-2">
          <input ref={inputRef} value={q} onChange={(e) => setQ(e.target.value)} spellCheck={false}
            placeholder={t('history.searchPlaceholder')} aria-label={t('history.searchAria')}
            className="min-w-0 flex-1 bg-transparent px-1 py-1 text-sm text-slate-200 placeholder-slate-500 outline-none" />
          <select value={hostId ?? ''} onChange={(e) => setHostId(e.target.value ? Number(e.target.value) : null)}
            aria-label={t('history.filterByHost')}
            className="shrink-0 rounded-md bg-ink-800 px-1.5 py-1 text-xs text-slate-300 ring-1 ring-ink-700">
            <option value="">{t('history.allHosts')}</option>
            {hostsWithHistory.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
          </select>
          <button onClick={props.onClose} aria-label={t('common.close')}
            className="shrink-0 rounded-md px-2 text-slate-500 hover:bg-ink-800 hover:text-slate-300"><CloseIcon size={14} /></button>
        </header>

        <div className="min-h-0 flex-1 overflow-y-auto">
          {items == null ? (
            <div className="p-6 text-center text-sm text-slate-500">{t('history.loading')}</div>
          ) : loadErr !== null ? (
            <LoadFailed message={loadErr} onRetry={() => { setItems(null); setLoadErr(null); setReload((n) => n + 1) }} />
          ) : items.length === 0 ? (
            <div className="p-6 text-center text-sm text-slate-500">
              {q.trim() ? t('history.noResults') : t('history.empty')}
            </div>
          ) : (
            items.map((it) => {
              const failed = it.exit_code != null && it.exit_code !== 0
              return (
                <div key={it.id} className="group flex items-start gap-2.5 border-b border-ink-800/60 px-3 py-2 hover:bg-ink-800/40">
                  <span className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${it.exit_code == null ? 'bg-slate-600' : failed ? 'bg-rose-500' : 'bg-emerald-500'}`} aria-hidden="true" />
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-mono text-compact text-slate-200">{it.command}</div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-2xs text-slate-500">
                      {it.host_name && <span className="wt-link">{it.host_name}</span>}
                      {it.source === 'fleet' && <span className="rounded-md bg-ink-800 px-1 wt-accent">{t('history.fleet')}</span>}
                      {it.exit_code != null && <span className={failed ? 'wt-danger' : ''}>{t('common.exitCode', { code: it.exit_code })}</span>}
                      {it.cwd && <span className="truncate font-mono">{it.cwd}</span>}
                      <span className="tabular-nums">{rel(it.created)}</span>
                    </div>
                  </div>
                  <button onClick={() => copy(it)} title={t('history.copyTitle')}
                    className="shrink-0 rounded-md px-1.5 py-0.5 text-2xs wt-link opacity-0 hover:bg-ink-700 group-hover:opacity-100 focus-visible:opacity-100 [@media(hover:none)]:opacity-100">
                    {copied === it.id ? <CheckIcon size={12} /> : t('history.copy')}
                  </button>
                </div>
              )
            })
          )}
        </div>

        <footer className="flex items-center gap-2 border-t border-ink-800 px-3 py-2 text-2xs text-slate-500">
          <span>{t('history.commandsCount', { count: items?.length ?? 0 })}</span>
          <span className="ml-auto">
            {confirmClear ? (
              <span className="flex items-center gap-2">
                {t('history.confirmClear')}
                <Button variant="danger" size="sm" onClick={clearAll}>{t('history.clearBtn')}</Button>
                <button onClick={() => setConfirmClear(false)} className="rounded-md px-1.5 py-0.5 text-slate-400 hover:bg-ink-800">{t('history.no')}</button>
              </span>
            ) : (
              <button onClick={() => setConfirmClear(true)} className="rounded-md px-1.5 py-0.5 text-slate-400 hover:bg-ink-800 hover:text-danger">{t('history.clearAll')}</button>
            )}
          </span>
        </footer>
      </div>
    </div>
  )
}

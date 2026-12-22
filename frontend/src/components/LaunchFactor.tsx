import { startAuthentication } from '@simplewebauthn/browser'
import { FormEvent, useRef, useState } from 'react'
import { api, errText } from '../lib/api'
import { useI18n } from '../lib/i18n'
import { interpretLaunch, type LaunchOutcome } from '../lib/launch'
import BrandLogo from './BrandLogo'
import { KeyIcon } from './Icons'

/* Ecranul dinaintea cookie-ului, când o lansare semnată creează o sesiune NOUĂ (docs/design/
   SIGNED-LAUNCH.md): spune în ce cont şi prin ce sistem intri (L1), apoi Continuă — sau, dacă contul are
   TOTP / passkey, cere factorul (D3). Acelaşi card ca pagina de login (aceleaşi clase); logica stă în
   lib/launch.ts, aici doar apelurile şi formularul. */
export default function LaunchFactor(props: {
  step: Extract<LaunchOutcome, { kind: 'factor' | 'confirm' }>
  onDone: (o: LaunchOutcome) => void
  onCancel: () => void
}) {
  const { t } = useI18n()
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const codeRef = useRef<HTMLInputElement>(null)

  async function send(body: object) {
    setBusy(true)
    setError('')
    try {
      const r = await api<unknown>('/api/launch/verify', {
        method: 'POST', body: JSON.stringify({ ticket: props.step.ticket, ...body }),
      })
      props.onDone(interpretLaunch(r))
    } catch (err) {
      setError(errText(err, t) || t('login.networkError'))
      codeRef.current?.focus()
    } finally {
      setBusy(false)
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault()
    await send({ totp_code: code.trim() })
  }

  async function passkey() {
    setError('')
    try {
      const options = await api<Parameters<typeof startAuthentication>[0]['optionsJSON']>('/api/launch/passkey-options', {
        method: 'POST', body: JSON.stringify({ ticket: props.step.ticket }),
      })
      const credential = await startAuthentication({ optionsJSON: options })
      await send({ credential })
    } catch (err) {
      if (err instanceof Error && err.name === 'NotAllowedError') return
      setError(errText(err, t) || t('login.passkeyUnavailable'))
    }
  }

  const inputClass =
    'w-full rounded-xl bg-ink-800/70 px-4 py-3 text-base text-slate-200 placeholder-slate-500 ' +
    'ring-1 ring-[rgb(var(--field-border))] transition focus:ring-2 focus:ring-sky-500'
  const invalid = error ? { 'aria-invalid': true as const, 'aria-describedby': 'launch-error' } : {}

  return (
    <div className="flex h-full items-center justify-center p-5">
      <div className="login-card w-full max-w-[380px] rounded-2xl p-8 sm:p-9">
        <div className="flex flex-col items-center text-center">
          <h1 className="m-0"><BrandLogo className="h-9 w-auto" /></h1>
          <p className="mt-3 text-sm font-medium text-slate-300">
            {props.step.kind === 'factor' ? t('launch.factorTitle') : t('launch.confirmTitle')}
          </p>
          <p className="mt-1 text-compact leading-relaxed text-slate-400">
            {t('launch.signingInAs', { account: props.step.account, issuer: props.step.issuer })}
          </p>
          {props.step.kind === 'factor' && (
            <p className="mt-1 text-compact leading-relaxed text-slate-500">{t('launch.factorHint')}</p>
          )}
        </div>
        {props.step.kind === 'confirm' && (
          <button type="button" autoFocus disabled={busy} onClick={() => { void send({ proceed: true }) }}
            className="mt-7 w-full rounded-xl bg-sky-600 py-3 text-base font-medium text-on-accent shadow-sm transition hover:bg-sky-700 active:scale-[0.99] disabled:opacity-50">
            {busy ? t('login.processing') : t('launch.continue')}
          </button>
        )}
        {props.step.kind === 'factor' && props.step.totp && (
          <form onSubmit={submit} className="mt-7 flex flex-col gap-3">
            <div>
              <label htmlFor="launch-totp" className="mb-1 block px-1 text-xs font-medium text-slate-400">{t('login.totp')}</label>
              <input id="launch-totp" ref={codeRef} required autoFocus inputMode="numeric" pattern="[0-9]*"
                autoComplete="one-time-code" {...invalid} value={code}
                onChange={(e) => setCode(e.target.value)} className={inputClass} />
              <p className="mt-1 px-1 text-xs leading-snug text-slate-500">{t('login.totpHint')}</p>
            </div>
            <button type="submit" disabled={busy || !code.trim()}
              className="mt-1 rounded-xl bg-sky-600 py-3 text-base font-medium text-on-accent shadow-sm transition hover:bg-sky-700 active:scale-[0.99] disabled:opacity-50">
              {busy ? t('login.processing') : t('login.confirmCode')}
            </button>
          </form>
        )}
        {props.step.kind === 'factor' && props.step.passkey && !!window.PublicKeyCredential && (
          <button type="button" onClick={passkey} disabled={busy}
            className="mt-4 flex w-full items-center justify-center gap-2 rounded-xl bg-ink-800/60 py-3 text-sm font-medium text-slate-300 ring-1 ring-ink-700 transition hover:bg-ink-700/60 disabled:opacity-50">
            <KeyIcon /> {t('login.passkey')}
          </button>
        )}
        <div id="launch-error" role="alert"
          className={error ? 'wt-danger mt-3 rounded-md bg-rose-500/10 px-3 py-2 text-compact ring-1 ring-rose-500/20' : 'sr-only'}>
          {error}
        </div>
        <button type="button" onClick={props.onCancel}
          className="mt-5 w-full py-1.5 text-center text-xs text-slate-500 hover:text-slate-300 hover:underline">
          {props.step.kind === 'factor' ? t('launch.signInInstead') : t('launch.cancel')}
        </button>
      </div>
    </div>
  )
}

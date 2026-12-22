import { useState } from 'react'
import { useI18n } from '../lib/i18n'
import { copyText } from '../lib/clipboard'
import { Button } from './ui'
import { CheckIcon } from './Icons'
import { readFirstCommands } from '../lib/installCommand'

/** Comanda de instalare a agentului, în două variante.

    Implicit e cea cu **user dedicat**, fiindcă asta e diferența dintre „gateway-ul are
    drepturile lui webterm pe host" și „gateway-ul e root pe host". Varianta cu utilizatorul
    curent rămâne la un click, pentru mașinile unde chiar vrei asta (sau unde nu există sudo).

    Varianta principală e `curl … | sudo sh`: installerul (gateway/app/installer/agent-install.sh)
    întreabă userul, arată planul, iar ca root face doar userul, linger și tmux. `enable-linger`
    face parte din installer, nu din documentație: fără el `systemd --user` oprește serviciul când
    userul n-are sesiune de login, iar agentul pare că moare singur. */
/** Versiunea minimă de Python cerută de agent (ptyd.py: „Python 3.6+ stdlib-only"). Exportată
    ca panoul de depanare din AddHostModal să nu repete cifra de capul lui. */
export const AGENT_PYTHON_MIN = '3.6'

export default function InstallCommand(props: { command: string; commandDedicated?: string }) {
  const { t } = useI18n()
  const [dedicated, setDedicated] = useState(true)
  const [copied, setCopied] = useState(false)
  const [err, setErr] = useState('')
  const cmd = dedicated && props.commandDedicated ? props.commandDedicated : props.command
  // `WEBTERM_AGENT_INSECURE=1` face ca ACEST prim fetch să nu verifice certificatul, iar
  // pinningul (TOFU) începe abia după prima conexiune — deci fereastra în care un MITM poate
  // livra alt agent, cu altă cheie de update, e chiar comanda de mai sus. Restul produsului o
  // spune în documentaţie; aici o vede omul care e pe cale s-o lipească într-un shell root.
  // Detectat din comanda însăşi, nu dintr-un câmp nou de API: serverul o construieşte deja
  // diferit (`curl -fsSk`) exact în acest caz; `--no-check-certificate` rămâne pentru linkuri vechi.
  const insecure = /(^|\s)curl\s+-\S*k|--no-check-certificate/.test(cmd)
  // „citeşte întâi": aceeaşi comandă, în doi paşi (descarcă, apoi rulează fişierul)
  const readFirst = readFirstCommands(cmd)

  const Tab = (p: { on: boolean; label: string; onClick: () => void }) => (
    <button
      type="button"
      onClick={p.onClick}
      aria-pressed={p.on}
      className={`rounded-md px-2.5 py-1 text-xs font-medium transition ${
        p.on ? 'bg-ink-700 text-slate-100' : 'text-slate-400 hover:text-slate-200'}`}
    >
      {p.label}
    </button>
  )

  return (
    <div>
      {props.commandDedicated && (
        <div className="mt-3 inline-flex gap-1 rounded-md bg-ink-800/70 p-1">
          <Tab on={dedicated} label={t('addhost.asDedicated')}
               onClick={() => { setDedicated(true); setCopied(false) }} />
          <Tab on={!dedicated} label={t('addhost.asCurrent')}
               onClick={() => { setDedicated(false); setCopied(false) }} />
        </div>
      )}
      <div className="mt-2 flex items-stretch gap-2">
        {/* fundal opac întunecat FIX (nu black/50 peste sticla albă din Aurora):
            emerald-300 are contrast bun doar pe întunecat plin */}
        <code className="flex-1 select-all overflow-x-auto whitespace-nowrap rounded-md bg-[#0b0e14] p-3 text-xs text-emerald-300">
          {cmd}
        </code>
        <Button variant="primary"
          onClick={async () => {
            // ✓ apare doar la copiere reală. `copyText` cade pe execCommand când
            // originea nu e securizată (deploy pe IP), deci de obicei reuşeşte.
            if (await copyText(cmd)) {
              setCopied(true)
              setErr('')
            } else {
              setErr(t('addhost.clipboardError'))
            }
          }} className="shrink-0">
          {copied ? <CheckIcon /> : t('addhost.copy')}
        </Button>
        <span role="status" className="sr-only">{copied ? t('settings.update.copied') : ''}</span>
      </div>
      <p className="mt-2 text-xs text-slate-500">
        {dedicated && props.commandDedicated ? t('addhost.dedicatedHint') : t('addhost.currentHint')}
      </p>
      {readFirst && (
        <div className="mt-2 text-xs text-slate-500">
          <p>{t('addhost.readFirst')}</p>
          <code className="mt-1 block select-all overflow-x-auto whitespace-nowrap rounded-md bg-[#0b0e14] p-2 text-emerald-300">
            {readFirst.download}
          </code>
          <code className="mt-1 block select-all overflow-x-auto whitespace-nowrap rounded-md bg-[#0b0e14] p-2 text-emerald-300">
            {readFirst.run}
          </code>
          <p className="mt-1">{t('addhost.readFirstNote')}</p>
        </div>
      )}
      {insecure && (
        // `wt-warn`, nu `text-amber-300`: al doilea e un token pentru fundal ÎNCHIS, iar
        // modalul urmează tema. Exact clasa de defect pe care o descrie `.wt-accent` în
        // index.css — text galben-deschis peste alb, sub 2:1, invizibil în tema deschisă.
        <p className="wt-warn mt-2 rounded-md bg-amber-500/10 p-2 text-xs ring-1 ring-amber-500/30">
          {t('addhost.insecureBootstrap')}
        </p>
      )}
      <div role="alert" className={err ? 'mt-2 text-sm wt-danger' : 'sr-only'}>{err}</div>
    </div>
  )
}

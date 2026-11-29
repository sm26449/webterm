import { useEffect, useRef, useState, type ReactNode } from 'react'
import { api, ApiError, errText } from '../../lib/api'
import { askSecret } from '../../lib/secretPrompt'
import { useI18n } from '../../lib/i18n'
import { usePerms, useSectionVisible } from '../../lib/perms'
import { field } from './ui'
import { Badge, Button, CodeLine, eyebrow, Field, SegmentedControl, SettingsSection, Switch } from '../ui'
import { fmtTs } from '../../lib/tz'
import { canSave, type LoadState } from '../../lib/loadable'
import { copyText } from '../../lib/clipboard'
import {
  aclSnippet, CA_MAX, caSummary, CATEGORY_LABEL, certDaysLeft, formFromConfig, groupEvents, HANDOFF_STATE,
  healthTone, HOLD_REASON, incompleteFamilies, incValid, KIND_LABEL, linkView, lossesOf, prefixError,
  REVOKE_PLACEHOLDER, reprovisionCommand, routeBody, routeDirty, switchesPatch, testResultKey, topicsOf, urlError, visibleHandoffs,
  type HoldDecision, type MqttConfig, type MqttForm, type MqttSwitches,
} from '../../lib/mqttEvents'
import HelpTip from '../HelpTip'
import NotLoaded from './NotLoaded'
import { useAccessReauth, useSelfRow } from './users/shared'

// Livrarea alertelor (instanţă): alerte pe email (SMTP) + webhook, praguri de resurse. Fostul tab
// „Notifications"; extras din SettingsModal ca tab de sine stătător (îşi ţine starea, se încarcă la montare).
// 3.7.1 (audit UX Setări #3): Canalele instanţei (Email, Webhook: fiecare cu starea, Save-ul şi
// testul lui) şi Regulile instanţei (praguri). Notificările MELE (per cont, „Alert events") au plecat
// în 3.7.1 în MyNotificationsTab, în grupul Personal: cine căuta în preferinţele lui nu mai dă peste
// SMTP-ul comun, iar un Viewer nu mai vede un tab „Notifications" cu alt conţinut decât un Owner.

// Ultima livrare reuşită / eşuată pe fiecare canal, persistată de gateway (email_alerts._record).
// Fără ea, un SMTP care picase de luni de zile era invizibil: eroarea mergea doar în log.
type Delivery = { ts: number; subject: string; error?: string } | null
type AlertStatus = {
  alert_email_last_sent: Delivery; alert_email_last_failed: Delivery
  alert_webhook_last_sent: Delivery; alert_webhook_last_failed: Delivery
}

// 3.7.1 (audit UX Setări C3/#6): pe telefon cele ~40 de checkbox-uri din Alert events aveau sub
// 24 px. Acelaşi tipar ca în Users/Roles (24 px sub `pointer: coarse`), iar eticheta `.wt-touch`
// umple celula, deci toată celula (≥ 44 px) e ţinta atingerii.
// (3.7.1, pasul 2: bifele au devenit <Switch>, cu ţintă de 44 px prin .wt-touch.)
type SmtpForm = { host: string; port: number; user: string; password: string; from_addr: string; to_addr: string; starttls: boolean; webhook: string }
type Channel = 'email' | 'webhook'

export default function AlertDeliveryTab() {
  const { t } = useI18n()
  const vis = useSectionVisible()   // 3.6: secţiunile fără permisiunea globală nu apar
  const [busy, setBusy] = useState(false)

  // praguri de alertă pe resurse
  // U04 — contractul „eroare ≠ gol" pe formulare: valorile de mai jos sunt doar IMPLICITE. Dacă
  // încărcarea pică, ele NU sunt setările de pe server — afişate ca atare păreau salvate, iar un
  // Save le scria peste configuraţia reală (praguri 90/90/90, SMTP gol = alerte pe email oprite).
  // Fiecare secţiune are starea ei; Save e blocat până când secţiunea s-a încărcat.
  const [thresholds, setThresholds] = useState({ cpu: 90, mem: 90, disk: 90 })
  const [thrState, setThrState] = useState<LoadState>({ status: 'loading' })
  // ultima valoare de pe server: „Unsaved changes" = formularul diferă de ea
  const [thrSaved, setThrSaved] = useState({ cpu: 90, mem: 90, disk: 90 })
  const [alertMsg, setAlertMsg] = useState('')
  const [alertErr, setAlertErr] = useState('')
  const loadThresholds = () => {
    setThrState({ status: 'loading' })
    return api<{ cpu: number; mem: number; disk: number }>('/api/settings/alerts')
      .then((r) => { setThresholds(r); setThrSaved(r); setThrState({ status: 'ok' }) })
      .catch((e) => setThrState({ status: 'error', error: errText(e, t) }))
  }
  async function saveThresholds() {
    if (!canSave(thrState)) return
    // eroarea lângă butonul ei: setSmtpErr o afişa cu DOUĂ secţiuni mai sus, lângă butoanele
    // SMTP — apăsai „salvează praguri" şi eroarea apărea în altă parte (sau în afara ecranului)
    setAlertMsg(''); setAlertErr(''); setBusy(true)
    try {
      await api('/api/settings/alerts', { method: 'POST', body: JSON.stringify(thresholds) })
      setThrSaved(thresholds)
      setAlertMsg(t('settings.thresholdsSaved'))
    } catch (err) {
      setAlertErr(errText(err, t) || t('settings.error'))
    } finally { setBusy(false) }
  }

  // SMTP (alerte pe email) + webhook
  const [smtp, setSmtp] = useState<SmtpForm>({
    host: '', port: 587, user: '', password: '', from_addr: '', to_addr: '', starttls: true, webhook: '',
  })
  const [smtpSaved, setSmtpSaved] = useState<SmtpForm | null>(null)
  const [smtpHasPw, setSmtpHasPw] = useState(false)
  // mesajul stă în cardul canalului care l-a produs (Email sau Webhook). Ambele carduri trimit
  // ACELAŞI POST /api/settings/smtp, cu tot formularul — exact ca înainte de împărţire.
  const [chan, setChan] = useState<Channel>('email')
  const [smtpMsg, setSmtpMsg] = useState('')
  const [smtpErr, setSmtpErr] = useState('')
  const [smtpTesting, setSmtpTesting] = useState(false)
  const [alertStatus, setAlertStatus] = useState<AlertStatus | null>(null)
  const [smtpState, setSmtpState] = useState<LoadState>({ status: 'loading' })
  // `quiet`: reîncărcarea de după un save reuşit nu ascunde formularul cât aşteaptă
  const loadSmtp = (quiet = false) => {
    if (!quiet) setSmtpState({ status: 'loading' })
    return api<{ host?: string; port?: number; user?: string; from_addr?: string; to_addr?: string
          starttls: boolean; webhook?: string; has_password: boolean; status?: AlertStatus }>('/api/settings/smtp').then((c) => {
      const loaded = { host: c.host || '', port: c.port || 587, user: c.user || '', password: '',
        from_addr: c.from_addr || '', to_addr: c.to_addr || '', starttls: c.starttls, webhook: c.webhook || '' }
      setSmtp(loaded); setSmtpSaved(loaded)
      setSmtpHasPw(c.has_password)
      setAlertStatus(c.status ?? null)
      setSmtpState({ status: 'ok' })
    }).catch((e) => setSmtpState({ status: 'error', error: errText(e, t) }))
  }
  // Orice schimbare SMTP/webhook cere parola contului (vezi save_smtp în gateway — SMTP-ul
  // poartă codurile de email, deci e destinaţie de exfiltrare). Încercăm întâi fără: o salvare
  // fără schimbări trece tăcut; la 401 cerem parola şi repetăm o dată.
  async function postSmtp() {
    // peste un formular neîncărcat (valori implicite) NU trimitem nimic — ar şterge SMTP-ul real
    if (!canSave(smtpState)) throw new Error(t('settings.notLoadedNoSave'))
    try {
      await api('/api/settings/smtp', { method: 'POST', body: JSON.stringify(smtp) })
    } catch (err) {
      if (!(err instanceof ApiError) || err.status !== 401) throw err
      const acct = await askSecret(t('settings.reauthPrompt'))
      if (acct === null) throw err          // anulat: eroarea originală rămâne vizibilă
      await api('/api/settings/smtp', { method: 'POST',
        body: JSON.stringify({ ...smtp, current_password: acct }) })
    }
  }
  async function saveSmtp(which: Channel) {
    setChan(which); setSmtpMsg(''); setSmtpErr(''); setBusy(true)
    try {
      await postSmtp()
      setSmtp((s) => ({ ...s, password: '' }))
      await loadSmtp(true)
      setSmtpMsg(t('settings.smtp.saved'))
    } catch (err) {
      setSmtpErr(errText(err, t) || t('settings.error'))
    } finally { setBusy(false) }
  }
  async function testSmtp() {
    setChan('email'); setSmtpMsg(''); setSmtpErr(''); setSmtpTesting(true)
    try {
      // salvează ÎNTÂI ce e în formular: altfel testul rulează pe configurația veche şi fluxul
      // natural „completez → testez" testează altceva
      await postSmtp()
      setSmtp((s) => ({ ...s, password: '' }))
      await loadSmtp(true)
      await api('/api/settings/smtp/test', { method: 'POST' })
      setSmtpMsg(t('settings.smtp.testSent'))
    } catch (err) {
      setSmtpErr(errText(err, t) || t('settings.error'))
    } finally { setSmtpTesting(false) }
  }

  // Test pe webhook: acelaşi tipar ca testul SMTP (salvează întâi formularul), dar posteaza pe canalul
  // de chat — înainte singurul test trimitea email, deci un webhook greşit se vedea abia la o alertă pierdută
  async function testWebhook() {
    setChan('webhook'); setSmtpMsg(''); setSmtpErr(''); setSmtpTesting(true)
    try {
      await postSmtp()
      setSmtp((s) => ({ ...s, password: '' }))
      await loadSmtp(true)
      await api('/api/settings/webhook/test', { method: 'POST' })
      setSmtpMsg(t('settings.smtp.webhookTestSent'))
    } catch (err) {
      setSmtpErr(errText(err, t) || t('settings.error'))
    } finally { setSmtpTesting(false) }
  }


  useEffect(() => { void loadSmtp(); void loadThresholds() }, [])

  const emailDirty = !!smtpSaved && (smtp.password !== '' || (['host', 'port', 'user', 'from_addr', 'to_addr', 'starttls'] as const)
    .some((k) => smtp[k] !== smtpSaved[k]))
  const webhookDirty = !!smtpSaved && smtp.webhook !== smtpSaved.webhook
  const thrDirty = (['cpu', 'mem', 'disk'] as const).some((k) => thresholds[k] !== thrSaved[k])
  // „au plecat alertele?" — ultimul trimis şi ultimul eşuat pe un canal; un eşec mai recent decât
  // ultimul succes e roşu, altfel e doar istoric
  const delivery = (ch: Channel) => {
    if (!alertStatus) return null
    const sent = ch === 'email' ? alertStatus.alert_email_last_sent : alertStatus.alert_webhook_last_sent
    const failed = ch === 'email' ? alertStatus.alert_email_last_failed : alertStatus.alert_webhook_last_failed
    if (!sent && !failed) {
      return ch === 'email' ? <p className="text-xs text-slate-500">{t('settings.smtp.neverSent')}</p> : null
    }
    const failedRecent = !!failed && (!sent || failed.ts > sent.ts)
    return (
      <p className={`text-xs ${failedRecent ? 'wt-danger break-words' : 'text-slate-500'}`}>
        {sent && t(ch === 'email' ? 'settings.smtp.lastSent' : 'settings.smtp.webhookLastSent',
          { when: fmtTs(sent.ts), subject: sent.subject })}
        {sent && failed ? ' · ' : ''}
        {failed && t(ch === 'email' ? 'settings.smtp.lastFailed' : 'settings.smtp.webhookLastFailed',
          { when: fmtTs(failed.ts), error: failed.error || '' })}
      </p>
    )
  }
  const chanStatus = (ch: Channel) => (
    <>
      <span role="status" className={chan === ch && smtpMsg ? 'text-sm wt-good' : 'sr-only'}>{chan === ch ? smtpMsg : ''}</span>
      <span id={`${ch}-error`} role="alert" className={chan === ch && smtpErr ? 'text-sm wt-danger' : 'sr-only'}>{chan === ch ? smtpErr : ''}</span>
    </>
  )
  const configured = (on: boolean) => (
    <Badge tone={on ? 'ok' : 'neutral'} size="md">{on ? t('settings.channel.on') : t('settings.channel.off')}</Badge>
  )

  return (
    <div className="space-y-4">
      {/* ── Canale (instanţă): pe unde pleacă alertele ── */}
      {(vis('smtp') || vis('webhook')) && <h3 className={eyebrow}>{t('settings.notif.channels')}</h3>}
      <SettingsSection data-setting-id="smtp" hidden={!vis('smtp')} headingLevel={4} instanceWide
        title={t('settings.smtp.title')} titleExtra={<>{smtpSaved && configured(!!smtpSaved.host)}<HelpTip id="smtp" /></>}
        description={t('settings.smtp.hint')}
        dirty={canSave(smtpState) && emailDirty}
        footer={canSave(smtpState) ? <>
          <Button variant="primary" type="button" disabled={busy} onClick={() => { void saveSmtp('email') }}>
            {t('settings.save')}
          </Button>
          <Button variant="secondary" type="button" disabled={smtpTesting} onClick={() => { void testSmtp() }}>
            {smtpTesting && chan === 'email' ? t('settings.smtp.sending') : t('settings.smtp.sendTest')}
          </Button>
          {chanStatus('email')}
        </> : undefined}>
        <NotLoaded state={smtpState} onRetry={() => { void loadSmtp() }} />
        {canSave(smtpState) && (<div className="flex flex-col gap-3">
          <div className="flex flex-col gap-3 sm:flex-row">
            <Field label={t('settings.smtp.host')} className="min-w-0 flex-1">
              <input value={smtp.host} onChange={(e) => setSmtp({ ...smtp, host: e.target.value })}
                placeholder={t('settings.smtp.hostPlaceholder')} spellCheck={false}
                aria-invalid={chan === 'email' && smtpErr ? true : undefined}
                aria-describedby={chan === 'email' && smtpErr ? 'email-error' : undefined} className={field} />
            </Field>
            <Field label={t('settings.smtp.port')} className="sm:w-28 sm:shrink-0">
              <input type="number" value={smtp.port} onChange={(e) => setSmtp({ ...smtp, port: +e.target.value })} className={field} />
            </Field>
          </div>
          <Field label={t('settings.smtp.user')}>
            <input value={smtp.user} onChange={(e) => setSmtp({ ...smtp, user: e.target.value })} autoComplete="off" className={field} />
          </Field>
          <Field label={t('settings.smtp.password')} hint={smtpHasPw ? t('settings.backup.keepStoredHint') : undefined}>
            <input type="password" value={smtp.password} onChange={(e) => setSmtp({ ...smtp, password: e.target.value })}
              autoComplete="off" className={field} />
          </Field>
          <Field label={t('settings.smtp.from')}>
            <input value={smtp.from_addr} onChange={(e) => setSmtp({ ...smtp, from_addr: e.target.value })}
              placeholder={t('settings.smtp.fromPlaceholder')} className={field} />
          </Field>
          <Field label={t('settings.smtp.to')}>
            <input value={smtp.to_addr} onChange={(e) => setSmtp({ ...smtp, to_addr: e.target.value })}
              placeholder={t('settings.smtp.toPlaceholder')} className={field} />
          </Field>
          <Switch checked={smtp.starttls} onChange={(v) => setSmtp({ ...smtp, starttls: v })} label={t('settings.smtp.starttls')} />
          {delivery('email')}
        </div>)}
      </SettingsSection>

      {/* webhook: aceleaşi alerte, dar unde le vezi imediat. Independent de SMTP; propriul card, cu
          id-ul lui de secţiune (căutarea din Setări duce aici) */}
      <SettingsSection data-setting-id="webhook" hidden={!vis('webhook')} headingLevel={4} instanceWide
        title={t('settings.smtp.webhook')} titleExtra={<>{smtpSaved && configured(!!smtpSaved.webhook.trim())}<HelpTip id="webhook" /></>}
        description={t('settings.smtp.webhookHint')}
        dirty={canSave(smtpState) && webhookDirty}
        footer={canSave(smtpState) ? <>
          <Button variant="primary" type="button" disabled={busy} onClick={() => { void saveSmtp('webhook') }}>
            {t('settings.save')}
          </Button>
          <Button variant="secondary" type="button" disabled={smtpTesting || !smtp.webhook.trim()}
            aria-describedby={!smtp.webhook.trim() ? 'webhook-test-why' : undefined} onClick={() => { void testWebhook() }}>
            {smtpTesting && chan === 'webhook' ? t('settings.smtp.sending') : t('settings.smtp.testWebhook')}
          </Button>
          {!smtp.webhook.trim() && <span id="webhook-test-why" className="text-xs text-slate-500">{t('settings.smtp.whyWebhookTest')}</span>}
          {chanStatus('webhook')}
        </> : undefined}>
        {/* fără încărcare reuşită nu arătăm formularul: un Save ar scrie valori implicite (U04) */}
        {!vis('smtp') && <NotLoaded state={smtpState} onRetry={() => { void loadSmtp() }} />}
        {canSave(smtpState) && (<div className="flex flex-col gap-3">
          <Field label={t('settings.smtp.webhookUrl')}>
            <input value={smtp.webhook} onChange={(e) => setSmtp({ ...smtp, webhook: e.target.value })}
              placeholder={t('settings.smtp.webhookPlaceholder')} spellCheck={false} className={field} />
          </Field>
          {delivery('webhook')}
        </div>)}
      </SettingsSection>

      {/* 3.9: a patra destinaţie — publicarea evenimentelor pe un broker MQTT (EVENT-PUBLISHING.md §11.2) */}
      {vis('mqtt') && <MqttCard />}

      {/* ── Reguli (instanţă): când se declanşează o alertă ── */}
      {vis('resourceAlerts') && <h3 className={`${eyebrow} pt-2`}>{t('settings.notif.rules')}</h3>}
      <SettingsSection data-setting-id="resourceAlerts" hidden={!vis('resourceAlerts')} headingLevel={4} instanceWide
        title={t('settings.alerts.title')} titleExtra={<HelpTip id="resourceAlerts" />}
        description={t('settings.alerts.hint')}
        dirty={canSave(thrState) && thrDirty}
        footer={canSave(thrState) ? <>
          <Button variant="primary" type="button" disabled={busy} onClick={() => { void saveThresholds() }}>
            {t('settings.alerts.saveThresholds')}
          </Button>
          <span role="status" className={alertMsg ? 'text-sm wt-good' : 'sr-only'}>{alertMsg}</span>
          <span role="alert" className={alertErr ? 'text-sm wt-danger' : 'sr-only'}>{alertErr}</span>
        </> : undefined}>
        <NotLoaded state={thrState} onRetry={() => { void loadThresholds() }} />
        {canSave(thrState) && (<div className="flex flex-wrap items-center gap-x-5 gap-y-3">
          {([['cpu', 'CPU'], ['mem', 'RAM'], ['disk', t('settings.alerts.disk')]] as const).map(([k, label]) => (
            <div key={k} className="flex items-center gap-1.5">
              <Field inline label={label}>
                <input type="number" min={0} max={100} value={thresholds[k]}
                  aria-label={t('settings.alerts.thresholdAria', { label })}
                  onChange={(e) => setThresholds({ ...thresholds, [k]: Math.max(0, Math.min(100, +e.target.value)) })}
                  className={`${field} w-20`} />
              </Field>
              <span className="text-sm text-slate-500" aria-hidden="true">%</span>
            </div>
          ))}
        </div>)}
      </SettingsSection>

    </div>
  )
}

// ── Event publishing (MQTT, 3.9; docs/design/EVENT-PUBLISHING.md §11.2) ─────────────────────────
// Cardul e subţire: logica (validare, ce se trimite, starea legăturii, ACL-ul, comanda de
// re-provizionare) stă în lib/mqttEvents.ts. Serverul decide tot: Owner pentru pornire, Reconnect şi
// decizia de restore; re-auth pentru ORICE schimbare (a opri alertele e un scop al atacatorului).
// Două salvări separate: conexiunea (refuzată cât o retragere e în aşteptare) şi „ce se publică”
// (comutatoarele se salvează oricând şi se aplică imediat, fără reconectare).
const MQTT_RETURN = { cat: 'alerte', section: 'mqtt' }

function MqttCard() {
  const { t } = useI18n()
  const perms = usePerms()
  const owner = !!perms?.owner
  const me = useSelfRow()
  const { reauth } = useAccessReauth(me, { returnTo: MQTT_RETURN })
  const [state, setState] = useState<LoadState>({ status: 'loading' })
  const [cfg, setCfg] = useState<MqttConfig | null>(null)
  const [rev, setRev] = useState(0)
  const [form, setForm] = useState<MqttForm | null>(null)
  const [saved, setSaved] = useState<MqttForm | null>(null)
  const [kinds, setKinds] = useState<Record<string, boolean>>({})
  const [meta, setMeta] = useState<MqttSwitches['meta']>({ names: true, emails: false, ips: false })
  const [busy, setBusy] = useState('')
  const [msg, setMsg] = useState<{ where: string; ok: boolean; text: string } | null>(null)
  const [decision, setDecision] = useState<HoldDecision | null>(null)
  const [stopped, setStopped] = useState(false)
  const [inc, setInc] = useState('')
  const [copied, setCopied] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)

  const applyRoute = (c: MqttConfig) => {
    const f = formFromConfig(c)
    setCfg(c); setRev(c.rev); setForm(f); setSaved(f)
  }
  const applySwitches = (c: MqttConfig) => {
    setCfg(c); setKinds({ ...c.switches.kinds }); setMeta({ ...c.switches.meta })
  }
  const load = () => {
    setState({ status: 'loading' })
    return api<MqttConfig>('/api/settings/mqtt').then((c) => {
      applyRoute(c); applySwitches(c); setDecision(c.hold.suggest || null); setState({ status: 'ok' })
    }).catch((e) => setState({ status: 'error', error: errText(e, t) }))
  }
  useEffect(() => { void load() }, [])
  // starea legăturii se reîmprospătează singură; formularul NU (o editare în curs nu se pierde)
  useEffect(() => {
    const id = setInterval(() => { api<MqttConfig>('/api/settings/mqtt').then(setCfg).catch(() => undefined) }, 15000)
    return () => clearInterval(id)
  }, [])

  const say = (where: string, ok: boolean, text: string) => setMsg({ where, ok, text })
  const status = (where: string) => (
    <>
      <span role="status" className={msg?.where === where && msg.ok ? 'text-sm wt-good' : 'sr-only'}>
        {msg?.where === where && msg.ok ? msg.text : ''}</span>
      <span role="alert" className={msg?.where === where && !msg.ok ? 'text-sm wt-danger break-words' : 'sr-only'}>
        {msg?.where === where && !msg.ok ? msg.text : ''}</span>
    </>
  )
  async function post(where: string, path: string, body: object, okKey: string, then: (c: MqttConfig) => void) {
    setMsg(null); setBusy(where)
    try {
      const r = await reauth(t('settings.mqtt.reauth'), (cred) =>
        api<MqttConfig>(path, { method: 'POST', body: JSON.stringify({ ...body, ...cred }) }))
      if (r === null) return
      then(r)
      say(where, true, t(okKey))
    } catch (e) {
      say(where, false, errText(e, t) || t('settings.error'))
    } finally { setBusy('') }
  }
  const copy = async (text: string) => {
    if (await copyText(text)) { setCopied(text); setTimeout(() => setCopied(''), 1500) }
  }
  const copyBtn = (text: string, label: string) => (
    <Button variant="secondary" size="sm" type="button" aria-label={label} onClick={() => { void copy(text) }}>
      {copied === text ? t('settings.mqtt.copied') : t('settings.mqtt.copy')}
    </Button>
  )

  if (!cfg || !form || !saved) {
    return (
      <MqttShell titleExtra={<HelpTip id="mqtt" />}>
        <NotLoaded state={state} onRetry={() => { void load() }} />
      </MqttShell>
    )
  }

  const st = cfg.status
  const lv = linkView(cfg)
  const managed = cfg.managed
  const useManaged = form.source === 'managed'
  const routeChanged = routeDirty(form, saved)
  const patch = switchesPatch(cfg.switches, kinds, meta)
  const uErr = useManaged ? null : urlError(form.url)
  const pErr = prefixError(form.prefix)
  const ca = caSummary(form.ca_pem)
  const routeInvalid = !!uErr || !!pErr || !ca.ok || (form.enabled && !useManaged && !form.url.trim())
  const enableBlocked = !owner && !saved.enabled      // pornirea e a Owner-ului (serverul refuză oricum)
  const topics = topicsOf(form.prefix, cfg.mqtt_id)
  const handoffs = visibleHandoffs(cfg.handoffs)
  const incomplete = incompleteFamilies(st.snapshot.families)
  const losses = lossesOf(st.events.lost_24h)
  const certDays = certDaysLeft(st.cert_not_after)
  const idMismatch = useManaged && !!managed.id && !!cfg.mqtt_id && managed.id !== cfg.mqtt_id
  const hold = cfg.hold
  const decideReady = owner && !!decision && !hold.unreadable
    && (decision === 'copy' || (stopped && incValid(inc)))
  const groups = groupEvents(cfg.switches.catalog)
  const label = (k: string) => (KIND_LABEL[k] ? t(KIND_LABEL[k]) : k)
  const row = 'flex flex-wrap items-baseline gap-x-2 gap-y-1 text-xs text-slate-400'

  const saveRoute = () => post('route', '/api/settings/mqtt', routeBody(form, rev), 'settings.mqtt.saved', applyRoute)
  const saveSwitches = () => {
    if (!patch) return
    void post('switches', '/api/settings/mqtt', { switches_only: true, switches_rev: cfg.switches.rev, ...patch },
      'settings.mqtt.switchesSaved', applySwitches)
  }
  const test = async () => {
    setMsg(null); setBusy('test')
    try {
      const r = await api<{ result: string }>('/api/settings/mqtt/test', { method: 'POST' })
      say('route', r.result === 'ok', t(testResultKey(r.result)))
    } catch (e) {
      say('route', false, errText(e, t) || t('settings.error'))
    } finally { setBusy('') }
  }
  const onCaFile = (file: File | undefined) => {
    if (!file) return
    if (file.size > CA_MAX) { say('route', false, t('err.settings.mqttCaInvalid')); return }
    void file.text().then((txt) => {
      if (!caSummary(txt).ok) { say('route', false, t('err.settings.mqttCaInvalid')); return }
      setForm({ ...form, ca_pem: txt.trim() + '\n' })
    })
  }

  return (
    <MqttShell titleExtra={<><Badge tone={lv.tone} size="md">{t(lv.key, lv.vars)}</Badge><HelpTip id="mqtt" /></>}
      dirty={routeChanged}
      footer={<>
        <Button variant="primary" type="button" disabled={!!busy || !routeChanged || routeInvalid || hold.held}
          onClick={() => { void saveRoute() }}>{t('settings.save')}</Button>
        <Button variant="secondary" type="button" disabled={!!busy || hold.held || !saved.enabled}
          aria-describedby={!saved.enabled ? 'mqtt-test-why' : undefined}
          onClick={() => { void test() }}>{busy === 'test' ? t('settings.mqtt.testing') : t('settings.mqtt.test')}</Button>
        {(cfg.collision || st.collision) && (
          <Button variant="secondary" type="button" disabled={!!busy || !owner}
            onClick={() => { void post('route', '/api/settings/mqtt/reconnect', { rev }, 'settings.mqtt.reconnected', applyRoute) }}>
            {t('settings.mqtt.reconnect')}</Button>
        )}
        {!saved.enabled && <span id="mqtt-test-why" className="text-xs text-slate-500">{t('settings.mqtt.testWhy')}</span>}
        {status('route')}
      </>}>
      <div className="flex flex-col gap-4">
        {/* ── oprirea după un restore / o mutare (§12.2): nicio conexiune până decide un Owner ── */}
        {hold.held && (
          <div role="group" aria-labelledby="mqtt-hold-h" className="rounded-xl border border-rose-500/40 bg-rose-500/5 p-3">
            <p id="mqtt-hold-h" className="text-sm font-semibold wt-danger">{t('settings.mqtt.hold.title')}</p>
            <p className="mt-1 text-xs text-slate-300">{t('settings.mqtt.hold.body')}</p>
            <ul className="mt-1 list-disc pl-5 text-xs text-slate-400">
              {hold.reasons.map((r) => <li key={r}>{HOLD_REASON[r] ? t(HOLD_REASON[r]) : r}</li>)}
              {hold.binding_mismatch.length > 0 && (
                <li>{t('settings.mqtt.hold.mismatch', { fields: hold.binding_mismatch.join(', ') })}</li>)}
            </ul>
            {hold.unreadable ? (
              <p className="mt-2 text-xs wt-danger">{t('settings.mqtt.hold.unreadable')}</p>
            ) : (
              <div className="mt-3 flex flex-col gap-3">
                <SegmentedControl<HoldDecision> label={t('settings.mqtt.hold.choose')} value={decision}
                  onChange={(v) => setDecision(v)} disabled={!owner}
                  options={[{ value: 'replaces', label: t('settings.mqtt.hold.replaces') },
                    { value: 'copy', label: t('settings.mqtt.hold.copy') }]} />
                {hold.suggest && (
                  <p className="text-xs text-slate-400">{t(hold.suggest === 'copy' ? 'settings.mqtt.hold.suggestCopy'
                    : 'settings.mqtt.hold.suggestReplaces')}</p>)}
                {decision === 'replaces' && (<>
                  <p className="text-xs text-slate-300">{t('settings.mqtt.hold.replacesBody')}</p>
                  <Switch checked={stopped} onChange={setStopped} disabled={!owner}
                    label={t('settings.mqtt.hold.stopped')} />
                  <Field label={t('settings.mqtt.hold.originalInc')} hint={t('settings.mqtt.hold.originalIncHint')}
                    error={incValid(inc) ? undefined : t('err.settings.mqttIncInvalid')}>
                    <input value={inc} onChange={(e) => setInc(e.target.value)} spellCheck={false} autoComplete="off"
                      maxLength={16} disabled={!owner} placeholder="0123456789abcdef" className={`${field} font-mono sm:w-60`} />
                  </Field>
                  {inc.trim() === '' && <p className="text-xs wt-warn">{t('settings.mqtt.hold.noIncWarn')}</p>}
                </>)}
                {decision === 'copy' && <p className="text-xs text-slate-300">{t('settings.mqtt.hold.copyBody')}</p>}
                <div className="flex flex-wrap items-center gap-2">
                  <Button variant="danger" type="button" disabled={!!busy || !decideReady}
                    onClick={() => { void post('hold', '/api/settings/mqtt/hold', decision === 'copy'
                      ? { hold_rev: hold.hold_rev, decision: 'copy' }
                      : { hold_rev: hold.hold_rev, decision: 'replaces', original_stopped: stopped, original_inc: inc.trim().toLowerCase() },
                    'settings.mqtt.hold.decided', (c) => { applyRoute(c); applySwitches(c) }) }}>
                    {t('settings.mqtt.hold.decide')}</Button>
                  {!owner && <span className="text-xs text-slate-500">{t('settings.mqtt.ownerOnly')}</span>}
                  {status('hold')}
                </div>
              </div>
            )}
          </div>
        )}
        {hold.unlink_failed && <p className="text-xs wt-warn">{t('settings.mqtt.hold.unlinkFailed')}</p>}

        {/* ── retrageri nerezolvate (§11.3): arătate şi cu publicarea oprită ── */}
        {handoffs.length > 0 && (
          <div className="flex flex-col gap-2">
            <h5 className="text-xs font-semibold text-slate-300">{t('settings.mqtt.handoff.title')}</h5>
            {handoffs.map((h) => (
              <div key={h.op_id} className="rounded-xl border border-amber-500/40 bg-amber-500/5 p-3 text-xs">
                <p className="text-slate-300">
                  <span className="font-mono break-all">{h.old_url} · {h.old_prefix}</span>{' — '}
                  {h.blocked ? t('settings.mqtt.handoff.blocked')
                    : HANDOFF_STATE[h.state] ? t(HANDOFF_STATE[h.state]) : h.state}
                  {h.code ? ` (${h.code})` : ''}
                </p>
                {h.unresolved && h.cleanup && (<>
                  <p className="mt-1 text-slate-400">{t('settings.mqtt.handoff.cleanup')}</p>
                  <div className="mt-1 flex items-center gap-2">
                    <CodeLine label={t('settings.mqtt.handoff.cleanupLabel')} className="rounded-md bg-ink-900 px-2 py-1 text-xs text-slate-200">
                      {h.cleanup}</CodeLine>
                    {copyBtn(h.cleanup, t('settings.mqtt.handoff.cleanupLabel'))}
                  </div>
                </>)}
                {(h.unresolved || h.blocked) && (
                  <div className="mt-2 flex flex-wrap items-center gap-2">
                    <Button variant="secondary" size="sm" type="button" disabled={!!busy || (h.blocked && !owner)}
                      onClick={() => { void post('handoff', '/api/settings/mqtt/retired', { op_id: h.op_id },
                        'settings.mqtt.handoff.dismissed', applyRoute) }}>
                      {h.blocked ? t('settings.mqtt.handoff.discard') : t('settings.mqtt.handoff.dismiss')}</Button>
                    {h.blocked && !owner && <span className="text-slate-500">{t('settings.mqtt.ownerOnly')}</span>}
                  </div>
                )}
              </div>
            ))}
            {status('handoff')}
          </div>
        )}

        {/* ── starea: legătura + alerts.mqtt, snapshot, coadă ── */}
        <div className="flex flex-col gap-1">
          <p className={row}>
            <span>{t('settings.mqtt.status.health')}</span>
            {cfg.health
              ? <Badge tone={healthTone(cfg.health.severity)}>{cfg.health.key
                ? t('health.msg.' + cfg.health.key, cfg.health.params) : t('settings.mqtt.status.unknown')}</Badge>
              : <span>{t('settings.mqtt.status.quiet')}</span>}
          </p>
          {st.connected && st.connected_since > 0 && (
            <p className={row}>{t('settings.mqtt.status.since', { when: fmtTs(st.connected_since) })}</p>)}
          {!st.connected && st.last_error && (
            <p className={row}>{t('settings.mqtt.status.lastError', { code: st.last_error,
              when: st.last_error_at ? fmtTs(st.last_error_at) : '-' })}</p>)}
          {saved.enabled && (<>
            <p className={row}>{t('settings.mqtt.status.snapshot', { seq: st.snapshot.seq, size: st.snapshot.size,
              conditions: st.snapshot.conditions, unknown: st.snapshot.unknown,
              puback: st.snapshot.last_puback === null ? '-' : '0x' + st.snapshot.last_puback.toString(16).padStart(2, '0') })}</p>
            {incomplete.length > 0 && <p className={row}>{t('settings.mqtt.status.incomplete', { families: incomplete.join(', ') })}</p>}
            <p className={row}>{t('settings.mqtt.status.queue', { queued: st.events.queued, lost: losses })}</p>
            {certDays !== null && <p className={row}>{t('settings.mqtt.status.cert', { days: certDays })}</p>}
          </>)}
          {cfg.mqtt_id && (
            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>{t('settings.mqtt.id')}</span>
              <code className="font-mono text-slate-200 break-all">{cfg.mqtt_id}</code>
              {copyBtn(cfg.mqtt_id, t('settings.mqtt.id'))}
            </div>)}
          {st.incarnation && (
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span>{t('settings.mqtt.incarnation')}</span>
              <code className="font-mono text-slate-200">{st.incarnation}</code>
              {copyBtn(st.incarnation, t('settings.mqtt.incarnation'))}
              <span className="text-slate-500">{t('settings.mqtt.incarnationHint')}</span>
            </div>)}
        </div>

        {/* ── conexiunea ── */}
        <div className="flex flex-col gap-3">
          <h5 className="text-xs font-semibold text-slate-300">{t('settings.mqtt.connection')}</h5>
          {cfg.from_env && <p className="text-xs wt-warn">{t('settings.mqtt.fromEnv')}</p>}
          {cfg.env_error && <p className="text-xs wt-danger">{t('settings.mqtt.envError', { code: cfg.env_error })}</p>}
          <Switch checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })}
            disabled={enableBlocked && !form.enabled} label={t('settings.mqtt.enabled')}
            hint={enableBlocked ? t('settings.mqtt.enableOwner') : t('settings.mqtt.enabledHint')} />
          {(managed.present || useManaged) && (
            <SegmentedControl<'managed' | 'stored'> label={t('settings.mqtt.source')} value={form.source}
              onChange={(v) => setForm({ ...form, source: v })}
              options={[{ value: 'managed', label: t('settings.mqtt.source.managed'), disabled: !managed.present },
                { value: 'stored', label: t('settings.mqtt.source.custom') }]} />)}
          {useManaged ? (
            <div className="flex flex-col gap-1 text-xs text-slate-400">
              {managed.present && managed.valid === false && <p className="wt-danger">{t('err.settings.mqttManagedMissing')}</p>}
              {!managed.present && <p className="wt-danger">{t('settings.mqtt.managedGone')}</p>}
              {managed.valid && (<>
                <p>{t('settings.mqtt.managedDetails', { url: managed.url ?? '', user: managed.username ?? '' })}</p>
                <p>{managed.has_password ? t('settings.mqtt.passwordSet') : t('settings.mqtt.passwordMissing')}</p>
                <p>{t('settings.mqtt.managedRotation')}</p>
              </>)}
              {cfg.managed_error === 'managed_moved' && <p className="wt-danger">{t('settings.mqtt.managedMovedBody')}</p>}
              {idMismatch && (<>
                <p className="wt-warn">{t('settings.mqtt.managedIdMismatch', { theirs: managed.id ?? '', ours: cfg.mqtt_id })}</p>
                <div className="flex items-start gap-2">
                  <CodeLine pre label={t('settings.mqtt.reprovision')} className="rounded-md bg-ink-900 px-2 py-1 text-xs text-slate-200">
                    {reprovisionCommand(cfg.mqtt_id)}</CodeLine>
                  {copyBtn(reprovisionCommand(cfg.mqtt_id), t('settings.mqtt.reprovision'))}
                </div>
                <p>{t('settings.mqtt.reprovisionRule', { placeholder: REVOKE_PLACEHOLDER })}</p>
              </>)}
            </div>
          ) : (<>
            <Field label={t('settings.mqtt.url')} error={uErr ? t(uErr) : undefined}>
              <input value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} spellCheck={false}
                placeholder="mqtts://broker.example.org:8883" autoComplete="off" className={field} />
            </Field>
            <Field label={t('settings.mqtt.username')}>
              <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })}
                autoComplete="off" spellCheck={false} className={field} />
            </Field>
            <Field label={t('settings.mqtt.password')}
              hint={saved.source === 'stored' && cfg.has_password && !form.clearPassword ? t('settings.mqtt.passwordKeep') : undefined}>
              <input type="password" value={form.password} autoComplete="new-password"
                onChange={(e) => setForm({ ...form, password: e.target.value, clearPassword: false })} className={field} />
            </Field>
            {saved.source === 'stored' && cfg.has_password && (
              <Switch checked={form.clearPassword} onChange={(v) => setForm({ ...form, clearPassword: v, password: '' })}
                label={t('settings.mqtt.clearPassword')} />)}
            <div className="flex flex-col gap-1">
              <span className="text-sm font-medium text-slate-300">{t('settings.mqtt.ca')}</span>
              <p className="text-xs text-slate-500">{t('settings.mqtt.caHint')}</p>
              <div className="flex flex-wrap items-center gap-2">
                <input ref={fileRef} type="file" accept=".pem,.crt,.cer,text/plain" className="sr-only" tabIndex={-1}
                  aria-label={t('settings.mqtt.caUpload')}
                  onChange={(e) => { onCaFile(e.target.files?.[0]); e.target.value = '' }} />
                <Button variant="secondary" size="sm" type="button" onClick={() => fileRef.current?.click()}>
                  {t('settings.mqtt.caUpload')}</Button>
                {form.ca_pem && (<>
                  <span className="text-xs text-slate-400">{t('settings.mqtt.caCount', { count: ca.count })}</span>
                  <Button variant="ghost" size="sm" type="button" onClick={() => setForm({ ...form, ca_pem: '' })}>
                    {t('settings.mqtt.caRemove')}</Button>
                </>)}
                {!form.ca_pem && <span className="text-xs text-slate-500">{t('settings.mqtt.caSystem')}</span>}
              </div>
            </div>
          </>)}
          <div className="flex flex-col gap-3 sm:flex-row">
            <Field label={t('settings.mqtt.prefix')} error={pErr ? t(pErr) : undefined} className="min-w-0 flex-1">
              <input value={form.prefix} onChange={(e) => setForm({ ...form, prefix: e.target.value })}
                spellCheck={false} autoComplete="off" className={field} />
            </Field>
            <Field label={t('settings.mqtt.name')} hint={t('settings.mqtt.nameHint')} className="min-w-0 flex-1">
              <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} spellCheck={false}
                autoComplete="off" className={field} />
            </Field>
          </div>
          {useManaged && form.prefix.trim() !== 'evershell' && <p className="text-xs wt-warn">{t('settings.mqtt.managedPrefix')}</p>}
          <div className="flex flex-col gap-1 text-xs text-slate-400">
            <p>{t('settings.mqtt.topics', { snapshot: topics.snapshot, events: topics.events, status: topics.status })}</p>
            {!useManaged && cfg.mqtt_id && (<>
              <p>{t('settings.mqtt.aclHint')}</p>
              <div className="flex items-start gap-2">
                <CodeLine pre label={t('settings.mqtt.acl')} className="rounded-md bg-ink-900 px-2 py-1 text-xs text-slate-200">
                  {aclSnippet(form.prefix, cfg.mqtt_id, form.username)}</CodeLine>
                {copyBtn(aclSnippet(form.prefix, cfg.mqtt_id, form.username), t('settings.mqtt.acl'))}
              </div>
            </>)}
          </div>
        </div>

        {/* ── ce se publică: comutatoarele (se salvează oricând, se aplică imediat) ── */}
        <div className="flex flex-col gap-3 border-t border-ink-700/70 pt-3">
          <h5 className="text-xs font-semibold text-slate-300">{t('settings.mqtt.published')}</h5>
          {cfg.switches.kinds_unreadable && <p className="text-xs wt-warn">{t('settings.mqtt.kindsUnreadable')}</p>}
          <div className="flex flex-col gap-2">
            <Switch checked={meta.names} onChange={(v) => setMeta({ ...meta, names: v })} label={t('settings.mqtt.meta.names')}
              hint={t('settings.mqtt.note.namesVerbatim')} />
            <Switch checked={meta.emails} onChange={(v) => setMeta({ ...meta, emails: v })} label={t('settings.mqtt.meta.emails')} />
            <Switch checked={meta.ips} onChange={(v) => setMeta({ ...meta, ips: v })} label={t('settings.mqtt.meta.ips')} />
          </div>
          <p className="text-xs text-slate-500">{t('settings.mqtt.note.alwaysLeave')}</p>
          <p className="text-xs text-slate-500">{t('settings.mqtt.note.retract')}</p>
          <div className="flex flex-col gap-1">
            <span className="text-xs font-semibold text-slate-400">{t('settings.mqtt.families')}</span>
            <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
              {cfg.switches.catalog.families.map((f) => (
                <Switch key={f.kind} checked={kinds[f.kind] ?? f.default} onChange={(v) => setKinds({ ...kinds, [f.kind]: v })}
                  label={label(f.kind)} />))}
            </div>
            <p className="text-xs text-slate-500">{t('settings.mqtt.familyOff')}</p>
          </div>
          {groups.map((g) => (
            <div key={g.category} className="flex flex-col gap-1">
              <span className="text-xs font-semibold text-slate-400">
                {CATEGORY_LABEL[g.category] ? t(CATEGORY_LABEL[g.category]) : g.category}</span>
              <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                {g.kinds.map((k) => (
                  <Switch key={k.kind} checked={kinds[k.kind] ?? k.default} onChange={(v) => setKinds({ ...kinds, [k.kind]: v })}
                    label={label(k.kind)} />))}
              </div>
            </div>
          ))}
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="primary" type="button" disabled={!!busy || !patch || hold.held} onClick={saveSwitches}>
              {t('settings.mqtt.saveSwitches')}</Button>
            {patch && <span className="text-xs wt-warn">{t('ui.section.unsaved')}</span>}
            {status('switches')}
          </div>
        </div>

        <ul className="list-disc pl-5 text-xs text-slate-500">
          <li>{t('settings.mqtt.note.migration')}</li>
          <li>{t('settings.mqtt.note.copyOff')}</li>
        </ul>
      </div>
    </MqttShell>
  )
}

/** Cardul o singură dată în sursă (settingsIndex.test citeşte `data-setting-id` ca text). */
function MqttShell(props: { titleExtra: ReactNode; dirty?: boolean; footer?: ReactNode; children: ReactNode }) {
  const { t } = useI18n()
  return (
    <SettingsSection data-setting-id="mqtt" headingLevel={4} instanceWide title={t('settings.mqtt.title')}
      titleExtra={props.titleExtra} description={t('settings.mqtt.hint')} dirty={props.dirty} footer={props.footer}>
      {props.children}
    </SettingsSection>
  )
}

/* Event publishing over MQTT — logica pură a cardului din Setări (3.9, docs/design/EVENT-PUBLISHING.md
   §11.2). Componenta (components/settings/MqttEventsSection.tsx) rămâne subţire: aici stau formele
   răspunsului GET /api/settings/mqtt, validarea de dinaintea trimiterii (serverul validează oricum —
   asta doar spune omului mai devreme), ce se trimite la salvare (doar ce s-a schimbat), starea
   legăturii ca ton + cheie i18n, liniile de ACL de lipit, comanda de re-provizionare şi grupele de
   comutatoare. Toate cheile i18n sunt literale aici, ca testul de catalog să le vadă. */
import type { BadgeTone } from '../components/ui'

export type MqttSource = 'stored' | 'managed' | 'env'
export type HoldDecision = 'replaces' | 'copy'

export interface MqttSwitchCatalog {
  families: { kind: string; default: boolean }[]
  events: { kind: string; category: string; default: boolean }[]
}
export interface MqttSwitches {
  /** review L2: revizia comutatoarelor (garda salvării lor, separată de cea a rutei) */
  rev: number
  kinds: Record<string, boolean>
  kinds_unreadable: boolean
  meta: { names: boolean; emails: boolean; ips: boolean }
  meta_unreadable: boolean
  catalog: MqttSwitchCatalog
}
export interface MqttHandoff {
  op_id: string; mqtt_id: string; old_url: string; old_prefix: string
  state: string; code: string; created_at: number; finished_at: number | null
  blocked: boolean; unresolved: boolean; cleanup: string
}
export interface MqttHold {
  held: boolean; derived: boolean; reasons: string[]; hold_rev: string; unreadable: boolean
  unlink_failed: boolean; suggest: '' | HoldDecision; binding_mismatch: string[]
}
export interface MqttFamilyCoverage { state: string; complete: boolean; bad: number; unknown: number }
export interface MqttLinkStatus {
  state: string; connected: boolean; connected_since: number; last_error: string; last_error_at: number
  down_for: number; collision: boolean; connect_stuck: boolean; cert_not_after: number; incarnation: string
  snapshot: { seq: number; size: number; last_puback: number | null; acked_at: number; conditions: number
    unknown: number; truncated: boolean; refused: boolean; broker_limit: boolean
    families: Record<string, MqttFamilyCoverage> }
  events: { queued: number; lost_24h: Record<string, number> }
}
export interface MqttManaged {
  present: boolean; valid?: boolean; url?: string; username?: string; has_password?: boolean; has_ca?: boolean; id?: string
}
export interface MqttHealth { severity: string; key: string; params: Record<string, string | number>; rec: string }
export interface MqttConfig {
  source: MqttSource; enabled: boolean; url: string; username: string; has_password: boolean; ca_pem: string
  prefix: string; name: string; rev: number; collision: boolean; from_env: boolean
  managed_error: string; managed: MqttManaged; switches: MqttSwitches; env_error: string; mqtt_id: string
  status: MqttLinkStatus; hold: MqttHold; handoffs: MqttHandoff[]; health: MqttHealth | null
}

/** Ce editează omul în partea de conexiune a cardului. */
export interface MqttForm {
  source: 'stored' | 'managed'
  enabled: boolean
  url: string
  username: string
  password: string        // gol = păstrează parola existentă
  clearPassword: boolean
  ca_pem: string
  prefix: string
  name: string
}

export function formFromConfig(c: MqttConfig): MqttForm {
  return {
    source: c.source === 'managed' ? 'managed' : 'stored',
    enabled: c.enabled, url: c.source === 'managed' ? '' : c.url, username: c.source === 'managed' ? '' : c.username,
    password: '', clearPassword: false, ca_pem: c.source === 'managed' ? '' : c.ca_pem,
    prefix: c.prefix || 'evershell', name: c.name,
  }
}

/** Partea de conexiune diferă de ce e salvat? (parola tastată contează mereu) */
export function routeDirty(f: MqttForm, saved: MqttForm): boolean {
  if (f.password !== '' || f.clearPassword) return true
  const keys: (keyof MqttForm)[] = f.source === 'managed'
    ? ['source', 'enabled', 'prefix', 'name']
    : ['source', 'enabled', 'url', 'username', 'ca_pem', 'prefix', 'name']
  return keys.some((k) => f[k] !== saved[k])
}

/** Corpul POST /api/settings/mqtt pentru partea de conexiune (fără credenţialul de re-auth). */
export function routeBody(f: MqttForm, rev: number): Record<string, unknown> {
  const b: Record<string, unknown> = { rev, source: f.source, enabled: f.enabled, prefix: f.prefix.trim(), name: f.name }
  if (f.source === 'stored') {
    Object.assign(b, { url: f.url.trim(), username: f.username.trim(), ca_pem: f.ca_pem })
    if (f.password) b.password = f.password
    if (f.clearPassword) b.clear_password = true
  }
  return b
}

const PREFIX_RE = /^[a-z0-9_-]{1,32}(\/[a-z0-9_-]{1,32}){0,2}$/
const HOST_RE = /^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)$/

/** Validarea URL-ului brokerului, oglinda lui mqttlink.parse_url (serverul rămâne cel care decide):
    null = acceptabil; altfel cheia i18n a erorii (aceleaşi texte ca erorile serverului). */
export function urlError(url: string): string | null {
  const u = url.trim()
  if (!u) return null
  if (u.length > 255) return 'err.settings.mqttUrlInvalid'
  const m = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/i.exec(u)
  if (!m) return 'err.settings.mqttUrlInvalid'
  if (m[1].toLowerCase() !== 'mqtts') return 'err.settings.mqttTlsRequired'
  const rest = m[2]
  if (/[@/?#\s]/.test(rest)) return 'err.settings.mqttUrlInvalid'
  let host = rest
  const port = /^(.*?):(\d{1,5})$/.exec(rest)
  if (port && !rest.endsWith(']')) {
    host = port[1]
    const n = Number(port[2])
    if (n < 1 || n > 65535) return 'err.settings.mqttUrlInvalid'
  }
  if (!host || !HOST_RE.test(host)) return 'err.settings.mqttUrlInvalid'
  return null
}

export function prefixError(p: string): string | null {
  return PREFIX_RE.test(p.trim()) && !p.trim().startsWith('$') ? null : 'err.settings.mqttPrefixInvalid'
}

/** Incarnaţia originalului (16 hex) — câmpul opţional al deciziei „replaces”. */
export function incValid(s: string): boolean {
  return s.trim() === '' || /^[0-9a-f]{16}$/i.test(s.trim())
}

export const CA_MAX = 64 * 1024
/** Un fişier CA încărcat: câte certificate are şi dacă e acceptabil (1–16 PEM, ≤ 64 KiB, nimic altceva). */
export function caSummary(pem: string): { count: number; ok: boolean } {
  const text = pem.trim()
  if (!text) return { count: 0, ok: true }
  const blocks = text.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) || []
  const rest = text.replace(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g, '').trim()
  return { count: blocks.length, ok: pem.length <= CA_MAX && blocks.length >= 1 && blocks.length <= 16 && rest === '' }
}

/** Topicurile publicate, relative la prefix (§3.1). */
export function topicsOf(prefix: string, id: string): { snapshot: string; events: string; status: string; all: string } {
  const b = `${prefix || 'evershell'}/${id || '<id>'}`
  return { snapshot: `${b}/snapshot`, events: `${b}/events/<kind>`, status: `${b}/status`, all: `${b}/#` }
}

/** Liniile de ACL de lipit într-un broker partajat (§14.2): EverShell scrie, consumatorii citesc.
    Formatul fişierului ACL Mosquitto, cel mai răspândit; cardul spune că acesta NU leagă client id-ul. */
export function aclSnippet(prefix: string, id: string, username: string): string {
  const t = topicsOf(prefix, id).all
  return [
    `# EverShell (publish only; it reads nothing back; client id evershell-${id || '<id>'})`,
    `user ${username || '<evershell account>'}`,
    `topic write ${t}`,
    '',
    '# each consumer (read only)',
    'user <consumer account>',
    `topic read ${t}`,
  ].join('\n')
}

/** Comenzile de re-provizionare a brokerului inclus după o decizie „copie” (§14.3), de rulat în
    directorul instalării. Review L10: id-ul revocat NU e precompletat — re-provizionarea revocă
    publicatorul acelui id, deci operatorul îl scrie el (comanda fără el refuză şi îl tipăreşte); şi
    ambele comenzi rulează cu sudo (un `$(docker …)` în interiorul unui `sudo docker run` rula fără). */
export const REVOKE_PLACEHOLDER = '<id-this-broker-revokes>'
export function reprovisionCommand(newId: string): string {
  return [
    'IMG=$(sudo docker compose -f docker-compose.prod.yml config --images | grep -m1 /webterm)',
    'sudo docker run --rm --network none --user 0:0 --entrypoint python3 '
      + '-v "$PWD/secrets/mosquitto:/out/mosquitto" -v "$PWD/secrets/mqtt-client:/out/mqtt-client" '
      + `"$IMG" -m app.admin mqtt-provision --out /out --mqtt-reprovision --mqtt-id ${newId} --mqtt-revoke-id ${REVOKE_PLACEHOLDER}`,
  ].join('\n')
}

/** Starea legăturii: tonul insignei + cheia i18n (+ variabile). */
export function linkView(c: Pick<MqttConfig, 'enabled' | 'hold' | 'status' | 'managed_error' | 'collision'>):
  { tone: BadgeTone; key: string; vars?: Record<string, string | number> } {
  if (c.hold.held) return { tone: 'danger', key: 'settings.mqtt.state.held' }
  if (!c.enabled) return { tone: 'neutral', key: 'settings.mqtt.state.off' }
  if (c.managed_error === 'managed_moved') return { tone: 'danger', key: 'settings.mqtt.state.managedMoved' }
  if (c.managed_error) return { tone: 'danger', key: 'settings.mqtt.state.managedMissing' }
  if (c.collision || c.status.collision) return { tone: 'danger', key: 'settings.mqtt.state.collision' }
  if (c.status.connected) return { tone: 'ok', key: 'settings.mqtt.state.connected' }
  if (c.status.last_error) return { tone: 'warn', key: 'settings.mqtt.state.error', vars: { code: c.status.last_error } }
  return { tone: 'info', key: 'settings.mqtt.state.connecting' }
}

/** Tonul rezultatului alerts.mqtt (aceeaşi scară ca System health). */
export function healthTone(sev: string | undefined): BadgeTone {
  return sev === 'critical' ? 'danger' : sev === 'warning' ? 'warn' : sev === 'ok' ? 'ok' : 'neutral'
}

/** Rezultatul testului (§11.4) → cheia i18n. */
export const TEST_RESULT: Record<string, string> = {
  ok: 'settings.mqtt.test.ok',
  not_connected: 'settings.mqtt.test.notConnected',
  not_authorized: 'settings.mqtt.test.notAuthorized',
  timeout: 'settings.mqtt.test.timeout',
  too_large: 'settings.mqtt.test.rejected',
  rejected: 'settings.mqtt.test.rejected',
}
export function testResultKey(r: string): string {
  return TEST_RESULT[r] ?? 'settings.mqtt.test.rejected'
}

/** Retragerile de arătat (§11.3): cele nerezolvate (failed / restored) şi cele blocate (alt id). */
export function visibleHandoffs(h: MqttHandoff[]): MqttHandoff[] {
  return h.filter((x) => x.unresolved || x.blocked || x.state === 'pending')
}
export const HANDOFF_STATE: Record<string, string> = {
  pending: 'settings.mqtt.handoff.pending',
  failed: 'settings.mqtt.handoff.failed',
  restored: 'settings.mqtt.handoff.restored',
}

/** Motivele opririi (§12.1) → cheile lor. */
export const HOLD_REASON: Record<string, string> = {
  receipt: 'settings.mqtt.hold.reason.receipt',
  restore_applied: 'settings.mqtt.hold.reason.restore',
  binding: 'settings.mqtt.hold.reason.binding',
  error: 'settings.mqtt.hold.reason.error',
}

/** Etichetele comutatoarelor: familiile snapshot-ului şi tipurile de eveniment (§6). Un tip nou de pe
    un server mai nou, fără etichetă aici, apare cu numele lui tehnic (nu dispare). */
export const KIND_LABEL: Record<string, string> = {
  backup: 'settings.mqtt.kind.backup',
  cert: 'settings.mqtt.kind.cert',
  health: 'settings.mqtt.kind.health',
  host_offline: 'settings.mqtt.kind.host_offline',
  agent_relocation: 'settings.mqtt.kind.agent_relocation',
  host_enrolled: 'settings.mqtt.kind.host_enrolled',
  admin_change: 'settings.mqtt.kind.admin_change',
  ssh_key: 'settings.mqtt.kind.ssh_key',
  host_key_changed: 'settings.mqtt.kind.host_key_changed',
  lockout: 'settings.mqtt.kind.lockout',
  new_login: 'settings.mqtt.kind.new_login',
  session_attach: 'settings.mqtt.kind.session_attach',
  account_change: 'settings.mqtt.kind.account_change',
  replay_link: 'settings.mqtt.kind.replay_link',
  replay_opened: 'settings.mqtt.kind.replay_opened',
  host_unlocked: 'settings.mqtt.kind.host_unlocked',
  agent_ip_change: 'settings.mqtt.kind.agent_ip_change',
  update_refused: 'settings.mqtt.kind.update_refused',
  signing_locked: 'settings.mqtt.kind.signing_locked',
}
export const CATEGORY_LABEL: Record<string, string> = {
  security: 'settings.mqtt.cat.security',
  account: 'settings.mqtt.cat.account',
  hosts: 'settings.mqtt.cat.hosts',
  gateway: 'settings.mqtt.cat.gateway',
}
const CATEGORY_ORDER = ['security', 'account', 'hosts', 'gateway']

/** Tipurile de eveniment grupate pe categorie, în ordinea fixă; o categorie necunoscută la coadă. */
export function groupEvents(cat: MqttSwitchCatalog): { category: string; kinds: { kind: string; default: boolean }[] }[] {
  const by = new Map<string, { kind: string; default: boolean }[]>()
  for (const e of cat.events) {
    if (!by.has(e.category)) by.set(e.category, [])
    by.get(e.category)!.push({ kind: e.kind, default: e.default })
  }
  const order = [...CATEGORY_ORDER.filter((c) => by.has(c)), ...[...by.keys()].filter((c) => !CATEGORY_ORDER.includes(c))]
  return order.map((category) => ({ category, kinds: by.get(category)! }))
}

/** Doar comutatoarele schimbate faţă de ce e salvat (null = nimic de trimis). */
export function switchesPatch(saved: MqttSwitches, kinds: Record<string, boolean>, meta: MqttSwitches['meta']):
  { kinds?: Record<string, boolean>; meta?: Partial<MqttSwitches['meta']> } | null {
  const k: Record<string, boolean> = {}
  for (const [name, v] of Object.entries(kinds)) if (saved.kinds_unreadable || saved.kinds[name] !== v) k[name] = v
  const m: Partial<MqttSwitches['meta']> = {}
  for (const name of ['names', 'emails', 'ips'] as const) {
    if (saved.meta_unreadable || saved.meta[name] !== meta[name]) m[name] = meta[name]
  }
  const out: { kinds?: Record<string, boolean>; meta?: Partial<MqttSwitches['meta']> } = {}
  if (Object.keys(k).length) out.kinds = k
  if (Object.keys(m).length) out.meta = m
  return out.kinds || out.meta ? out : null
}

/** Familiile observate dar incomplete (avertismentul din §11.5), pentru linia de stare. */
export function incompleteFamilies(f: Record<string, MqttFamilyCoverage> | undefined): string[] {
  return Object.entries(f || {}).filter(([, v]) => v.state === 'observed' && !v.complete).map(([k]) => k)
}

/** Pierderile de evenimente din 24 h, fără motivul deliberat `disabled` (ca alerts.mqtt). */
export function lossesOf(l: Record<string, number> | undefined): number {
  return Object.entries(l || {}).filter(([r]) => r !== 'disabled').reduce((s, [, n]) => s + n, 0)
}

/** Zile până la expirarea certificatului brokerului (0 = necunoscut). */
export function certDaysLeft(notAfter: number, now = Date.now() / 1000): number | null {
  return notAfter ? Math.max(0, Math.floor((notAfter - now) / 86400)) : null
}

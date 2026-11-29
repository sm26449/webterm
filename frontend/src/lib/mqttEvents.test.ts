import { describe, expect, it } from 'vitest'
import en from '../lang/en'
import ro from '../lang/ro'
import {
  aclSnippet, caSummary, CATEGORY_LABEL, certDaysLeft, formFromConfig, groupEvents, HANDOFF_STATE, healthTone,
  HOLD_REASON, incompleteFamilies, incValid, KIND_LABEL, linkView, lossesOf, prefixError, reprovisionCommand,
  REVOKE_PLACEHOLDER, routeBody, routeDirty, switchesPatch, TEST_RESULT, testResultKey, topicsOf, urlError, visibleHandoffs,
  type MqttConfig, type MqttSwitches,
} from './mqttEvents'

const ID = 'abcdefghijklmnopqrstuvwxyz'
const status = {
  state: 'disabled', connected: false, connected_since: 0, last_error: '', last_error_at: 0, down_for: 0,
  collision: false, connect_stuck: false, cert_not_after: 0, incarnation: '',
  snapshot: { seq: 0, size: 0, last_puback: null, acked_at: 0, conditions: 0, unknown: 0, truncated: false,
    refused: false, broker_limit: false, families: {} },
  events: { queued: 0, lost_24h: {} },
}
const hold = { held: false, derived: true, reasons: [], hold_rev: '', unreadable: false, unlink_failed: false,
  suggest: '' as const, binding_mismatch: [] }
const switches: MqttSwitches = {
  rev: 2, kinds: { backup: true, new_login: true, replay_opened: false }, kinds_unreadable: false,
  meta: { names: true, emails: false, ips: false }, meta_unreadable: false,
  catalog: { families: [{ kind: 'backup', default: true }],
    events: [{ kind: 'new_login', category: 'account', default: true }, { kind: 'lockout', category: 'security', default: true },
      { kind: 'future_kind', category: 'later', default: false }, { kind: 'signing_locked', category: 'gateway', default: true }] },
}
const cfg = (over: Partial<MqttConfig> = {}): MqttConfig => ({
  source: 'stored', enabled: false, url: 'mqtts://b.example.org', username: 'es', has_password: true, ca_pem: '',
  prefix: 'evershell', name: '', rev: 3, collision: false, from_env: false, managed_error: '',
  managed: { present: false }, switches, env_error: '', mqtt_id: ID, status, hold, handoffs: [], health: null, ...over,
})

describe('urlError (mirrors mqttlink.parse_url)', () => {
  it('accepts mqtts host[:port] and IPv6 literals', () => {
    for (const u of ['mqtts://b.example.org', 'mqtts://b.example.org:8883', 'MQTTS://10.0.0.5:1', 'mqtts://[2001:db8::1]:8883', ''])
      expect(urlError(u), u).toBeNull()
  })
  it('refuses plain mqtt (TLS required) and anything with userinfo, path, query, fragment or a bad port', () => {
    expect(urlError('mqtt://b.example.org')).toBe('err.settings.mqttTlsRequired')
    expect(urlError('ws://b.example.org')).toBe('err.settings.mqttTlsRequired')
    for (const u of ['mqtts://u:p@b', 'mqtts://b/path', 'mqtts://b?x', 'mqtts://b#f', 'mqtts://b:0', 'mqtts://b:70000',
      'b.example.org', 'mqtts://', 'mqtts://' + 'a'.repeat(260)])
      expect(urlError(u), u).toBe('err.settings.mqttUrlInvalid')
  })
})

describe('prefix, incarnation, CA', () => {
  it('prefix grammar: 1–3 segments of a-z0-9_-, never $', () => {
    expect(prefixError('evershell')).toBeNull()
    expect(prefixError('site/eu-1/evershell')).toBeNull()
    for (const p of ['', '$SYS', 'A', 'a/b/c/d', 'a//b', 'a/' + 'x'.repeat(33), 'a+b', 'a/#'])
      expect(prefixError(p), p).toBe('err.settings.mqttPrefixInvalid')
  })
  it('original incarnation: empty or 16 hex', () => {
    expect(incValid('')).toBe(true)
    expect(incValid('0123456789abcdef')).toBe(true)
    expect(incValid('0123456789ABCDEF')).toBe(true)
    expect(incValid('0123456789abcde')).toBe(false)
    expect(incValid('0123456789abcdeg')).toBe(false)
  })
  it('CA bundle: 1–16 PEM certificates and nothing else', () => {
    const one = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
    expect(caSummary('')).toEqual({ count: 0, ok: true })
    expect(caSummary(one)).toEqual({ count: 1, ok: true })
    expect(caSummary(one + '\n' + one)).toEqual({ count: 2, ok: true })
    expect(caSummary(one + '\n-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----').ok).toBe(false)
    expect(caSummary('junk').ok).toBe(false)
    expect(caSummary(Array(17).fill(one).join('\n')).ok).toBe(false)
  })
})

describe('form and save body', () => {
  it('a stored route: the form mirrors it; the body carries url, username, CA, never an empty password', () => {
    const f = formFromConfig(cfg())
    expect(routeDirty(f, f)).toBe(false)
    expect(routeBody(f, 3)).toEqual({ rev: 3, source: 'stored', enabled: false, prefix: 'evershell', name: '',
      url: 'mqtts://b.example.org', username: 'es', ca_pem: '' })
    expect(routeDirty({ ...f, password: 'x' }, f)).toBe(true)
    expect(routeBody({ ...f, password: 'x' }, 3).password).toBe('x')
    expect(routeBody({ ...f, clearPassword: true }, 3).clear_password).toBe(true)
  })
  it('the managed source sends no url / username / password / CA (the server reads the files)', () => {
    const f = formFromConfig(cfg({ source: 'managed', url: 'mqtts://mosquitto:8883', username: 'evershell' }))
    expect(f.url).toBe('')
    const b = routeBody({ ...f, enabled: true, password: 'ignored' }, 4)
    expect(b).toEqual({ rev: 4, source: 'managed', enabled: true, prefix: 'evershell', name: '' })
    expect(routeDirty({ ...f, url: 'typed' }, f)).toBe(false)     // the url field is not part of a managed route
    expect(routeDirty({ ...f, enabled: true }, f)).toBe(true)
  })
  it('switchesPatch sends only what changed; an unreadable stored value sends everything', () => {
    expect(switchesPatch(switches, { ...switches.kinds }, { ...switches.meta })).toBeNull()
    expect(switchesPatch(switches, { ...switches.kinds, backup: false }, { ...switches.meta, emails: true }))
      .toEqual({ kinds: { backup: false }, meta: { emails: true } })
    const bad = { ...switches, kinds_unreadable: true }
    expect(switchesPatch(bad, { ...switches.kinds }, { ...switches.meta })).toEqual({ kinds: switches.kinds })
  })
})

describe('what the card shows', () => {
  it('topics and the ACL snippet use the real prefix and id; consumers read, EverShell writes', () => {
    expect(topicsOf('site/evershell', ID)).toEqual({ snapshot: `site/evershell/${ID}/snapshot`,
      events: `site/evershell/${ID}/events/<kind>`, status: `site/evershell/${ID}/status`, all: `site/evershell/${ID}/#` })
    const acl = aclSnippet('evershell', ID, 'es')
    expect(acl).toContain(`user es\ntopic write evershell/${ID}/#`)
    expect(acl).toContain(`topic read evershell/${ID}/#`)
    expect(acl).not.toContain('topic readwrite')
    expect(aclSnippet('evershell', '', '')).toContain('<id>')
  })
  it('the re-provisioning commands: the revoked id is a placeholder, both parts run with sudo, narrow mounts', () => {
    const c = reprovisionCommand(ID)
    const [img, run] = c.split('\n')
    expect(img).toBe('IMG=$(sudo docker compose -f docker-compose.prod.yml config --images | grep -m1 /webterm)')
    expect(run.startsWith('sudo docker run ')).toBe(true)
    expect(run).toContain(`--mqtt-reprovision --mqtt-id ${ID} --mqtt-revoke-id ${REVOKE_PLACEHOLDER}`)
    expect(run).not.toMatch(/--mqtt-revoke-id [a-z2-7]{26}/)
    expect(run).toContain('--network none')
    expect(run).toContain('-v "$PWD/secrets/mosquitto:/out/mosquitto" -v "$PWD/secrets/mqtt-client:/out/mqtt-client"')
    expect(run).not.toContain('secrets:/out"')
    expect(c).not.toMatch(/password/i)
  })
  it('linkView: held > off > managed > collision > connected > error > connecting', () => {
    const on = { ...cfg(), enabled: true }
    expect(linkView({ ...on, hold: { ...hold, held: true } }).key).toBe('settings.mqtt.state.held')
    expect(linkView(cfg()).key).toBe('settings.mqtt.state.off')
    expect(linkView({ ...on, managed_error: 'managed_moved' }).key).toBe('settings.mqtt.state.managedMoved')
    expect(linkView({ ...on, managed_error: 'managed_missing' }).key).toBe('settings.mqtt.state.managedMissing')
    expect(linkView({ ...on, collision: true }).tone).toBe('danger')
    expect(linkView({ ...on, status: { ...status, connected: true } })).toEqual({ tone: 'ok', key: 'settings.mqtt.state.connected' })
    expect(linkView({ ...on, status: { ...status, last_error: 'tls_verify' } }))
      .toEqual({ tone: 'warn', key: 'settings.mqtt.state.error', vars: { code: 'tls_verify' } })
    expect(linkView(on).key).toBe('settings.mqtt.state.connecting')
  })
  it('health tone, test results, handoffs, families, losses, cert days', () => {
    expect([healthTone('critical'), healthTone('warning'), healthTone('ok'), healthTone(undefined)])
      .toEqual(['danger', 'warn', 'ok', 'neutral'])
    expect(testResultKey('ok')).toBe('settings.mqtt.test.ok')
    expect(testResultKey('something-new')).toBe('settings.mqtt.test.rejected')
    const h = (state: string, extra = {}) => ({ op_id: state, mqtt_id: ID, old_url: 'mqtts://o', old_prefix: 'evershell',
      state, code: '', created_at: 1, finished_at: null, blocked: false, unresolved: false, cleanup: '', ...extra })
    expect(visibleHandoffs([h('done'), h('dismissed'), h('failed', { unresolved: true }), h('pending'),
      h('voided')]).map((x) => x.state)).toEqual(['failed', 'pending'])
    expect(incompleteFamilies({ backup: { state: 'observed', complete: false, bad: 0, unknown: 1 },
      cert: { state: 'observed', complete: true, bad: 0, unknown: 0 }, health: { state: 'off', complete: false, bad: 0, unknown: 0 } }))
      .toEqual(['backup'])
    expect(lossesOf({ disabled: 5, queue_full: 2, held: 1 })).toBe(3)
    expect(certDaysLeft(0)).toBeNull()
    expect(certDaysLeft(1000 + 86400 * 10.5, 1000)).toBe(10)
  })
  it('groupEvents: fixed category order, an unknown category last, a new kind kept', () => {
    expect(groupEvents(switches.catalog).map((g) => g.category)).toEqual(['security', 'account', 'gateway', 'later'])
    expect(groupEvents(switches.catalog)[3].kinds[0].kind).toBe('future_kind')
  })
})

describe('i18n: every key this module names exists in both catalogs', () => {
  const keys = [...Object.values(KIND_LABEL), ...Object.values(CATEGORY_LABEL), ...Object.values(TEST_RESULT),
    ...Object.values(HANDOFF_STATE), ...Object.values(HOLD_REASON),
    'settings.mqtt.state.held', 'settings.mqtt.state.off', 'settings.mqtt.state.managedMoved',
    'settings.mqtt.state.managedMissing', 'settings.mqtt.state.collision', 'settings.mqtt.state.connected',
    'settings.mqtt.state.error', 'settings.mqtt.state.connecting',
    'err.settings.mqttUrlInvalid', 'err.settings.mqttTlsRequired', 'err.settings.mqttPrefixInvalid']
  it.each(keys)('%s', (k) => {
    expect((en.strings as Record<string, string>)[k], 'en ' + k).toBeTruthy()
    expect((ro.strings as Record<string, string>)[k], 'ro ' + k).toBeTruthy()
  })
})

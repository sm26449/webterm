import { afterEach, describe, expect, it } from 'vitest'
import {
  captureLaunch, externalIdFromHash, interpretLaunch, launchAssertion, OPEN_TARGET_KEY,
  rememberOpenTarget, takeCapturedLaunch, takeOpenTarget, targetFromNext,
} from './launch'

const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const jws = (claims: object) => `${b64({ alg: 'EdDSA', kid: 'k' })}.${b64(claims)}.c2lnbmF0dXJl`

// sessionStorage minimal (mediul vitest e node)
const store = new Map<string, string>()
;(globalThis as unknown as { sessionStorage: unknown }).sessionStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => { store.set(k, v) },
  removeItem: (k: string) => { store.delete(k) },
}
afterEach(() => store.clear())

describe('launchAssertion', () => {
  it('doar pe /launch, doar un JWS compact', () => {
    const a = jws({ host: 'h' })
    expect(launchAssertion('/launch', '#a=' + a)).toBe(a)
    expect(launchAssertion('/launch/', '#a=' + a)).toBe(a)
    expect(launchAssertion('/', '#a=' + a)).toBeNull()
    expect(launchAssertion('/launch', '#a=not-a-jws')).toBeNull()
    expect(launchAssertion('/launch', '#a=' + a + '&x=1')).toBeNull()
    expect(launchAssertion('/launch', '#a=' + 'A'.repeat(5000) + '.b.c')).toBeNull()
    expect(launchAssertion('/launch', '')).toBeNull()
  })
})

describe('externalIdFromHash', () => {
  it('#/x/<id extern>', () => {
    expect(externalIdFromHash('#/x/ext-1')).toBe('ext-1')
    expect(externalIdFromHash('#/x/kolokat:host/42')).toBe('kolokat:host/42')
    expect(externalIdFromHash('#/x/kolokat%3Ahost%2F42')).toBe('kolokat:host/42')
    expect(externalIdFromHash('#/x/a b')).toBeNull()
    expect(externalIdFromHash('#/x/%E0%A4%A')).toBeNull()
    expect(externalIdFromHash('#/h/3')).toBeNull()
  })
})

describe('interpretLaunch', () => {
  it('done → ţinta din next / host_denied', () => {
    expect(interpretLaunch({ ok: true, next: '#/new/7' })).toEqual({ kind: 'done', target: { kind: 'id', id: 7 }, linked: false })
    expect(interpretLaunch({ ok: true, next: '', host_denied: true })).toEqual({ kind: 'done', target: { kind: 'denied' }, linked: false })
    expect(interpretLaunch({ ok: true, next: 'https://evil.example/' })).toEqual({ kind: 'done', target: null, linked: false })
    expect(interpretLaunch({ ok: true, linked: true, next: '' })).toEqual({ kind: 'done', target: null, linked: true })
  })
  it('factor şi confirmare au nevoie de bilet ŞI de contul afişat', () => {
    expect(interpretLaunch({ ok: false, second_factor: { totp: true, passkey: false }, ticket: 't', account: 'a@x', issuer: 'https://k' }))
      .toEqual({ kind: 'factor', ticket: 't', totp: true, passkey: false, account: 'a@x', issuer: 'https://k' })
    expect(interpretLaunch({ ok: false, confirm: true, ticket: 't', account: 'a@x', issuer: 'https://k' }))
      .toEqual({ kind: 'confirm', ticket: 't', account: 'a@x', issuer: 'https://k' })
    expect(interpretLaunch({ ok: false, second_factor: { totp: true }, account: 'a@x' })).toEqual({ kind: 'invalid' })
    expect(interpretLaunch({ ok: false, confirm: true, ticket: 't' })).toEqual({ kind: 'invalid' })
    expect(interpretLaunch({ ok: false, link_required: true, ticket: 't', account: 'a@x' })).toEqual({ kind: 'invalid' })
  })
  it('orice altceva = invalid (fail closed)', () => {
    for (const r of [null, 'x', {}, { ok: false }, { link_required: true }]) expect(interpretLaunch(r).kind).toBe('invalid')
  })
  it('targetFromNext refuză altceva decât #/new/<id>', () => {
    expect(targetFromNext('#/new/12', false)).toEqual({ kind: 'id', id: 12 })
    expect(targetFromNext('#/s/abc', false)).toBeNull()
    expect(targetFromNext(5, false)).toBeNull()
  })
})

describe('ţinta reţinută (sessionStorage)', () => {
  it('se citeşte o singură dată şi se validează', () => {
    rememberOpenTarget({ kind: 'ext', ext: 'ext-1' })
    expect(takeOpenTarget()).toEqual({ kind: 'ext', ext: 'ext-1' })
    expect(takeOpenTarget()).toBeNull()
    store.set(OPEN_TARGET_KEY, JSON.stringify({ kind: 'id', id: -3 }))
    expect(takeOpenTarget()).toBeNull()
    store.set(OPEN_TARGET_KEY, '{bad json')
    expect(takeOpenTarget()).toBeNull()
    rememberOpenTarget({ kind: 'denied' })
    rememberOpenTarget(null)
    expect(takeOpenTarget()).toBeNull()
  })
})

describe('captureLaunch', () => {
  it('scoate fragmentul din adresă, reţine aserţiunea o dată, NU şi hostul din ea (L3)', () => {
    const calls: string[] = []
    ;(globalThis as unknown as { window: unknown }).window = { history: { replaceState: (_s: unknown, _t: string, url: string) => calls.push(url) } }
    const a = jws({ host: 'ext-9' })
    expect(captureLaunch({ pathname: '/launch', hash: '#a=' + a })).toBe(true)
    expect(calls).toEqual(['/'])
    expect(takeCapturedLaunch()).toBe(a)
    expect(takeCapturedLaunch()).toBeNull()
    expect(takeOpenTarget()).toBeNull()
    expect(captureLaunch({ pathname: '/launch', hash: '#a=garbage' })).toBe(false)
    expect(calls).toEqual(['/', '/'])
    expect(captureLaunch({ pathname: '/', hash: '#/h/1' })).toBe(false)
    expect(calls.length).toBe(2)
  })
})

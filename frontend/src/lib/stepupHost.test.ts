/* M7 (audit 3.9.1): refuzul de step-up numeşte hostul care cere factorul (`vars.host_id`), iar
   clientul îl foloseşte înaintea ghicitului din URL / din apelant: o ţintă jump editată poate fi
   refuzată pentru VIA, iar crearea şi testul de conexiune n-au niciun host în URL. */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError, setStepupHandler, stepupHostOf, withFreshFactor, withStepup, withStepupEach } from './api'

const refusal = (code: string, hostId?: number) =>
  new ApiError(403, 'step-up', code, hostId === undefined ? {} : { host_id: hostId })

afterEach(() => {
  setStepupHandler(null)
  vi.unstubAllGlobals()
})

describe('stepupHostOf', () => {
  it('vars.host_id > 0 are prioritate; altfel rămâne ghicitul', () => {
    expect(stepupHostOf({ host_id: 7 }, 3)).toBe(7)
    expect(stepupHostOf({}, 3)).toBe(3)
    expect(stepupHostOf({ host_id: 0 }, 3)).toBe(3)          // 0 = cont, nu un host
    expect(stepupHostOf({ host_id: '7' }, null)).toBeNull()  // doar un număr întreg
    expect(stepupHostOf(undefined, null)).toBeNull()
  })
})

describe('withStepup: hostul din refuz', () => {
  it('refuz doar pe via (apelantul a dat ţinta) → step-up pe via, apoi reîncercare', async () => {
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    let n = 0
    const fn = vi.fn(async () => { if (n++ === 0) throw refusal('stepup.totp', 5); return 'ok' })
    await expect(withStepup(9, fn)).resolves.toBe('ok')
    expect(asked).toEqual([5])
  })
  it('refuz doar pe ţintă (fără host în vars) → step-up pe hostul apelantului', async () => {
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    let n = 0
    const fn = vi.fn(async () => { if (n++ === 0) throw refusal('stepup.passkey'); return 'ok' })
    await expect(withStepup(9, fn)).resolves.toBe('ok')
    expect(asked).toEqual([9])
  })
  it('învelişuri cuibărite (ţintă înăuntru, via în afară): refuzul pe via cere via din prima', async () => {
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    let n = 0
    const send = vi.fn(async () => { if (n++ === 0) throw refusal('stepup.totp', 5); return 'ok' })
    await expect(withStepup(5, () => withStepup(9, send))).resolves.toBe('ok')
    expect(asked).toEqual([5])
  })
})

describe('withFreshFactor: SSO şi TOTP / passkey pe hostul din refuz', () => {
  it('host.needs2faSso pe via → redirect pentru via', async () => {
    const redirect = vi.fn()
    const r = await withFreshFactor(9, async () => { throw refusal('host.needs2faSso', 5) }, { redirect })
    expect(r).toBeNull()
    expect(redirect).toHaveBeenCalledWith(5)
  })
  it('stepup.totp pe via → ceremonia pentru via', async () => {
    const credential = vi.fn(async () => ({ stepup_totp: '123456' }))
    let n = 0
    const r = await withFreshFactor(9, async () => { if (n++ === 0) throw refusal('stepup.totp', 5); return 'ok' },
      { credential })
    expect(r).toBe('ok')
    expect(credential).toHaveBeenCalledWith(5, 'stepup.totp')
  })
})

describe('api(): rute fără host în URL', () => {
  const answer = (code: string, vars: Record<string, unknown>) => vi.fn(async () => new Response(
    JSON.stringify({ detail: 'step-up', code, vars }), { status: 403, headers: { 'X-WebTerm-Error': code } }))
  it('POST /api/hosts cu host.needs2faSso pe via → redirect SSO pentru via', async () => {
    const loc = { hash: '#/hosts', href: '' }
    vi.stubGlobal('window', { location: loc, dispatchEvent: () => true })
    vi.stubGlobal('sessionStorage', { setItem: () => {}, getItem: () => null, removeItem: () => {} })
    vi.stubGlobal('fetch', answer('host.needs2faSso', { host_id: 5 }))
    void api('/api/hosts', { method: 'POST', body: '{}' })
    await new Promise((r) => setTimeout(r, 0))
    expect(loc.href).toBe('/api/oidc/login?intent=stepup&host_id=5')
  })
  it('POST /api/hosts/test cu stepup.totp pe via → handler-ul primeşte via, apoi reîncercare', async () => {
    vi.stubGlobal('window', { location: { hash: '', href: '' }, dispatchEvent: () => true })
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    let n = 0
    vi.stubGlobal('fetch', vi.fn(async () => (n++ === 0
      ? new Response(JSON.stringify({ detail: 'x', code: 'stepup.totp', vars: { host_id: 5 } }),
        { status: 403, headers: { 'X-WebTerm-Error': 'stepup.totp' } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 }))))
    await expect(api('/api/hosts/test', { method: 'POST', body: '{}' })).resolves.toEqual({ ok: true })
    expect(asked).toEqual([5])
  })
  it('PATCH /api/hosts/{ţintă} refuzat pentru via → step-up pe via, nu pe ţinta din URL', async () => {
    vi.stubGlobal('window', { location: { hash: '', href: '' }, dispatchEvent: () => true })
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    let n = 0
    vi.stubGlobal('fetch', vi.fn(async () => (n++ === 0
      ? new Response(JSON.stringify({ detail: 'x', code: 'stepup.passkey', vars: { host_id: 5 } }),
        { status: 403, headers: { 'X-WebTerm-Error': 'stepup.passkey' } })
      : new Response(JSON.stringify({ ok: true }), { status: 200 }))))
    await api('/api/hosts/9', { method: 'PATCH', body: '{}' })
    expect(asked).toEqual([5])
  })
})

describe('withStepupEach: factor pe mai multe hosturi, pe rând (local L4)', () => {
  it('doi bastioni 2FA → câte un step-up pe fiecare, apoi cererea trece', async () => {
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    let n = 0
    const fn = vi.fn(async () => {
      n++
      if (n === 1) throw refusal('stepup.totp', 4)
      if (n === 2) throw refusal('stepup.passkey', 6)
      return 'ok'
    })
    await expect(withStepupEach(fn)).resolves.toBe('ok')
    expect(asked).toEqual([4, 6])
  })
  it('acelaşi host refuzat din nou → nu mai întreabă, eroarea trece', async () => {
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    const fn = vi.fn(async () => { throw refusal('stepup.totp', 4) })
    await expect(withStepupEach(fn)).rejects.toBeInstanceOf(ApiError)
    expect(asked).toEqual([4])
  })
  it('omul renunţă → eroarea trece; un refuz fără host nu cere nimic', async () => {
    setStepupHandler(async () => false)
    await expect(withStepupEach(async () => { throw refusal('stepup.totp', 4) })).rejects.toBeInstanceOf(ApiError)
    const asked: number[] = []
    setStepupHandler(async (h) => { asked.push(h); return true })
    await expect(withStepupEach(async () => { throw refusal('stepup.totp') })).rejects.toBeInstanceOf(ApiError)
    expect(asked).toEqual([])
  })
})

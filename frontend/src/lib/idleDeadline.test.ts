import { describe, expect, it } from 'vitest'
import { deadlineFromLockIn, nearestRemaining, warnSeconds } from './idleDeadline'

describe('idleDeadline', () => {
  it('lock_in de la server → termen pe ceasul browserului', () => {
    expect(deadlineFromLockIn(300, 1000)).toBe(301000)
    expect(deadlineFromLockIn(0, 1000)).toBe(1000)
    for (const bad of [null, undefined, -1, NaN, Infinity, '300']) expect(deadlineFromLockIn(bad, 1000)).toBeNull()
  })

  it('cel mai apropiat termen câştigă; listă goală → null', () => {
    expect(nearestRemaining(new Map(), 0)).toBeNull()
    const m = new Map([['a', 90_000], ['b', 30_500]])
    expect(nearestRemaining(m, 0)).toBe(31)
  })

  it('un termen trecut de mult (n-a urmat blocarea) nu ascunde termenul altui terminal', () => {
    const now = 1_000_000
    const m = new Map([['vechi', now - 60_000], ['viu', now + 45_000]])
    expect(nearestRemaining(m, now)).toBe(45)
    // abia trecut: încă el (serverul blochează în câteva secunde) → bannerul tace, nu minte
    expect(nearestRemaining(new Map([['a', now - 5_000], ['b', now + 45_000]]), now)).toBe(-5)
    expect(nearestRemaining(new Map([['vechi', now - 60_000]]), now)).toBeNull()
  })

  it('bannerul doar în ultimele 60 s, nu după termen (terminalul e deja blocat)', () => {
    expect(warnSeconds(null)).toBeNull()
    expect(warnSeconds(61)).toBeNull()
    expect(warnSeconds(60)).toBe(60)
    expect(warnSeconds(1)).toBe(1)
    expect(warnSeconds(0)).toBeNull()
    expect(warnSeconds(-500)).toBeNull()
  })
})

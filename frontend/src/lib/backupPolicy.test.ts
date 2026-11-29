import { describe, expect, it } from 'vitest'
import { scheduleReduces } from './backupPolicy'

describe('scheduleReduces: când cere re-auth schimbarea programării', () => {
  it('oprirea sau rărirea = reducere', () => {
    expect(scheduleReduces('daily', false, 'off', false)).toBe(true)
    expect(scheduleReduces('daily', false, 'weekly', false)).toBe(true)
    expect(scheduleReduces('weekly', false, 'off', false)).toBe(true)
  })
  it('scoaterea transcripturilor = reducere, chiar cu aceeaşi frecvenţă', () => {
    expect(scheduleReduces('daily', true, 'daily', false)).toBe(true)
  })
  it('pornirea, îndesirea, adăugarea transcripturilor = fără re-auth', () => {
    expect(scheduleReduces('off', false, 'weekly', false)).toBe(false)
    expect(scheduleReduces('weekly', false, 'daily', false)).toBe(false)
    expect(scheduleReduces('daily', false, 'daily', true)).toBe(false)
    expect(scheduleReduces('daily', true, 'daily', true)).toBe(false)
  })
  it('valoare veche necunoscută → orice coborâre e reducere (ca serverul)', () => {
    expect(scheduleReduces(undefined, false, 'weekly', false)).toBe(true)
    expect(scheduleReduces('ciudat', false, 'daily', false)).toBe(false)
  })
})

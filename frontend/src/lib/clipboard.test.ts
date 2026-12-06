import { expect, it } from 'vitest'
import { sanitizePaste } from './clipboard'

it('preserves ordinary multiline paste and renders terminal delimiters as visible text', () => {
  expect(sanitizePaste('a\nb')).toBe('a\nb')
  expect(sanitizePaste('a\x1b[201~b\x9b201~')).toBe('a␛[201~b␛[201~')
})


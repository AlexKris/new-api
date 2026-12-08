/*
Copyright (C) 2023-2026 QuantumNous

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

For commercial licensing, please contact support@quantumnous.com
*/
import { describe, expect, it } from 'vitest'

import { formatDisplayValue } from '../lib/mask-preview'

function countNonMaskChars(masked: string): number {
  return [...masked].filter((ch) => ch !== '*').length
}

describe('formatDisplayValue', () => {
  it('keeps dictionary entries in plaintext when sensitiveVisible is false', () => {
    expect(formatDisplayValue('星辰科技', 'dictionary', false)).toBe('星辰科技')
    expect(formatDisplayValue('acme', 'dictionary', false)).toBe('acme')
  })

  it('fully masks secrets up to 8 characters and caps visible characters at <=25% for longer secrets', () => {
    for (const shortSecret of [
      'a',
      'ab',
      'abc',
      'abcde',
      'abc123',
      'passw0rd',
    ]) {
      expect(formatDisplayValue(shortSecret, 'secret_keyword', false)).toBe(
        '********'
      )
    }

    const medium = formatDisplayValue('devuser@123', 'secret_keyword', false)
    expect(medium).toBe('d******3')
    expect(
      countNonMaskChars(medium) / 'devuser@123'.length
    ).toBeLessThanOrEqual(0.25)

    const longKey = formatDisplayValue(
      'sk-proj-abcdef123456',
      'secret_prefix',
      false
    )
    expect(longKey).toBe('sk********56')
    expect(
      countNonMaskChars(longKey) / 'sk-proj-abcdef123456'.length
    ).toBeLessThanOrEqual(0.25)
  })

  it('hides 1-character email local parts completely, exposes at most 1 char for longer local parts, and rejects malformed domains', () => {
    expect(formatDisplayValue('a@x.io', 'email', false)).toBe('***@x.io')
    expect(formatDisplayValue('q@example.test', 'email', false)).toBe(
      '***@example.test'
    )
    expect(formatDisplayValue('john@corp.com', 'email', false)).toBe(
      'j***@corp.com'
    )
    expect(formatDisplayValue('zhangsan@acme.ai', 'email', false)).toBe(
      'z***@acme.ai'
    )
    expect(formatDisplayValue('bad@@not-an-email', 'email', false)).toBe(
      '********'
    )
    expect(formatDisplayValue('user@invalid_domain', 'email', false)).toBe(
      '********'
    )
  })

  it('guarantees at least 50% hidden characters on phones, ID cards, bank cards, and USCCs', () => {
    expect(formatDisplayValue('12', 'phone', false)).toBe('********')

    for (const [raw, cat] of [
      ['88881234', 'phone'],
      ['13812345678', 'phone'],
      ['+8613812345678', 'phone'],
      ['123456789', 'bank_card'],
      ['110101199003071392', 'id_card'],
    ] as const) {
      const masked = formatDisplayValue(raw, cat, false)
      expect(countNonMaskChars(masked)).toBeLessThanOrEqual(
        Math.floor(raw.length / 2)
      )
    }
    expect(formatDisplayValue('110101199003071392', 'id_card', false)).toBe(
      '1101**********1392'
    )
  })

  it('preserves ZWJ emoji graphemes without splitting surrogate pairs and handles empty input', () => {
    expect(formatDisplayValue('', 'secret_prefix', false)).toBe('-')
    expect(formatDisplayValue('👨‍👩‍👧secret12345', 'secret_keyword', false)).toBe(
      '👨‍👩‍👧******5'
    )
  })

  it('reveals full raw values across all categories when sensitiveVisible is true', () => {
    expect(formatDisplayValue('devuser@123', 'secret_keyword', true)).toBe(
      'devuser@123'
    )
    expect(formatDisplayValue('13812345678', 'phone', true)).toBe('13812345678')
    expect(formatDisplayValue('110101199003071392', 'id_card', true)).toBe(
      '110101199003071392'
    )
  })
})

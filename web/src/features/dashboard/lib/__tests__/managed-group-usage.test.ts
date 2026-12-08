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
import assert from 'node:assert/strict'

import { describe, test } from 'vitest'

import type { ManagedGroupTokenUsageItem } from '../../types'
import {
  groupManagedGroupUsageByToken,
  resolveManagedGroupUsageDateRange,
  sortManagedGroupUsage,
} from '../managed-group-usage'

const items: ManagedGroupTokenUsageItem[] = [
  {
    token_id: 1,
    token_name: 'Alice',
    model_name: 'model-a',
    use_group: 'group-a',
    request_count: 2,
    token_used: 40,
    quota: 300,
  },
  {
    token_id: 2,
    token_name: 'Bob',
    model_name: 'model-b',
    use_group: 'group-b',
    request_count: 8,
    token_used: 20,
    quota: 100,
  },
  {
    token_id: 3,
    token_name: 'Carol',
    model_name: 'model-c',
    use_group: 'group-a',
    request_count: 4,
    token_used: 60,
    quota: 200,
  },
]

describe('managed group usage presentation', () => {
  test('sorts server-filtered model rows without mutating the response', () => {
    const visible = sortManagedGroupUsage(items, 'token_used')

    assert.deepEqual(
      visible.map((item) => item.token_name),
      ['Carol', 'Alice', 'Bob']
    )
    assert.equal(items[0].token_name, 'Alice')
  })

  test('shows one total per API key and preserves model and group details', () => {
    const grouped = groupManagedGroupUsageByToken(
      [
        items[0],
        {
          ...items[0],
          model_name: 'model-b',
          use_group: 'group-b',
          request_count: 3,
          token_used: 10,
          quota: 500,
        },
        items[1],
      ],
      'quota'
    )

    assert.equal(grouped.length, 2)
    assert.equal(grouped[0]?.token_name, 'Alice')
    assert.equal(grouped[0]?.model_count, 2)
    assert.deepEqual(grouped[0]?.use_groups, ['group-a', 'group-b'])
    assert.equal(grouped[0]?.request_count, 5)
    assert.equal(grouped[0]?.token_used, 50)
    assert.equal(grouped[0]?.quota, 800)
    assert.deepEqual(
      grouped[0]?.details.map((item) => item.model_name),
      ['model-b', 'model-a']
    )
  })

  test('accepts a complete thirty-one-day calendar month', () => {
    const result = resolveManagedGroupUsageDateRange(
      new Date(2026, 6, 1),
      new Date(2026, 6, 31)
    )

    assert.equal(result.ok, true)
    if (!result.ok) return
    assert.equal(
      result.start_timestamp,
      Math.floor(new Date(2026, 6, 1, 0, 0, 0, 0).getTime() / 1000)
    )
    assert.equal(
      result.end_timestamp,
      Math.floor(new Date(2026, 6, 31, 23, 59, 59, 999).getTime() / 1000)
    )
  })

  test('accepts thirty-one calendar days across a daylight-saving fallback', () => {
    const originalTimeZone = process.env.TZ
    try {
      process.env.TZ = 'Europe/London'
      const start = new Date(2026, 9, 1)
      const end = new Date(2026, 9, 31)
      const result = resolveManagedGroupUsageDateRange(start, end)

      assert.equal(result.ok, true)
      if (!result.ok) return
      assert.equal(
        result.end_timestamp - result.start_timestamp,
        31 * 24 * 60 * 60 + 60 * 60 - 1
      )
    } finally {
      if (originalTimeZone === undefined) {
        delete process.env.TZ
      } else {
        process.env.TZ = originalTimeZone
      }
    }
  })

  test('rejects an inclusive range longer than thirty-one calendar days', () => {
    assert.deepEqual(
      resolveManagedGroupUsageDateRange(
        new Date(2026, 6, 1),
        new Date(2026, 7, 1)
      ),
      { ok: false, error: 'range_too_long' }
    )
  })

  test('rejects incomplete and reversed custom date ranges', () => {
    assert.deepEqual(
      resolveManagedGroupUsageDateRange(undefined, new Date(2026, 6, 31)),
      { ok: false, error: 'missing_date' }
    )
    assert.deepEqual(
      resolveManagedGroupUsageDateRange(
        new Date(2026, 6, 31),
        new Date(2026, 6, 1)
      ),
      { ok: false, error: 'start_after_end' }
    )
  })
})

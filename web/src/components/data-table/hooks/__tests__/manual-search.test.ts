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

import {
  isManualSearchSubmitKey,
  updateManualStringFilter,
} from '../manual-search'

describe('manual table search', () => {
  test('committing a draft trims it and preserves unrelated filters', () => {
    const next = updateManualStringFilter(
      [{ id: 'status', value: ['1'] }],
      'model',
      '  gpt-5.6  '
    )

    assert.deepEqual(next, [
      { id: 'status', value: ['1'] },
      { id: 'model', value: 'gpt-5.6' },
    ])
  })

  test('committing an empty draft removes only that search filter', () => {
    const next = updateManualStringFilter(
      [
        { id: 'status', value: ['1'] },
        { id: 'model', value: 'gpt-5.6' },
      ],
      'model',
      '  '
    )

    assert.deepEqual(next, [{ id: 'status', value: ['1'] }])
  })

  test('Enter submits outside IME composition but composition Enter does not', () => {
    assert.equal(isManualSearchSubmitKey('Enter', false), true)
    assert.equal(isManualSearchSubmitKey('Enter', true), false)
    assert.equal(isManualSearchSubmitKey('Escape', false), false)
  })
})

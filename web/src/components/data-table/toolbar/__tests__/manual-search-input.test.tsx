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

import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { afterEach, describe, test } from 'vitest'

import { DataTableManualSearchInput } from '../manual-search-input'

let root: ReturnType<typeof createRoot> | null = null
let host: HTMLDivElement | null = null

async function renderInput(props: {
  onValueChange: (value: string) => void
  onSubmit: () => void
}) {
  host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
  await act(async () => {
    root?.render(
      <DataTableManualSearchInput
        aria-label='Manual search'
        value=''
        onValueChange={props.onValueChange}
        onSubmit={props.onSubmit}
      />
    )
  })
  const input = document.querySelector<HTMLInputElement>(
    'input[aria-label="Manual search"]'
  )
  assert.ok(input)
  return input
}

afterEach(async () => {
  if (root) await act(async () => root?.unmount())
  host?.remove()
  root = null
  host = null
  document.body.replaceChildren()
})

describe('data table manual search input', () => {
  test('reports typed text to the owning table', async () => {
    const values: string[] = []
    const input = await renderInput({
      onValueChange: (value) => values.push(value),
      onSubmit: () => undefined,
    })

    await act(async () => {
      const valueSetter = Object.getOwnPropertyDescriptor(
        HTMLInputElement.prototype,
        'value'
      )?.set
      assert.ok(valueSetter)
      valueSetter.call(input, 'gpt-5.6')
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })

    assert.deepEqual(values, ['gpt-5.6'])
  })

  test('submits on Enter but not while an input method is composing', async () => {
    let submissions = 0
    const input = await renderInput({
      onValueChange: () => undefined,
      onSubmit: () => submissions++,
    })

    await act(async () => {
      input.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Enter',
          bubbles: true,
          isComposing: true,
        })
      )
      input.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Enter',
          bubbles: true,
        })
      )
    })

    assert.equal(submissions, 1)
  })
})

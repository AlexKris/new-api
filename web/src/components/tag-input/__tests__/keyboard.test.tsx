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

import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { test } from 'vitest'

import { TagInput } from '../../tag-input'

const i18n = createInstance()
await i18n.use(initReactI18next).init({ lng: 'en', resources: {} })

for (const { values, expected } of [
  { values: ['first', 'last'], expected: [['first']] },
  { values: ['only'], expected: [[]] },
  { values: [], expected: [] },
]) {
  test(`Backspace with ${values.length} existing tags removes only the last available tag`, async () => {
    const changes: string[][] = []
    const host = document.createElement('div')
    document.body.append(host)
    const root = createRoot(host)
    try {
      await act(async () => {
        root.render(
          <I18nextProvider i18n={i18n}>
            <TagInput value={values} onChange={(tags) => changes.push(tags)} />
          </I18nextProvider>
        )
      })
      const input = host.querySelector('input')
      assert.ok(input)
      await act(async () => {
        input.dispatchEvent(
          new KeyboardEvent('keydown', {
            key: 'Backspace',
            bubbles: true,
          })
        )
      })
      assert.deepEqual(changes, expected)
    } finally {
      await act(async () => root.unmount())
      host.remove()
    }
  })
}

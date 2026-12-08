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
import { afterAll, test } from 'vitest'

import { ParamOverrideEditorDialog } from '../param-override-editor-dialog'

const previousGetAnimations = Object.getOwnPropertyDescriptor(
  Element.prototype,
  'getAnimations'
)
// jsdom has no animation implementation; these fixtures contain no animations.
Object.defineProperty(Element.prototype, 'getAnimations', {
  configurable: true,
  value: () => [],
})
const i18n = createInstance()
await i18n.use(initReactI18next).init({ lng: 'en', resources: {} })

afterAll(() => {
  if (previousGetAnimations) {
    Object.defineProperty(
      Element.prototype,
      'getAnimations',
      previousGetAnimations
    )
  } else {
    Reflect.deleteProperty(Element.prototype, 'getAnimations')
  }
})

function button(label: string) {
  const target = [
    ...document.querySelectorAll<HTMLButtonElement>('button'),
  ].find((item) => item.textContent?.trim() === label)
  assert.ok(target, `Missing button ${label}`)
  return target
}

for (const fixture of [
  {
    name: 'plain zero value',
    operation: { mode: 'set', path: 'temperature', value: 0 },
    label: 'Value (supports JSON or plain text)',
  },
  {
    name: 'custom error',
    operation: {
      mode: 'return_error',
      value: { message: 'Local fixture rejection', status_code: 403 },
    },
    label: 'Error Message',
  },
  {
    name: 'prune objects',
    operation: { mode: 'prune_objects', value: 'redacted_thinking' },
    label: 'Type (common)',
  },
  {
    name: 'sync fields',
    operation: {
      mode: 'sync_fields',
      from: 'json:session_id',
      to: 'header:X-Session',
    },
    label: 'Sync Endpoints',
  },
]) {
  test(`parameter override keeps ${fixture.name} through visual and JSON modes`, async () => {
    const saved: unknown[] = []
    const closed: boolean[] = []
    const host = document.createElement('div')
    document.body.append(host)
    const root = createRoot(host)
    const payload = { operations: [fixture.operation] }
    try {
      await act(async () =>
        root.render(
          <I18nextProvider i18n={i18n}>
            <ParamOverrideEditorDialog
              open
              value={JSON.stringify(payload)}
              onSave={(value) => saved.push(JSON.parse(value))}
              onOpenChange={(open) => closed.push(open)}
            />
          </I18nextProvider>
        )
      )
      assert.ok(
        document.body.textContent?.includes(fixture.label),
        document.body.textContent ?? ''
      )
      await act(async () => button('JSON Text').click())
      const editor = document.querySelector<HTMLTextAreaElement>(
        'textarea[aria-label="Advanced text editing"]'
      )
      assert.ok(editor)
      assert.deepEqual(JSON.parse(editor.value), payload)
      await act(async () => button('Visual').click())
      assert.ok(
        document.body.textContent?.includes(fixture.label),
        document.body.textContent ?? ''
      )
      await act(async () => button('Save').click())
      assert.deepEqual(saved, [payload])
      assert.deepEqual(closed, [false])
    } finally {
      await act(async () => root.unmount())
      host.remove()
    }
  })
}

test('legacy override retains explicit zero and false when switching through JSON', async () => {
  const saved: unknown[] = []
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  try {
    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <ParamOverrideEditorDialog
            open
            value='{"temperature":0,"stream":false}'
            onSave={(value) => saved.push(JSON.parse(value))}
            onOpenChange={() => {}}
          />
        </I18nextProvider>
      )
    )
    assert.ok(
      document.querySelector(
        'textarea[aria-label="Legacy Format (JSON Object)"]'
      )
    )
    await act(async () => button('JSON Text').click())
    assert.ok(
      document.querySelector('textarea[aria-label="Advanced text editing"]')
    )
    await act(async () => button('Visual').click())
    assert.ok(
      document.querySelector(
        'textarea[aria-label="Legacy Format (JSON Object)"]'
      )
    )
    await act(async () => button('Save').click())
    assert.deepEqual(saved, [{ temperature: 0, stream: false }])
  } finally {
    await act(async () => root.unmount())
    host.remove()
  }
})

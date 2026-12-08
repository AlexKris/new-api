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
import { toast } from 'sonner'
import { afterEach, test } from 'vitest'

import {
  PromptInput,
  PromptInputProvider,
  PromptInputTextarea,
  usePromptInputController,
} from '../prompt-input'
import { WebPreview, WebPreviewBody, WebPreviewConsole } from '../web-preview'

const i18n = createInstance()
await i18n.use(initReactI18next).init({ lng: 'en', resources: {} })
let root: ReturnType<typeof createRoot> | undefined
const originalError = toast.error
let errors: string[] = []
function recordErrors() {
  toast.error = ((message: unknown) => {
    errors.push(String(message))
    return 'test-toast'
  }) as typeof toast.error
}
const originalFetch = globalThis.fetch
const originalCreateUrl = URL.createObjectURL
const originalRevokeUrl = URL.revokeObjectURL
async function render(children: import('react').ReactNode) {
  const host = document.createElement('div')
  document.body.append(host)
  root = createRoot(host)
  const mountedRoot = root
  await act(async () =>
    mountedRoot.render(
      <I18nextProvider i18n={i18n}>{children}</I18nextProvider>
    )
  )
  return host
}
afterEach(async () => {
  await act(async () => root?.unmount())
  root = undefined
  document.body.replaceChildren()
  toast.error = originalError
  globalThis.fetch = originalFetch
  URL.createObjectURL = originalCreateUrl
  URL.revokeObjectURL = originalRevokeUrl
  errors = []
})
function AttachmentControls() {
  const controller = usePromptInputController()
  return (
    <>
      <button
        type='button'
        onClick={() =>
          controller.attachments.add([
            new File(['fixture'], 'fixture.txt', { type: 'text/plain' }),
          ])
        }
      >
        Attach fixture
      </button>
      <output>
        {controller.attachments.files.map((file) => file.filename).join(',')}
      </output>
    </>
  )
}

test('preview embeds stay sandboxed without sharing the application origin', async () => {
  const host = await render(
    <WebPreview>
      <WebPreviewBody />
    </WebPreview>
  )
  const frame = host.querySelector('iframe')
  assert.ok(frame)
  assert.deepEqual(frame.getAttribute('sandbox')?.split(' ').sort(), [
    'allow-forms',
    'allow-popups',
    'allow-presentation',
    'allow-scripts',
  ])
  assert.equal(frame.hasAttribute('src'), false)
})

test('equal console messages keep their individual DOM identity after an earlier message is removed', async () => {
  const timestamp = new Date('2026-01-01T00:00:00Z')
  const first = {
    level: 'log' as const,
    message: 'repeated message',
    timestamp,
  }
  const second = {
    level: 'log' as const,
    message: 'repeated message',
    timestamp,
  }
  const host = await render(
    <WebPreview>
      <WebPreviewConsole logs={[first, second]} />
    </WebPreview>
  )
  const toggle = [...host.querySelectorAll<HTMLButtonElement>('button')].find(
    (button) => button.textContent?.includes('Console')
  )
  assert.ok(toggle)
  await act(async () => toggle.click())
  const rows = [...host.querySelectorAll<HTMLDivElement>('div.text-xs')].filter(
    (row) => row.textContent?.includes('repeated message')
  )
  assert.equal(rows.length, 2)
  const secondRow = rows[1]
  const mountedRoot = root
  assert.ok(mountedRoot)
  await act(async () =>
    mountedRoot.render(
      <I18nextProvider i18n={i18n}>
        <WebPreview>
          <WebPreviewConsole logs={[second]} />
        </WebPreview>
      </I18nextProvider>
    )
  )
  const remaining = [
    ...host.querySelectorAll<HTMLDivElement>('div.text-xs'),
  ].filter((row) => row.textContent?.includes('repeated message'))
  assert.equal(remaining.length, 1)
  assert.equal(
    remaining[0] === secondRow,
    true,
    'the second log keeps its own identity'
  )
})

test('repeated object and explicit log IDs remain distinct when another log is prepended', async () => {
  const timestamp = new Date('2026-01-01T00:00:00Z')
  const shared = { level: 'log' as const, message: 'shared event', timestamp }
  const duplicateId = {
    id: 'upstream-event',
    level: 'log' as const,
    message: 'duplicate id',
    timestamp,
  }
  const logs = [shared, shared, duplicateId, { ...duplicateId }]
  const host = await render(
    <WebPreview>
      <WebPreviewConsole logs={logs} />
    </WebPreview>
  )
  const toggle = [...host.querySelectorAll<HTMLButtonElement>('button')].find(
    (button) => button.textContent?.includes('Console')
  )
  assert.ok(toggle)
  await act(async () => toggle.click())
  const originalRows = [...host.querySelectorAll<HTMLDivElement>('div.text-xs')]
  assert.equal(originalRows.length, 4)
  const mountedRoot = root
  assert.ok(mountedRoot)
  const first = { level: 'log' as const, message: 'earlier event', timestamp }
  await act(async () =>
    mountedRoot.render(
      <I18nextProvider i18n={i18n}>
        <WebPreview>
          <WebPreviewConsole logs={[first, ...logs]} />
        </WebPreview>
      </I18nextProvider>
    )
  )
  const remaining = [...host.querySelectorAll<HTMLDivElement>('div.text-xs')]
  assert.equal(remaining.length, 5)
  assert.deepEqual(
    remaining.slice(1).map((row, index) => row === originalRows[index]),
    [true, true, true, true]
  )
})

test('failed attachment conversion reports an error and keeps text and files available for retry', async () => {
  recordErrors()
  URL.createObjectURL = () => 'blob:local-fixture'
  URL.revokeObjectURL = () => {}
  globalThis.fetch = (async (input) => {
    assert.equal(input, 'blob:local-fixture')
    throw new Error('Local attachment read failed')
  }) as typeof fetch
  const submissions: unknown[] = []
  const host = await render(
    <PromptInputProvider initialInput='Keep this draft'>
      <PromptInput
        onSubmit={(message) => {
          submissions.push(message)
        }}
      >
        <PromptInputTextarea />
        <AttachmentControls />
      </PromptInput>
    </PromptInputProvider>
  )
  const attach = [...host.querySelectorAll<HTMLButtonElement>('button')].find(
    (button) => button.textContent === 'Attach fixture'
  )
  assert.ok(attach)
  await act(async () => attach.click())
  const form = host.querySelector('form')
  assert.ok(form)
  await act(async () => {
    form.dispatchEvent(
      new Event('submit', {
        bubbles: true,
        cancelable: true,
      })
    )
  })
  assert.deepEqual(submissions, [])
  assert.deepEqual(errors, ['Local attachment read failed'])
  assert.equal(host.querySelector('output')?.textContent, 'fixture.txt')
  assert.equal(host.querySelector('textarea')?.value, 'Keep this draft')
})

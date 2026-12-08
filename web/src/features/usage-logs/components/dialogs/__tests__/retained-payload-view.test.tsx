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

import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterEach, describe, test } from 'vitest'

import { api } from '@/lib/api'

import { RetainedPayloadView } from '../retained-payload-view'

const i18n = createInstance()
await i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

type ApiGet = (url: string) => Promise<{ data: unknown }>
type MockableApi = { get: ApiGet }
type RenderedView = {
  host: HTMLDivElement
  queryClient: InstanceType<typeof QueryClient>
  root: ReturnType<typeof createRoot>
}

const apiClient = api as unknown as MockableApi
const originalGet = apiClient.get
let rendered: RenderedView | null = null

async function waitForText(text: string): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const deadline = Date.now() + 1500
    const check = () => {
      if (document.body.textContent?.includes(text)) {
        resolve()
        return
      }
      if (Date.now() >= deadline) {
        reject(
          new Error(`Expected text "${text}": ${document.body.textContent}`)
        )
        return
      }
      setTimeout(check, 5)
    }
    check()
  })
}

async function renderView(
  requestId = 'req-retained',
  policyDisabled = false,
  cachedArchive?: unknown
): Promise<void> {
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  if (cachedArchive) {
    queryClient.setQueryData(['relay-call-archive', requestId], cachedArchive)
  }
  rendered = { host, queryClient, root }

  await act(async () => {
    root.render(
      <QueryClientProvider client={queryClient}>
        <I18nextProvider i18n={i18n}>
          <RetainedPayloadView
            requestId={requestId}
            enabled
            policyDisabled={policyDisabled}
          />
        </I18nextProvider>
      </QueryClientProvider>
    )
  })
}

afterEach(async () => {
  apiClient.get = originalGet
  if (rendered) {
    await act(async () => rendered?.root.unmount())
    rendered.queryClient.clear()
    rendered.host.remove()
    rendered = null
  }
  document.body.replaceChildren()
})

describe('retained payload view', () => {
  test('explains token policy without requesting the archive endpoint', async () => {
    let requestCount = 0
    apiClient.get = async () => {
      requestCount++
      throw new Error('archive endpoint must not be called')
    }

    await renderView('req-disabled', true)
    await act(async () =>
      waitForText('Full input/output retention is disabled for this API key.')
    )

    assert.equal(requestCount, 0)
    assert.equal(
      document.body.textContent?.includes(
        'Usage, billing, and error metadata are still recorded.'
      ),
      true
    )
  })

  test('hides historical payload when the current token policy disables access', async () => {
    apiClient.get = async () => ({
      data: {
        success: true,
        message: '',
        data: {
          id: 1,
          request_id: 'req-retained',
          user_id: 2,
          token_id: 3,
          request_body: 'historical input must stay hidden',
          response_body: 'historical output must stay hidden',
          payload_retention_disabled: true,
        },
      },
    })

    await renderView()
    await act(async () =>
      waitForText('Full input/output retention is disabled for this API key.')
    )

    assert.equal(
      document.body.textContent?.includes('historical input must stay hidden'),
      false
    )
    assert.equal(
      document.body.textContent?.includes('historical output must stay hidden'),
      false
    )
  })

  test('does not display cached historical payload while rechecking current policy', async () => {
    let resolveRequest: ((value: { data: unknown }) => void) | undefined
    apiClient.get = () =>
      new Promise((resolve) => {
        resolveRequest = resolve
      })

    await renderView('req-retained', false, {
      request_id: 'req-retained',
      request_body: 'cached historical input',
      response_body: 'cached historical output',
    })

    assert.equal(
      document.body.textContent?.includes('cached historical input'),
      false
    )
    assert.equal(
      document.body.textContent?.includes('cached historical output'),
      false
    )

    await act(async () => {
      resolveRequest?.({
        data: {
          success: true,
          message: '',
          data: {
            request_id: 'req-retained',
            payload_retention_disabled: true,
          },
        },
      })
      await waitForText(
        'Full input/output retention is disabled for this API key.'
      )
    })
  })

  test('shows the empty state without requesting an undefined archive id', async () => {
    let requestCount = 0
    apiClient.get = async () => {
      requestCount++
      throw new Error('archive endpoint must not be called')
    }

    await renderView('')
    await act(async () =>
      waitForText('No retained input/output is available for this log.')
    )

    assert.equal(requestCount, 0)
  })

  test('shows the backend reason when retained content cannot be loaded', async () => {
    apiClient.get = async (url) => {
      assert.equal(url, '/api/log/archive/req-retained')
      return {
        data: {
          success: false,
          message: 'The retained request/response body file is missing.',
        },
      }
    }

    await renderView()
    await act(async () =>
      waitForText('The retained request/response body file is missing.')
    )

    assert.equal(
      document.body.textContent?.includes(
        'The retained request/response body file is missing.'
      ),
      true
    )
  })

  test('renders readable input and output returned by the archive endpoint', async () => {
    apiClient.get = async () => ({
      data: {
        success: true,
        message: '',
        data: {
          id: 1,
          request_id: 'req-retained',
          user_id: 2,
          token_id: 3,
          channel_id: 4,
          model_name: 'gpt-5.6-luna',
          relay_mode: 1,
          relay_format: 'openai',
          is_stream: false,
          request_body: JSON.stringify({
            messages: [{ role: 'user', content: 'Keep this input' }],
          }),
          response_body: JSON.stringify({
            choices: [
              { message: { role: 'assistant', content: 'Keep this output' } },
            ],
          }),
          request_body_bytes: 64,
          response_body_bytes: 96,
          request_truncated: false,
          response_truncated: false,
          status_code: 200,
          error_message: '',
          created_at: 1,
          updated_at: 2,
        },
      },
    })

    await renderView()
    await act(async () => waitForText('Keep this output'))

    assert.equal(document.body.textContent?.includes('Keep this input'), true)
    assert.equal(document.body.textContent?.includes('Keep this output'), true)
  })
})

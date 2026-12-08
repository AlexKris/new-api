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

import { defaultScheduler, notifyManager } from '@tanstack/query-core'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router'
import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterAll, afterEach, describe, test } from 'vitest'

import { PageFooterProvider } from '@/components/layout/components/page-footer'
import { api } from '@/lib/api'

import { ManagedGroupLogsTable } from '../managed-group-logs-table'

const matchMedia = () => ({
  matches: false,
  media: '',
  onchange: null,
  addEventListener: () => {},
  removeEventListener: () => {},
  addListener: () => {},
  removeListener: () => {},
  dispatchEvent: () => false,
})
const originalMatchMedia = window.matchMedia
Object.defineProperty(window, 'matchMedia', {
  configurable: true,
  value: matchMedia,
})

notifyManager.setScheduler((callback) => callback())
notifyManager.setNotifyFunction((callback) => act(callback))

const i18n = createInstance()
await i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

type ApiGet = (
  url: string,
  config?: { params?: Record<string, unknown> }
) => Promise<{ data: unknown }>
type MockableApi = { get: ApiGet }
type RenderedLogs = {
  footer: HTMLDivElement
  host: HTMLDivElement
  queryClient: InstanceType<typeof QueryClient>
  root: ReturnType<typeof createRoot>
}

const apiClient = api as unknown as MockableApi
const originalGet = apiClient.get
let rendered: RenderedLogs | null = null

async function waitForText(text: string): Promise<void> {
  if (document.body.textContent?.includes(text)) return
  await new Promise<void>((resolve, reject) => {
    const observer = new MutationObserver(() => {
      if (!document.body.textContent?.includes(text)) return
      clearTimeout(timeoutId)
      observer.disconnect()
      resolve()
    })
    const timeoutId = setTimeout(() => {
      observer.disconnect()
      reject(new Error(`Expected text "${text}": ${document.body.textContent}`))
    }, 1500)
    observer.observe(document, {
      childList: true,
      characterData: true,
      subtree: true,
    })
  })
}

async function renderLogs(): Promise<void> {
  const host = document.createElement('div')
  const footer = document.createElement('div')
  document.body.append(host, footer)
  const root = createRoot(host)
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
  })
  const rootRoute = createRootRoute()
  const indexRoute = createRoute({
    getParentRoute: () => rootRoute,
    path: '/',
    component: ManagedGroupLogsTable,
  })
  const router = createRouter({
    history: createMemoryHistory({ initialEntries: ['/'] }),
    routeTree: rootRoute.addChildren([indexRoute]),
  })
  await router.load()
  rendered = { footer, host, queryClient, root }

  await act(async () => {
    root.render(
      <QueryClientProvider client={queryClient}>
        <I18nextProvider i18n={i18n}>
          <PageFooterProvider container={footer}>
            <RouterProvider router={router} />
          </PageFooterProvider>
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
    rendered.footer.remove()
    rendered.host.remove()
    rendered = null
  }
  document.body.replaceChildren()
})

afterAll(() => {
  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    value: originalMatchMedia,
  })
  notifyManager.setScheduler(defaultScheduler)
  notifyManager.setNotifyFunction((callback) => callback())
})

function managedLogResponse(hasMore = false, page = 1) {
  return {
    success: true,
    data: {
      page,
      page_size: 20,
      has_more: hasMore,
      groups: ['project'],
      group_descriptions: { project: 'Project delivery team' },
      items: [
        {
          created_at: 1_786_680_000,
          type: 5,
          token_id: 21,
          token_name: 'Historical Person',
          model_name: 'model-a',
          use_group: 'project',
          prompt_tokens: 12,
          completion_tokens: 3,
          cache_tokens: 340,
          cache_creation_tokens: 88,
          quota: 45,
          use_time: 2,
          is_stream: false,
          request_id: 'request-managed',
          status_code: 429,
          error_type: 'openai_error',
          error_code: 'rate_limit:upstream',
        },
      ],
    },
  }
}

describe('managed group logs table', () => {
  test('applies draft filters only after Search or Enter', async () => {
    const requestedParams: Array<Record<string, unknown>> = []
    apiClient.get = async (_url, config) => {
      requestedParams.push(config?.params ?? {})
      return { data: managedLogResponse() }
    }

    await renderLogs()
    await waitForText('Historical Person')
    assert.equal(requestedParams.length, 1)

    const modelInput = document.querySelector<HTMLInputElement>(
      'input[aria-label="Model Name"]'
    )
    assert.ok(modelInput)
    const valueSetter = Object.getOwnPropertyDescriptor(
      HTMLInputElement.prototype,
      'value'
    )?.set
    assert.ok(valueSetter)
    await act(async () => {
      valueSetter.call(modelInput, 'model-b')
      modelInput.dispatchEvent(
        new Event('input', { bubbles: true }) as unknown as Event
      )
    })
    assert.equal(requestedParams.length, 1)

    const searchButton = [...document.querySelectorAll('button')].find(
      (button) => button.textContent?.trim() === 'Search'
    )
    assert.ok(searchButton)
    await act(async () => {
      searchButton.click()
      await Promise.resolve()
    })
    assert.equal(requestedParams.length, 2)
    assert.equal(requestedParams[1]?.model_name, 'model-b')
    assert.equal(requestedParams[1]?.p, 1)

    await act(async () => {
      valueSetter.call(modelInput, 'model-c')
      modelInput.dispatchEvent(
        new Event('input', { bubbles: true }) as unknown as Event
      )
    })
    assert.equal(requestedParams.length, 2)
    await act(async () => {
      modelInput.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Enter',
          bubbles: true,
          isComposing: true,
        }) as unknown as Event
      )
      await Promise.resolve()
    })
    assert.equal(requestedParams.length, 2)
    await act(async () => {
      const safariCompositionEnter = new KeyboardEvent('keydown', {
        key: 'Enter',
        bubbles: true,
      })
      Object.defineProperty(safariCompositionEnter, 'keyCode', { value: 229 })
      modelInput.dispatchEvent(safariCompositionEnter as unknown as Event)
      await Promise.resolve()
    })
    assert.equal(requestedParams.length, 2)
    await act(async () => {
      modelInput.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Enter',
          bubbles: true,
        }) as unknown as Event
      )
      await Promise.resolve()
    })
    assert.equal(requestedParams.length, 3)
    assert.equal(requestedParams[2]?.model_name, 'model-c')

    const resetButton = [...document.querySelectorAll('button')].find(
      (button) => button.textContent?.trim() === 'Reset'
    )
    assert.ok(resetButton)
    await act(async () => resetButton.click())
    assert.equal(modelInput.value, '')
    assert.equal(requestedParams.length, 3)
  })

  test('uses only the managed endpoint and opens a metadata-only detail view', async () => {
    const requestedURLs: string[] = []
    apiClient.get = async (url, config) => {
      requestedURLs.push(url)
      assert.equal(url, '/api/log/managed-groups')
      assert.equal(config?.params?.p, 1)
      assert.equal(config?.params?.page_size, 20)
      return { data: managedLogResponse() }
    }

    await renderLogs()
    await waitForText('Historical Person')

    const detailsButton = [...document.querySelectorAll('button')].find(
      (button) => button.textContent?.trim() === 'Details'
    )
    assert.ok(detailsButton)
    await act(async () => detailsButton.click())
    await waitForText(
      'This view contains usage metadata only. Full request and response content is not available.'
    )

    assert.deepEqual(requestedURLs, ['/api/log/managed-groups'])
    assert.equal(
      document.body.textContent?.includes('rate_limit:upstream'),
      true
    )
    assert.equal(
      document.body.textContent?.includes('Project delivery team'),
      true
    )
    assert.equal(document.body.textContent?.includes('Cache Read'), true)
    assert.equal(document.body.textContent?.includes('340'), true)
    assert.equal(document.body.textContent?.includes('Cache Creation'), true)
    assert.equal(document.body.textContent?.includes('88'), true)
    assert.equal(
      document.body.textContent?.includes(
        'Usage logs are written when requests finish and may appear before aggregated usage data.'
      ),
      false
    )
    assert.equal(document.body.textContent?.includes('Request Body'), false)
    assert.equal(document.body.textContent?.includes('Response Body'), false)
    assert.equal(
      document.body.textContent?.includes('Conversation Content'),
      false
    )
  })

  test('preserves rows and retries the failed page after the search limit returns 429', async () => {
    let requestCount = 0
    const requestedPages: unknown[] = []
    apiClient.get = async (_url, config) => {
      requestCount += 1
      requestedPages.push(config?.params?.p)
      if (requestCount === 1) return { data: managedLogResponse(true) }
      if (requestCount === 2) {
        throw {
          isAxiosError: true,
          response: { status: 429 },
        }
      }
      return { data: managedLogResponse(false, 2) }
    }

    await renderLogs()
    await waitForText('Historical Person')
    const nextButton = [...document.querySelectorAll('button')].find(
      (button) => button.textContent?.trim() === 'Next page'
    )
    assert.ok(nextButton)
    await act(async () => nextButton.click())
    await waitForText('The search rate limit was reached.')

    assert.equal(requestCount, 2)
    assert.deepEqual(requestedPages, [1, 2])
    assert.equal(document.body.textContent?.includes('Historical Person'), true)
    assert.equal(document.body.textContent?.includes('Page 1'), true)

    await act(async () => nextButton.click())
    await waitForText('Page 2')

    assert.equal(requestCount, 3)
    assert.deepEqual(requestedPages, [1, 2, 2])
  })
})

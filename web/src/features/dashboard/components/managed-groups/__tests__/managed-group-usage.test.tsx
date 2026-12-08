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
import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterAll, afterEach, describe, test } from 'vitest'

import { api } from '@/lib/api'

import { ManagedGroupUsage } from '../managed-group-usage'

notifyManager.setScheduler((callback) => callback())
notifyManager.setNotifyFunction((callback) => act(callback))

const i18n = createInstance()
await i18n.use(initReactI18next).init({
  lng: 'en',
  resources: {
    en: { translation: {} },
    zh: {
      translation: {
        'All API keys': '全部 API 密钥',
        'All assigned groups': '所有已分配分组',
        'All models': '全部模型',
        'Last {{count}} days': '最近 {{count}} 天',
        Quota: '额度',
      },
    },
  },
})

type ApiGet = (url: string, config?: unknown) => Promise<{ data: unknown }>
type MockableApi = { get: ApiGet }
type RenderedUsage = {
  host: HTMLDivElement
  queryClient: InstanceType<typeof QueryClient>
  root: ReturnType<typeof createRoot>
}

const apiClient = api as unknown as MockableApi
const originalGet = apiClient.get
let rendered: RenderedUsage | null = null

async function waitForUsageQuery(
  queryClient: InstanceType<typeof QueryClient>,
  rangeOption = '15'
): Promise<void> {
  const queryCache = queryClient.getQueryCache()
  const isSettled = () => {
    const query = queryCache
      .findAll({
        queryKey: ['managed-group-token-usage'],
        exact: false,
      })
      .find((candidate) => candidate.queryKey[1] === rangeOption)
    return (
      query?.state.fetchStatus === 'idle' &&
      (query.state.status === 'success' || query.state.status === 'error')
    )
  }
  if (isSettled()) return

  await new Promise<void>((resolve) => {
    const unsubscribe = queryCache.subscribe(() => {
      if (!isSettled()) return
      unsubscribe()
      resolve()
    })
  })
}

async function waitForModelUsageQuery(
  queryClient: InstanceType<typeof QueryClient>,
  modelName: string
): Promise<void> {
  const queryCache = queryClient.getQueryCache()
  const queryKey = [
    'managed-group-token-usage',
    '15',
    null,
    null,
    null,
    null,
    modelName,
  ]
  const isSettled = () => {
    const query = queryCache.find({ queryKey, exact: true })
    return (
      query?.state.fetchStatus === 'idle' && query.state.status === 'success'
    )
  }
  if (isSettled()) return

  await new Promise<void>((resolve) => {
    const unsubscribe = queryCache.subscribe(() => {
      if (!isSettled()) return
      unsubscribe()
      resolve()
    })
  })
}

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
      attributes: true,
      childList: true,
      characterData: true,
      subtree: true,
    })
    if (document.body.textContent?.includes(text)) {
      clearTimeout(timeoutId)
      observer.disconnect()
      resolve()
    }
  })
}

async function renderUsage(): Promise<void> {
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  queryClient.setQueryData(['status'], { data_export_interval: 3 })
  rendered = { host, queryClient, root }
  await act(async () => {
    root.render(
      <QueryClientProvider client={queryClient}>
        <I18nextProvider i18n={i18n}>
          <ManagedGroupUsage />
        </I18nextProvider>
      </QueryClientProvider>
    )
  })
  await act(async () => waitForUsageQuery(queryClient))
}

async function selectCustomRange(): Promise<void> {
  const rangeTrigger = document.querySelector<HTMLElement>(
    '[data-slot="select-trigger"]'
  )
  assert.ok(rangeTrigger)
  await act(async () => rangeTrigger.click())
  await waitForText('Custom')

  const customOption = [
    ...document.querySelectorAll<HTMLElement>('[data-slot="select-item"]'),
  ].find((item) => item.textContent?.trim() === 'Custom')
  assert.ok(customOption)
  await act(async () => customOption.click())
  await waitForText('Start')
}

afterEach(async () => {
  apiClient.get = originalGet
  if (rendered) {
    await act(async () => rendered?.root.unmount())
    rendered.queryClient.clear()
    rendered.host.remove()
    rendered = null
  }
  await i18n.changeLanguage('en')
  document.body.replaceChildren()
})

afterAll(() => {
  notifyManager.setScheduler(defaultScheduler)
  notifyManager.setNotifyFunction((callback) => callback())
})

describe('managed group usage dashboard', () => {
  test('renders server-scoped token usage, data notes, and remaining quota', async () => {
    apiClient.get = async (url) => {
      assert.equal(url, '/api/data/managed-groups/token-usage')
      return {
        data: {
          success: true,
          data: {
            groups: ['group-a'],
            group_descriptions: { 'group-a': 'Project delivery team' },
            summary: { request_count: 5, token_used: 60, quota: 600 },
            items: [
              {
                token_id: 1,
                token_name: 'Alice',
                model_name: 'model-a',
                use_group: 'group-a',
                request_count: 2,
                token_used: 30,
                quota: 300,
              },
              {
                token_id: 2,
                token_name: 'Removed Person',
                model_name: 'model-a',
                use_group: 'group-a',
                request_count: 3,
                token_used: 30,
                quota: 300,
              },
            ],
            token_states: {
              '1': {
                remain_quota: 400,
                used_quota: 600,
                unlimited_quota: false,
                deleted: false,
              },
              '2': {
                remain_quota: 0,
                used_quota: 600,
                unlimited_quota: false,
                deleted: true,
              },
            },
          },
        },
      }
    }

    await renderUsage()
    await waitForText('Alice')

    assert.equal(
      document.body.textContent?.includes('Project delivery team'),
      true
    )
    assert.ok(
      document.querySelector(
        `[aria-label="Usage data may be delayed by up to 3 minutes and is attributed to the final effective group. Remaining quota is read from each key's current state and is not affected by this delay."]`
      )
    )
    assert.equal(
      document.body.textContent?.includes(
        'Usage data may be delayed by up to 3 minutes.'
      ),
      false
    )
    assert.ok(document.querySelector('[data-slot="progress"]'))
    assert.equal(document.body.textContent?.includes('Deleted key'), true)
  })

  test('shows one API key total and reveals its model details on demand', async () => {
    apiClient.get = async () => ({
      data: {
        success: true,
        data: {
          groups: ['group-a'],
          group_descriptions: { 'group-a': 'Project delivery team' },
          summary: { request_count: 5, token_used: 50, quota: 500 },
          items: [
            {
              token_id: 1,
              token_name: 'Alice',
              model_name: 'model-a',
              use_group: 'group-a',
              request_count: 2,
              token_used: 20,
              quota: 200,
            },
            {
              token_id: 1,
              token_name: 'Alice',
              model_name: 'model-b',
              use_group: 'group-a',
              request_count: 3,
              token_used: 30,
              quota: 300,
            },
          ],
        },
      },
    })

    await renderUsage()
    await waitForText('Alice')

    assert.equal(document.body.textContent?.includes('2 models'), true)
    assert.equal(document.body.textContent?.includes('model-a'), false)
    assert.equal(document.body.textContent?.includes('model-b'), false)

    const modelDetailsButton = document.querySelector<HTMLButtonElement>(
      'button[aria-label="Model details"]'
    )
    assert.ok(modelDetailsButton)
    assert.equal(modelDetailsButton.getAttribute('aria-expanded'), 'false')
    await act(async () => modelDetailsButton.click())

    assert.equal(modelDetailsButton.getAttribute('aria-expanded'), 'true')
    assert.equal(document.body.textContent?.includes('model-a'), true)
    assert.equal(document.body.textContent?.includes('model-b'), true)
  })

  test('renders translated labels instead of raw values in closed filters', async () => {
    await i18n.changeLanguage('zh')
    apiClient.get = async () => ({
      data: {
        success: true,
        data: {
          groups: ['group-a'],
          summary: { request_count: 1, token_used: 2, quota: 3 },
          items: [
            {
              token_id: 1,
              token_name: 'Alice',
              model_name: 'model-a',
              use_group: 'group-a',
              request_count: 1,
              token_used: 2,
              quota: 3,
            },
          ],
        },
      },
    })

    await renderUsage()
    await waitForText('Alice')

    const triggers = document.querySelectorAll('[data-slot="select-trigger"]')
    assert.equal(triggers.length, 5)
    assert.equal(triggers[0]?.textContent?.trim(), '最近 15 天')
    assert.equal(triggers[1]?.textContent?.trim(), '所有已分配分组')
    assert.equal(triggers[2]?.textContent?.trim(), '全部 API 密钥')
    assert.equal(triggers[3]?.textContent?.trim(), '全部模型')
    assert.equal(triggers[4]?.textContent?.trim(), '额度')
  })

  test('sends an exact model filter and renders the server-filtered summary', async () => {
    const requestParams: Array<Record<string, unknown>> = []
    apiClient.get = async (_url, config) => {
      const params = (
        config as { params?: Record<string, unknown> } | undefined
      )?.params
      requestParams.push(params ?? {})
      const modelName = params?.model_name
      return {
        data: {
          success: true,
          data: {
            groups: ['group-a'],
            summary: {
              request_count: modelName === 'model-b' ? 3 : 5,
              token_used: modelName === 'model-b' ? 30 : 50,
              quota: modelName === 'model-b' ? 300 : 500,
            },
            items:
              modelName === 'model-b'
                ? [
                    {
                      token_id: 1,
                      token_name: 'Alice',
                      model_name: 'model-b',
                      use_group: 'group-a',
                      request_count: 3,
                      token_used: 30,
                      quota: 300,
                    },
                  ]
                : [
                    {
                      token_id: 1,
                      token_name: 'Alice',
                      model_name: 'model-a',
                      use_group: 'group-a',
                      request_count: 2,
                      token_used: 20,
                      quota: 200,
                    },
                    {
                      token_id: 1,
                      token_name: 'Alice',
                      model_name: 'model-b',
                      use_group: 'group-a',
                      request_count: 3,
                      token_used: 30,
                      quota: 300,
                    },
                  ],
          },
        },
      }
    }

    await renderUsage()
    await waitForText('Alice')
    const modelTrigger = document.querySelectorAll<HTMLElement>(
      '[data-slot="select-trigger"]'
    )[3]
    assert.ok(modelTrigger)
    await act(async () => modelTrigger.click())
    const modelOption = [
      ...document.querySelectorAll<HTMLElement>('[data-slot="select-item"]'),
    ].find((item) => item.textContent?.trim() === 'model-b')
    assert.ok(modelOption)
    const currentRender = rendered
    assert.ok(currentRender)
    await act(async () => {
      modelOption.click()
      await waitForModelUsageQuery(currentRender.queryClient, 'model-b')
    })

    assert.equal(requestParams.at(-1)?.model_name, 'model-b')
    assert.equal(document.body.textContent?.includes('model-a'), false)
    assert.equal(document.body.textContent?.includes('model-b'), true)
  })

  test('reveals start and end date controls for a custom range', async () => {
    apiClient.get = async () => ({
      data: {
        success: true,
        data: {
          groups: ['group-a'],
          summary: { request_count: 1, token_used: 2, quota: 3 },
          items: [
            {
              token_id: 1,
              token_name: 'Alice',
              model_name: 'model-a',
              use_group: 'group-a',
              request_count: 1,
              token_used: 2,
              quota: 3,
            },
          ],
        },
      },
    })

    await renderUsage()
    await waitForText('Alice')

    await selectCustomRange()
    const currentRender = rendered
    assert.ok(currentRender)
    await act(async () =>
      waitForUsageQuery(currentRender.queryClient, 'custom')
    )
    await waitForText('Start')

    assert.equal(document.body.textContent?.includes('End'), true)
    assert.ok(document.querySelector('button[aria-label="Start"]'))
    assert.ok(document.querySelector('button[aria-label="End"]'))
  })

  test('keeps filters and previous data visible while a custom range loads', async () => {
    let resolveCustomRequest: ((value: { data: unknown }) => void) | undefined
    let requestCount = 0
    apiClient.get = async () => {
      requestCount += 1
      if (requestCount === 1) {
        return {
          data: {
            success: true,
            data: {
              groups: ['group-a'],
              summary: { request_count: 1, token_used: 2, quota: 3 },
              items: [
                {
                  token_id: 1,
                  token_name: 'Alice',
                  model_name: 'model-a',
                  use_group: 'group-a',
                  request_count: 1,
                  token_used: 2,
                  quota: 3,
                },
              ],
            },
          },
        }
      }
      return new Promise<{ data: unknown }>((resolve) => {
        resolveCustomRequest = resolve
      })
    }

    await renderUsage()
    await waitForText('Alice')
    await selectCustomRange()

    assert.equal(requestCount, 2)
    assert.ok(document.querySelector('button[aria-label="Start"]'))
    assert.equal(document.body.textContent?.includes('Alice'), true)

    assert.ok(resolveCustomRequest)
    await act(async () => {
      resolveCustomRequest?.({
        data: {
          success: true,
          data: {
            groups: ['group-a'],
            summary: { request_count: 0, token_used: 0, quota: 0 },
            items: [],
          },
        },
      })
      const currentRender = rendered
      assert.ok(currentRender)
      await waitForUsageQuery(currentRender.queryClient, 'custom')
    })
  })

  test('shows an invalid custom range without sending another request', async () => {
    let requestCount = 0
    apiClient.get = async () => {
      requestCount += 1
      return {
        data: {
          success: true,
          data: {
            groups: ['group-a'],
            summary: { request_count: 1, token_used: 2, quota: 3 },
            items: [
              {
                token_id: 1,
                token_name: 'Alice',
                model_name: 'model-a',
                use_group: 'group-a',
                request_count: 1,
                token_used: 2,
                quota: 3,
              },
            ],
          },
        },
      }
    }

    await renderUsage()
    await selectCustomRange()
    const currentRender = rendered
    assert.ok(currentRender)
    await act(async () =>
      waitForUsageQuery(currentRender.queryClient, 'custom')
    )
    assert.equal(requestCount, 2)

    const startPicker = document.querySelector<HTMLElement>(
      'button[aria-label="Start"]'
    )
    assert.ok(startPicker)
    await act(async () => startPicker.click())
    const selectedDay = document.querySelector<HTMLElement>(
      '[data-slot="calendar"] button[data-selected-single="true"]'
    )
    assert.ok(selectedDay)
    await act(async () => selectedDay.click())
    await waitForText('Select both start and end dates.')

    assert.equal(requestCount, 2)
    const alert = document.querySelector('[role="alert"]')
    assert.ok(alert)
    assert.equal(
      alert.textContent?.includes(
        'Data is still showing the last valid range:'
      ),
      true
    )
  })

  test('shows a neutral empty state when the authorized range has no rows', async () => {
    apiClient.get = async () => ({
      data: {
        success: true,
        data: {
          groups: ['group-a'],
          summary: { request_count: 0, token_used: 0, quota: 0 },
          items: [],
        },
      },
    })

    await renderUsage()
    await waitForText('No usage data in this time range.')

    assert.equal(
      document.body.textContent?.includes('No usage data in this time range.'),
      true
    )
  })

  test('shows the server reason when the usage query fails', async () => {
    apiClient.get = async () => ({
      data: { success: false, message: 'Managed scope is unavailable.' },
    })

    await renderUsage()
    await waitForText('Managed scope is unavailable.')

    assert.equal(
      document.body.textContent?.includes('Unable to load group usage'),
      true
    )
    assert.equal(document.body.textContent?.includes('Time range'), true)
  })
})

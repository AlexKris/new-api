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
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import {
  createMemoryHistory,
  createRootRoute,
  createRouter,
  RouterContextProvider,
} from '@tanstack/react-router'
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { createInstance } from 'i18next'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { TooltipProvider } from '@/components/ui/tooltip'
import { api } from '@/lib/api'
import { ROLE } from '@/lib/roles'
import { useAuthStore } from '@/stores/auth-store'

import { DataMaskingDashboard } from '../index'
import type { DataMaskingDashboardResponse } from '../types'

const i18n = createInstance()
await i18n.use(initReactI18next).init({
  lng: 'en',
  resources: { en: { translation: {} } },
})

const fixtureDashboard: DataMaskingDashboardResponse = {
  granularity: 'day',
  summary: {
    total_requests: 100,
    scanned_requests: 95,
    hit_requests: 3,
    replaced_requests: 3,
    verified_requests: 3,
    severe_requests: 2,
    novel_severe_requests: 1,
    incomplete_requests: 0,
    unverified_requests: 0,
    distinct_severe_values: 1,
    distinct_privacy_values: 2,
    distinct_total_values: 3,
    total_replaced_hits: 9,
    total_detected_hits: 0,
    total_skipped_code_hits: 2,
    dictionary_configured_count: 2,
    dictionary_hit_count: 1,
    items_truncated: false,
    backfill_in_progress: false,
  },
  trend: [
    {
      timestamp: 1796169600,
      total_requests: 100,
      scanned_requests: 95,
      hit_requests: 3,
      replaced_requests: 3,
      severe_requests: 2,
      novel_severe_requests: 1,
    },
  ],
  categories: [
    {
      category: 'secret_keyword',
      is_severe: true,
      distinct_values: 1,
      log_count: 2,
      replaced_hits: 5,
      detected_hits: 0,
      skipped_code_hits: 0,
    },
    {
      category: 'dictionary',
      is_severe: false,
      distinct_values: 1,
      configured_count: 2,
      log_count: 2,
      replaced_hits: 3,
      detected_hits: 0,
      skipped_code_hits: 2,
    },
    {
      category: 'phone',
      is_severe: false,
      distinct_values: 1,
      log_count: 1,
      replaced_hits: 1,
      detected_hits: 0,
      skipped_code_hits: 0,
    },
  ],
  items: [
    {
      category: 'secret_keyword',
      is_severe: true,
      value_key: 'vk-secret-1',
      preview: 'devuser@123',
      placeholder: '[SECRET_265db982]',
      log_count: 2,
      replaced_hits: 5,
      detected_hits: 0,
      skipped_code_hits: 0,
      token_count: 1,
      top_tokens: ['DemoUserA'],
      first_seen_at: 1796170000,
      last_seen_at: 1796173600,
    },
    {
      category: 'dictionary',
      is_severe: false,
      value_key: 'vk-dict-1',
      preview: '星辰科技',
      placeholder: '[ENTITY_19ab926f]',
      log_count: 2,
      replaced_hits: 3,
      detected_hits: 0,
      skipped_code_hits: 2,
      token_count: 1,
      top_tokens: ['DemoUserA'],
      first_seen_at: 1796170000,
      last_seen_at: 1796173600,
    },
    {
      category: 'phone',
      is_severe: false,
      value_key: 'vk-phone-1',
      preview: '13812345678',
      placeholder: '[PHONE_b3cc0e81]',
      log_count: 1,
      replaced_hits: 1,
      detected_hits: 0,
      skipped_code_hits: 0,
      token_count: 1,
      top_tokens: ['DemoUserB'],
      first_seen_at: 1796170000,
      last_seen_at: 1796173600,
    },
  ],
  dictionary_items: [
    {
      source: '星辰科技',
      value_key: 'vk-dict-1',
      placeholder: '[ENTITY_19ab926f]',
      configured: true,
      log_count: 2,
      replaced_hits: 3,
      detected_hits: 0,
      skipped_code_hits: 2,
      token_count: 1,
      top_tokens: ['DemoUserA'],
      last_seen_at: 1796173600,
    },
    {
      source: '未触发新词条',
      value_key: 'vk-dict-zero',
      placeholder: '[ENTITY_00000000]',
      configured: true,
      log_count: 0,
      replaced_hits: 0,
      detected_hits: 0,
      skipped_code_hits: 0,
      token_count: 0,
    },
  ],
  tokens: [
    {
      token_id: 101,
      token_name: 'default',
      user_id: 1,
      username: 'alice',
      hit_log_count: 2,
      distinct_severe_values: 1,
      distinct_privacy_values: 1,
      total_hits: 8,
      categories: ['dictionary', 'secret_keyword'],
      last_seen_at: 1796173600,
    },
    {
      token_id: 202,
      token_name: 'default',
      user_id: 2,
      username: 'bob',
      hit_log_count: 1,
      distinct_severe_values: 0,
      distinct_privacy_values: 1,
      total_hits: 1,
      categories: ['phone'],
      last_seen_at: 1796173600,
    },
  ],
}

const originalAuthState = useAuthStore.getState()

async function renderDashboard() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  const router = createRouter({
    history: createMemoryHistory({ initialEntries: ['/data-masking'] }),
    routeTree: createRootRoute(),
  })
  await router.load()

  const view = render(
    <I18nextProvider i18n={i18n}>
      <QueryClientProvider client={queryClient}>
        <TooltipProvider>
          <RouterContextProvider router={router}>
            <DataMaskingDashboard />
          </RouterContextProvider>
        </TooltipProvider>
      </QueryClientProvider>
    </I18nextProvider>
  )
  return { ...view, queryClient }
}

describe('DataMaskingDashboard interactions', () => {
  let capturedItemLogsParams: Array<Record<string, unknown>> = []

  beforeEach(() => {
    capturedItemLogsParams = []
    useAuthStore.setState({
      auth: {
        ...originalAuthState.auth,
        user: {
          id: 1,
          username: 'root',
          display_name: 'root',
          role: ROLE.SUPER_ADMIN,
          status: 1,
          email: '',
          quota: 0,
          used_quota: 0,
          request_count: 0,
          group: 'default',
          aff_code: '',
          aff_count: 0,
          aff_quota: 0,
          aff_history_quota: 0,
          inviter_id: 0,
        },
      },
    })

    vi.spyOn(api, 'get').mockImplementation(async (url, config) => {
      const params = config?.params as Record<string, unknown> | undefined
      if (url.startsWith('/api/data_masking/dashboard')) {
        return { data: { success: true, data: fixtureDashboard } } as never
      }
      if (url.startsWith('/api/data_masking/item_logs')) {
        if (params) {
          capturedItemLogsParams.push(params)
        }
        return {
          data: {
            success: true,
            data: {
              total: 2,
              page: 1,
              page_size: 20,
              items: [
                {
                  id: 901,
                  user_id: 1,
                  created_at: 1796173600,
                  type: 2,
                  content: '',
                  username: 'alice',
                  token_name: 'default',
                  model_name: 'gpt-6.1-sol',
                  request_id: 'req-901-abcdef123456',
                  matched_count: 5,
                  other: JSON.stringify({
                    admin_info: {
                      data_masking: {
                        mode: 'replace',
                        hits: { secret_keyword: 5 },
                        replaced: 5,
                        elapsed_ms: 12,
                        outbound_sha256: 'deadbeef12345678',
                        outbound_verified: true,
                        items: [
                          {
                            category: 'secret_keyword',
                            preview: 'devuser@123',
                            placeholder: '[SECRET_265db982]',
                            action: 'replaced',
                            count: 5,
                          },
                        ],
                      },
                    },
                  }),
                },
              ],
            },
          },
        } as never
      }
      throw new Error(`Unexpected URL: ${url}`)
    })
  })

  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
    useAuthStore.setState(originalAuthState, true)
  })

  it('displays matched values in plaintext directly without a mask toggle button, including inside DetailsDialog', async () => {
    const user = userEvent.setup()
    await renderDashboard()

    expect(await screen.findByText('devuser@123')).toBeInTheDocument()
    expect(screen.getByText('13812345678')).toBeInTheDocument()
    expect(screen.getByText('星辰科技')).toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Reveal raw sensitive values' })
    ).not.toBeInTheDocument()
    expect(
      screen.queryByRole('button', { name: 'Mask sensitive values' })
    ).not.toBeInTheDocument()

    // Unified non-tiered KPIs show Unique Matched Values and Total Replacements.
    expect(screen.getByText('Unique Matched Values')).toBeInTheDocument()
    expect(screen.getByText('Total Replacements')).toBeInTheDocument()

    const viewButtons = screen.getAllByRole('button', {
      name: 'View 2 logs',
    })
    await user.click(viewButtons[0])
    expect(await screen.findByText('gpt-6.1-sol')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Inspect' }))

    expect(await screen.findByText('Log Details')).toBeInTheDocument()
    expect(
      await screen.findByText('Zero plaintext verified')
    ).toBeInTheDocument()

    expect(screen.getAllByText('devuser@123').length).toBeGreaterThanOrEqual(2)
  })

  it('supports ArrowDown keyboard navigation in CategoryRail and sets aria-pressed on time presets', async () => {
    const user = userEvent.setup()
    await renderDashboard()

    await screen.findByText('devuser@123')
    const presetGroup = screen.getByRole('group', {
      name: 'Time range presets',
    })
    expect(
      within(presetGroup).getByRole('button', { name: '7 Days' })
    ).toHaveAttribute('aria-pressed', 'true')
    expect(
      within(presetGroup).getByRole('button', { name: '24h' })
    ).toHaveAttribute('aria-pressed', 'false')

    const listbox = screen.getByRole('listbox', {
      name: 'Matched Categories',
    })
    const allOption = within(listbox).getByRole('option', {
      name: /All Categories/i,
    })
    allOption.focus()
    await user.keyboard('{ArrowDown}')

    const secretOption = within(listbox).getByRole('option', {
      name: /Secret keyword/i,
    })
    expect(secretOption).toHaveAttribute('aria-selected', 'true')
    expect(document.activeElement).toBe(secretOption)
    expect(screen.queryByText('13812345678')).not.toBeInTheDocument()
  })

  it('passes token_id and username when drilling down on duplicate token names across users', async () => {
    const user = userEvent.setup()
    await renderDashboard()

    await screen.findByText('devuser@123')
    await user.click(screen.getByRole('tab', { name: /By API Key/i }))

    const aliceButton = await screen.findByRole('button', {
      name: 'View 2 logs',
    })
    await user.click(aliceButton)

    expect(capturedItemLogsParams.length).toBe(1)
    expect(capturedItemLogsParams[0]).toMatchObject({
      token_id: 101,
      token_name: 'default',
      username: 'alice',
    })
  })

  it('renders both triggered and 0-hit configured terms in Dictionary Watch', async () => {
    const user = userEvent.setup()
    await renderDashboard()

    await screen.findByText('devuser@123')
    await user.click(screen.getByRole('tab', { name: /Dictionary Watch/i }))

    expect(await screen.findByText('未触发新词条')).toBeInTheDocument()
    expect(screen.getByText('0 logs')).toBeInTheDocument()
    expect(screen.getByText('星辰科技')).toBeInTheDocument()
  })

  it('paginates value rows cleanly when more than 50 distinct values match', async () => {
    const manyItems = Array.from({ length: 55 }, (_, index) => ({
      category: 'email',
      is_severe: false,
      value_key: `vk-email-${index + 1}`,
      preview: `user${index + 1}@acme.ai`,
      placeholder: `[EMAIL_${String(index + 1).padStart(8, '0')}]`,
      log_count: 100 - index,
      replaced_hits: 1,
      detected_hits: 0,
      skipped_code_hits: 0,
      token_count: 1,
      top_tokens: ['DemoUserA'],
      first_seen_at: 1796170000,
      last_seen_at: 1796173600,
    }))
    vi.spyOn(api, 'get').mockImplementation(async (url: string) => {
      if (url.startsWith('/api/data_masking/dashboard')) {
        return {
          data: {
            success: true,
            data: { ...fixtureDashboard, items: manyItems },
          },
        } as never
      }
      throw new Error(`Unexpected URL: ${url}`)
    })

    const user = userEvent.setup()
    await renderDashboard()

    expect(await screen.findByText('1–50 / 55')).toBeInTheDocument()
    expect(screen.getByText('[EMAIL_00000001]')).toBeInTheDocument()
    expect(screen.queryByText('[EMAIL_00000055]')).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Next page' }))

    expect(await screen.findByText('51–55 / 55')).toBeInTheDocument()
    expect(screen.getByText('[EMAIL_00000055]')).toBeInTheDocument()
    expect(screen.queryByText('[EMAIL_00000001]')).not.toBeInTheDocument()
  })

  it('aligns day presets to calendar start-of-day, avoids duplicate KPI units, and constrains value/category pills', async () => {
    let capturedDashboardParams: Record<string, unknown> | undefined
    vi.spyOn(api, 'get').mockImplementation(async (url, config) => {
      if (url.startsWith('/api/data_masking/dashboard')) {
        capturedDashboardParams = config?.params as
          | Record<string, unknown>
          | undefined
        return { data: { success: true, data: fixtureDashboard } } as never
      }
      throw new Error(`Unexpected URL: ${url}`)
    })

    const user = userEvent.setup()
    await renderDashboard()

    const previewCode = await screen.findByText('devuser@123')
    expect(previewCode.tagName).toBe('CODE')
    expect(previewCode.className).toContain('truncate')
    expect(previewCode.className).toContain('max-w-')

    // Card 2 must not repeat "distinct values" next to "Unique Matched Values"
    expect(screen.queryByText('distinct values')).not.toBeInTheDocument()
    // Card 1 clarifies rate denominator against scanned requests
    expect(screen.getByText(/of scanned/i)).toBeInTheDocument()

    // 7d preset starts at local midnight (startOf('day')), not arbitrary current second
    const startTs = Number(capturedDashboardParams?.start_timestamp ?? 0)
    const startDate = new Date(startTs * 1000)
    expect(startDate.getHours()).toBe(0)
    expect(startDate.getMinutes()).toBe(0)
    expect(startDate.getSeconds()).toBe(0)

    // TokensTable renders category pills using Badge (data-slot="badge")
    await user.click(screen.getByRole('tab', { name: /By API Key/i }))
    const dictPills = await screen.findAllByText('Dictionary words')
    expect(
      dictPills.some((el) => el.closest('[data-slot="badge"]') !== null)
    ).toBe(true)
  })
})

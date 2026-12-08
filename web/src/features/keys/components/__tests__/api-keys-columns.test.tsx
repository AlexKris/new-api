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
import type { CellContext } from '@tanstack/react-table'
import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { describe, test } from 'vitest'

import type { ApiKey } from '../../types'
import { useApiKeysColumns } from '../api-keys-columns'

const i18n = createInstance()
await i18n.use(initReactI18next).init({
  lng: 'en',
  resources: {
    en: {
      translation: {
        Name: 'Name',
        'Just now': 'Just now',
        'Data masking is enabled for this API key':
          'Data masking is enabled for this API key',
        'Data masking is explicitly exempt for this API key':
          'Data masking is explicitly exempt for this API key',
      },
    },
  },
})

const exemptApiKey: ApiKey = {
  id: 2,
  name: 'DemoUser',
  key: 'masked',
  status: 1,
  remain_quota: 1,
  used_quota: 0,
  unlimited_quota: false,
  expired_time: -1,
  created_time: 1,
  accessed_time: 1,
  group: 'team-backend',
  auto_groups: null,
  cross_group_retry: false,
  model_limits_enabled: false,
  model_limits: '',
  allow_ips: '',
  disable_payload_retention: true,
  allow_user_quota_query: false,
}

function NameCellHarness(props: { apiKey?: ApiKey }) {
  const target = props.apiKey ?? exemptApiKey
  const columns = useApiKeysColumns(Date.now())
  const nameColumn = columns.find(
    (column) => 'accessorKey' in column && column.accessorKey === 'name'
  )
  if (!nameColumn || typeof nameColumn.cell !== 'function') {
    throw new Error('API key name column is unavailable')
  }

  return nameColumn.cell({
    row: {
      original: target,
      getValue: () => target.name,
    },
  } as unknown as CellContext<ApiKey, unknown>)
}

describe('API key name column', () => {
  test('does not expose the payload-retention exemption in the key list', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    queryClient.setQueryData(
      ['user-groups'],
      { success: true, data: {} },
      { updatedAt: Date.now() + 60_000 }
    )
    const container = document.createElement('div')
    document.body.append(container)
    const root = createRoot(container)

    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <QueryClientProvider client={queryClient}>
            <NameCellHarness />
          </QueryClientProvider>
        </I18nextProvider>
      )
    )

    assert.equal(container.textContent, exemptApiKey.name)
    assert.equal(container.querySelector('[data-slot="status-badge"]'), null)
    assert.equal(
      container.querySelector(
        '[aria-label="Data masking is enabled for this API key"]'
      ),
      null
    )

    await act(async () => root.unmount())
    queryClient.clear()
    container.remove()
  })

  test('renders a shield indicator when data_masking_enabled is true', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    queryClient.setQueryData(
      ['user-groups'],
      { success: true, data: {} },
      { updatedAt: Date.now() + 60_000 }
    )
    const container = document.createElement('div')
    document.body.append(container)
    const root = createRoot(container)

    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <QueryClientProvider client={queryClient}>
            <NameCellHarness
              apiKey={{ ...exemptApiKey, data_masking_enabled: true }}
            />
          </QueryClientProvider>
        </I18nextProvider>
      )
    )

    assert.equal(container.textContent, exemptApiKey.name)
    assert.notEqual(
      container.querySelector(
        '[aria-label="Data masking is enabled for this API key"]'
      ),
      null
    )

    await act(async () => root.unmount())
    queryClient.clear()
    container.remove()
  })

  test('renders an exempt indicator when data_masking_mode is exempt', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    })
    queryClient.setQueryData(
      ['user-groups'],
      { success: true, data: {} },
      { updatedAt: Date.now() + 60_000 }
    )
    const container = document.createElement('div')
    document.body.appendChild(container)
    const root = createRoot(container)

    await act(async () =>
      root.render(
        <I18nextProvider i18n={i18n}>
          <QueryClientProvider client={queryClient}>
            <NameCellHarness
              apiKey={{
                ...exemptApiKey,
                data_masking_mode: 'exempt',
                data_masking_enabled: false,
              }}
            />
          </QueryClientProvider>
        </I18nextProvider>
      )
    )

    assert.equal(container.textContent, exemptApiKey.name)
    assert.notEqual(
      container.querySelector(
        '[aria-label="Data masking is explicitly exempt for this API key"]'
      ),
      null
    )
    assert.equal(
      container.querySelector(
        '[aria-label="Data masking is enabled for this API key"]'
      ),
      null
    )

    await act(async () => root.unmount())
    queryClient.clear()
    container.remove()
  })
})

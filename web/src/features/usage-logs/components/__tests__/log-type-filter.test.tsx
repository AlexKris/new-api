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
  createRoute,
  createRouter,
  RouterProvider,
} from '@tanstack/react-router'
import { getCoreRowModel, useReactTable } from '@tanstack/react-table'
import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import { ROLE } from '@/lib/roles'
import { usageLogsSearchSchema } from '@/routes/_authenticated/usage-logs/$section'
import { useAuthStore } from '@/stores/auth-store'

import { buildApiParams } from '../../lib/utils'
import { CommonLogsFilterBar } from '../common-logs-filter-bar'
import { UsageLogsProvider } from '../usage-logs-provider'
import { UsageLogsTable } from '../usage-logs-table'

function FilterFixture() {
  const table = useReactTable({
    data: [],
    columns: [],
    getCoreRowModel: getCoreRowModel(),
  })
  return (
    <UsageLogsProvider>
      <CommonLogsFilterBar table={table} />
    </UsageLogsProvider>
  )
}

async function renderFilter() {
  vi.spyOn(api, 'get').mockImplementation(async (url) => {
    let data: unknown = { quota: 0, rpm: 0, tpm: 0 }
    if (url === '/api/group/') {
      data = []
    } else if (url === '/api/user/self/groups') {
      data = {}
    }
    return { data: { success: true, data } }
  })
  const root = createRootRoute()
  const auth = createRoute({ getParentRoute: () => root, id: '_authenticated' })
  const logs = createRoute({
    getParentRoute: () => auth,
    path: '/usage-logs/$section',
    component: FilterFixture,
    validateSearch: (search: Record<string, unknown>) =>
      usageLogsSearchSchema.parse(search),
  })
  const router = createRouter({
    routeTree: root.addChildren([auth.addChildren([logs])]),
    history: createMemoryHistory({ initialEntries: ['/usage-logs/common'] }),
  })
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  await screen.findByRole('combobox', { name: 'Type' })
  return router
}

const initialUser = useAuthStore.getState().auth.user

afterEach(() => {
  cleanup()
  useAuthStore.getState().auth.setUser(initialUser)
  vi.restoreAllMocks()
})

it('marks only retired log types as deprecated while keeping historical filters selectable', async () => {
  const router = await renderFilter()
  expect(
    screen.queryByRole('combobox', { name: 'Data masking' })
  ).not.toBeInTheDocument()
  await userEvent.click(screen.getByRole('combobox', { name: 'Type' }))
  for (const label of ['Manage', 'Login']) {
    expect(
      within(
        screen.getByRole('option', { name: new RegExp(`^${label}`) })
      ).getByText('Deprecated')
    ).toBeVisible()
  }
  for (const label of [
    'All Types',
    'Top-up',
    'Consume',
    'System',
    'Error',
    'Refund',
  ]) {
    expect(
      within(screen.getByRole('option', { name: label })).queryByText(
        'Deprecated'
      )
    ).not.toBeInTheDocument()
  }
  await userEvent.click(screen.getByRole('option', { name: /^Manage/ }))
  expect(screen.getByRole('combobox', { name: 'Type' })).toHaveTextContent(
    'Deprecated'
  )
  await userEvent.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() =>
    expect(router.state.location.search).toMatchObject({ type: ['3'], page: 1 })
  )
  await userEvent.click(screen.getByRole('combobox', { name: 'Type' }))
  await userEvent.click(screen.getByRole('option', { name: /^Login/ }))
  await userEvent.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() =>
    expect(router.state.location.search).toMatchObject({ type: ['7'], page: 1 })
  )
})

it('exposes the data masking filter only in admin view and propagates data_masking to admin API params', async () => {
  useAuthStore.getState().auth.setUser({
    id: 1,
    username: 'admin',
    display_name: 'Admin',
    role: ROLE.ADMIN,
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
  })
  const router = await renderFilter()
  const maskingSelect = screen.getByRole('combobox', { name: 'Data masking' })
  expect(maskingSelect).toHaveTextContent('All data masking')

  await userEvent.click(maskingSelect)
  for (const label of [
    'All data masking',
    'Sensitive data hit',
    'Sensitive data replaced',
    'Incomplete coverage',
    'Scanned (no match)',
  ]) {
    expect(screen.getByRole('option', { name: label })).toBeVisible()
  }
  expect(
    screen.queryByRole('option', { name: 'Severe new leak' })
  ).not.toBeInTheDocument()
  await userEvent.click(
    screen.getByRole('option', { name: 'Sensitive data replaced' })
  )
  await userEvent.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() =>
    expect(router.state.location.search).toMatchObject({
      dataMasking: 'replaced',
      page: 1,
    })
  )
  expect(
    buildApiParams({
      page: 1,
      pageSize: 20,
      searchParams: router.state.location.search,
      isAdmin: true,
    }).data_masking
  ).toBe('replaced')

  await userEvent.click(maskingSelect)
  await userEvent.click(
    screen.getByRole('option', { name: 'Incomplete coverage' })
  )
  await userEvent.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() =>
    expect(router.state.location.search).toMatchObject({
      dataMasking: 'incomplete',
      page: 1,
    })
  )
  expect(
    buildApiParams({
      page: 1,
      pageSize: 20,
      searchParams: router.state.location.search,
      isAdmin: true,
    }).data_masking
  ).toBe('incomplete')

  await userEvent.click(maskingSelect)
  await userEvent.click(
    screen.getByRole('option', { name: 'Sensitive data hit' })
  )
  await userEvent.click(screen.getByRole('button', { name: 'Search' }))
  await waitFor(() =>
    expect(router.state.location.search).toMatchObject({
      dataMasking: 'hit',
      page: 1,
    })
  )

  expect(
    buildApiParams({
      page: 1,
      pageSize: 20,
      searchParams: router.state.location.search,
      isAdmin: true,
    }).data_masking
  ).toBe('hit')
  expect(
    buildApiParams({
      page: 1,
      pageSize: 20,
      searchParams: router.state.location.search,
      isAdmin: false,
    }).data_masking
  ).toBeUndefined()

  await userEvent.click(screen.getByRole('button', { name: 'Reset' }))
  await waitFor(() =>
    expect(router.state.location.search.dataMasking).toBeUndefined()
  )
})

it('issues exactly one log list and one stats request per Search click without stale columnFilter refetches', async () => {
  useAuthStore.getState().auth.setUser({
    id: 1,
    username: 'admin',
    display_name: 'Admin',
    role: ROLE.ADMIN,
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
  })
  const logCalls: URLSearchParams[] = []
  let statCalls = 0
  vi.spyOn(api, 'get').mockImplementation(async (url) => {
    if (url.startsWith('/api/log?') || url.startsWith('/api/log/?')) {
      logCalls.push(new URL(url, 'http://localhost').searchParams)
      return {
        data: {
          success: true,
          data: { items: [], total: 0, page: 1, page_size: 100 },
        },
      }
    }
    if (url.startsWith('/api/log/stat')) {
      statCalls++
      return { data: { success: true, data: { quota: 0, rpm: 0, tpm: 0 } } }
    }
    if (url === '/api/group/') {
      return { data: { success: true, data: ['default', 'team-alpha'] } }
    }
    return { data: { success: true, data: [] } }
  })

  function TablePageFixture() {
    return (
      <UsageLogsProvider>
        <UsageLogsTable logCategory='common' />
      </UsageLogsProvider>
    )
  }

  const root = createRootRoute()
  const auth = createRoute({ getParentRoute: () => root, id: '_authenticated' })
  const logs = createRoute({
    getParentRoute: () => auth,
    path: '/usage-logs/$section',
    component: TablePageFixture,
    validateSearch: (search: Record<string, unknown>) =>
      usageLogsSearchSchema.parse(search),
  })
  const router = createRouter({
    routeTree: root.addChildren([auth.addChildren([logs])]),
    history: createMemoryHistory({ initialEntries: ['/usage-logs/common'] }),
  })
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  await waitFor(() => expect(logCalls.length).toBe(1))
  await waitFor(() => expect(statCalls).toBe(1))

  logCalls.length = 0
  statCalls = 0

  const groupInput = screen.getByRole('combobox', { name: 'Group' })
  await userEvent.click(groupInput)
  await userEvent.click(await screen.findByRole('option', { name: 'team-alpha' }))
  await userEvent.click(screen.getByRole('button', { name: 'Search' }))

  await waitFor(() => expect(logCalls.length).toBe(1))
  await waitFor(() => expect(statCalls).toBe(1))
  expect(logCalls[0].get('group')).toBe('team-alpha')
  expect(logCalls[0].get('p')).toBe('1')

  // Clearing the group via the one-click Clear button and clicking Search does not leak stale columnFilters.
  logCalls.length = 0
  statCalls = 0
  await userEvent.click(screen.getByRole('button', { name: 'Clear' }))
  expect(groupInput).toHaveValue('')
  await userEvent.click(screen.getByRole('button', { name: 'Search' }))

  await waitFor(() => expect(logCalls.length).toBe(1))
  await waitFor(() => expect(statCalls).toBe(1))
  expect(logCalls[0].get('group')).toBeNull()
})

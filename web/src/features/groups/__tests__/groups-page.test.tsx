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
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { GroupDeleteDialog } from '../components/group-delete-dialog'
import { GroupsTable } from '../components/groups-table'
import { SERVICE_GROUP_STATUS, type ServiceGroupItem } from '../types'

vi.mock('@tanstack/react-router', () => ({
  Link: (props: {
    children: ReactNode
    to: string
    search?: Record<string, unknown>
    className?: string
  }) => (
    <a
      href={`${props.to}?${JSON.stringify(props.search ?? {})}`}
      className={props.className}
    >
      {props.children}
    </a>
  ),
  useSearch: () => ({}),
  useNavigate: () => vi.fn(),
}))

function createWrapper() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  })
  return function Wrapper(props: { children: ReactNode }) {
    return (
      <QueryClientProvider client={queryClient}>
        {props.children}
      </QueryClientProvider>
    )
  }
}

const sampleGroups: ServiceGroupItem[] = [
  {
    id: 1,
    name: 'default',
    description: 'Default group',
    status: SERVICE_GROUP_STATUS.ENABLED,
    ratio: 1,
    has_topup_ratio: false,
    topup_ratio: 1,
    user_selectable: false,
    auto_order: 1,
    rate_limit_total: 0,
    rate_limit_success: 0,
    enabled_token_count: 0,
    direct_token_count: 1,
    auto_token_count: 0,
    token_count: 1,
    enabled_channel_count: 0,
    channel_count: 1,
    enabled_user_count: 1,
    user_count: 2,
    manager_count: 0,
    subscription_plan_count: 0,
    created_at: 1700000000,
    updated_at: 1700000000,
  },
  {
    id: 2,
    name: 'team-acme',
    description: 'R&D Department',
    status: SERVICE_GROUP_STATUS.ENABLED,
    ratio: 1.2,
    has_topup_ratio: true,
    topup_ratio: 0.95,
    user_selectable: true,
    auto_order: 2,
    rate_limit_total: 200,
    rate_limit_success: 100,
    aliases: ['team-alpha'],
    enabled_token_count: 20,
    direct_token_count: 22,
    auto_token_count: 0,
    token_count: 22,
    enabled_channel_count: 3,
    channel_count: 30,
    enabled_user_count: 1,
    user_count: 1,
    manager_count: 1,
    subscription_plan_count: 0,
    created_at: 1700000000,
    updated_at: 1700000000,
  },
  {
    id: 3,
    name: 'other',
    description: '',
    status: SERVICE_GROUP_STATUS.DISABLED,
    ratio: 1,
    has_topup_ratio: false,
    topup_ratio: 1,
    user_selectable: false,
    auto_order: 0,
    rate_limit_total: 0,
    rate_limit_success: 0,
    enabled_token_count: 0,
    direct_token_count: 0,
    auto_token_count: 0,
    token_count: 0,
    enabled_channel_count: 29,
    channel_count: 29,
    enabled_user_count: 0,
    user_count: 0,
    manager_count: 0,
    subscription_plan_count: 0,
    created_at: 1700000000,
    updated_at: 1700000000,
  },
]

describe('GroupsTable and GroupDeleteDialog', () => {
  afterEach(() => {
    cleanup()
  })

  it('shows enabled/total counts, aligns status search links, and filters by historical aliases', async () => {
    const onEdit = vi.fn()
    const onDelete = vi.fn()
    const { container } = render(
      <GroupsTable items={sampleGroups} onEdit={onEdit} onDelete={onDelete} />,
      { wrapper: createWrapper() }
    )

    // team-acme has 3 enabled / 30 total channels -> links with status: ['enabled']
    const links = [...container.querySelectorAll('a')]
    const acmeChannelLink = links.find(
      (a) =>
        a.getAttribute('href')?.startsWith('/channels?') &&
        a.getAttribute('href')?.includes('"team-acme"')
    )
    expect(acmeChannelLink).toBeDefined()
    expect(acmeChannelLink?.textContent).toContain('3')
    expect(acmeChannelLink?.textContent).toContain('/30')
    expect(acmeChannelLink?.getAttribute('href')).toContain('"enabled"')

    // default has 0 enabled / 1 total channel -> links with status: ['disabled'] so user sees the disabled channel
    const defaultChannelLink = links.find(
      (a) =>
        a.getAttribute('href')?.startsWith('/channels?') &&
        a.getAttribute('href')?.includes('"default"')
    )
    expect(defaultChannelLink).toBeDefined()
    expect(defaultChannelLink?.textContent).toContain('0')
    expect(defaultChannelLink?.textContent).toContain('/1')
    expect(defaultChannelLink?.getAttribute('href')).toContain('"disabled"')

    // default has 0 enabled / 1 total API key -> links with all statuses ['1','2','3','4']
    const defaultKeyLink = links.find(
      (a) =>
        a.getAttribute('href')?.startsWith('/keys?') &&
        a.getAttribute('href')?.includes('"default"')
    )
    expect(defaultKeyLink?.getAttribute('href')).toContain('"2"')

    const searchInput = screen.getByRole('textbox', {
      name: /search group identifier/i,
    })
    fireEvent.change(searchInput, { target: { value: 'team-alpha' } })

    await waitFor(() => {
      expect(screen.getByText('team-acme')).toBeDefined()
      expect(screen.queryByText('other')).toBeNull()
    })
  })

  it('disables destructive confirm button until a migration target is selected when group has references', () => {
    render(
      <GroupDeleteDialog
        open
        onOpenChange={() => undefined}
        target={sampleGroups[1]}
        allGroups={sampleGroups}
      />,
      { wrapper: createWrapper() }
    )

    const confirmButton = screen.getByRole('button', {
      name: /migrate & delete/i,
    })
    expect(confirmButton.hasAttribute('disabled')).toBe(true)
  })
})

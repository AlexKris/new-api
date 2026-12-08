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
import {
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
  type ColumnFiltersState,
} from '@tanstack/react-table'
import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useMemo, useState } from 'react'
import { afterEach, describe, expect, it } from 'vitest'

import { DataTableToolbar } from '../toolbar'

type RowItem = {
  id: number
  name: string
  group: string
}

const rows: RowItem[] = [
  { id: 1, name: 'key-a', group: 'default' },
  { id: 2, name: 'key-b', group: 'premium' },
]

const columns: ColumnDef<RowItem>[] = [
  { accessorKey: 'name', header: 'Name' },
  { accessorKey: 'group', header: 'Group' },
]

function ToolbarFacetedFixture() {
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([])
  const filters = useMemo(
    () => [
      {
        columnId: 'group',
        title: 'Group',
        singleSelect: true,
        options: [
          { label: 'default', value: 'default' },
          { label: 'premium', value: 'premium' },
        ],
      },
    ],
    []
  )
  const table = useReactTable({
    data: rows,
    columns,
    state: { columnFilters },
    onColumnFiltersChange: setColumnFilters,
    getCoreRowModel: getCoreRowModel(),
    manualFiltering: true,
  })

  return (
    <div>
      <DataTableToolbar table={table} filters={filters} hideViewOptions />
      <output data-testid='active-filters'>
        {JSON.stringify(columnFilters)}
      </output>
    </div>
  )
}

afterEach(() => {
  cleanup()
})

describe('DataTableToolbar memoized faceted filter', () => {
  it('immediately reflects singleSelect checkmark, trigger badge, and toggle-off when column reference is stable', async () => {
    const user = userEvent.setup()
    render(<ToolbarFacetedFixture />)

    const trigger = screen.getByRole('button', { name: /Group/i })
    await user.click(trigger)

    const premiumOption = await screen.findByRole('option', { name: 'premium' })
    await user.click(premiumOption)

    expect(screen.getByTestId('active-filters')).toHaveTextContent(
      JSON.stringify([{ id: 'group', value: ['premium'] }])
    )
    // Trigger button renders selected badge and Clear filters item appears in popover.
    expect(within(trigger).getByText('premium')).toBeInTheDocument()
    expect(
      await screen.findByRole('option', { name: 'Clear filters' })
    ).toBeVisible()

    // Clicking the already-selected singleSelect option toggles it off.
    await user.click(screen.getByRole('option', { name: 'premium' }))
    expect(screen.getByTestId('active-filters')).toHaveTextContent('[]')
    expect(within(trigger).queryByText('premium')).not.toBeInTheDocument()
  })
})

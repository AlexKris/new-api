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

import { getCoreRowModel, useReactTable } from '@tanstack/react-table'
import { createInstance } from 'i18next'
import { act } from 'react'
import { createRoot } from 'react-dom/client'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { test } from 'vitest'

import { TooltipProvider } from '@/components/ui/tooltip'

import { DataTableBulkActions } from '../bulk-actions'

const i18n = createInstance()
await i18n.use(initReactI18next).init({ lng: 'en', resources: {} })

function Harness() {
  const table = useReactTable({
    data: [{ id: 'selected-row' }],
    columns: [{ accessorKey: 'id' }],
    getCoreRowModel: getCoreRowModel(),
    initialState: { rowSelection: { '0': true } },
  })
  return (
    <I18nextProvider i18n={i18n}>
      <TooltipProvider>
        <DataTableBulkActions table={table} entityName='row'>
          <button type='button' aria-label='First action'>
            First
          </button>
          <button type='button' aria-label='Last action'>
            Last
          </button>
        </DataTableBulkActions>
      </TooltipProvider>
    </I18nextProvider>
  )
}

test('End, Home and arrow keys navigate the actual toolbar button list', async () => {
  const host = document.createElement('div')
  document.body.append(host)
  const root = createRoot(host)
  try {
    await act(async () => root.render(<Harness />))
    const first = host.querySelector<HTMLButtonElement>(
      '[aria-label="First action"]'
    )
    const last = host.querySelector<HTMLButtonElement>(
      '[aria-label="Last action"]'
    )
    const clear = host.querySelector<HTMLButtonElement>(
      '[aria-label="Clear selection"]'
    )
    assert.ok(first)
    assert.ok(last)
    assert.ok(clear)
    await act(async () => first.focus())
    for (const [key, expected] of [
      ['End', last],
      ['Home', clear],
      ['ArrowLeft', last],
      ['ArrowRight', clear],
    ] as const) {
      await act(async () => {
        document.activeElement?.dispatchEvent(
          new KeyboardEvent('keydown', {
            key,
            bubbles: true,
          })
        )
      })
      assert.equal(document.activeElement, expected, key)
    }
  } finally {
    await act(async () => root.unmount())
    host.remove()
  }
})

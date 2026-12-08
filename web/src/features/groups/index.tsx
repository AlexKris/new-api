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
import { useQuery } from '@tanstack/react-query'
import { ArrowUpDown, Plus } from 'lucide-react'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'

import { ErrorState } from '@/components/error-state'
import { SectionPageLayout } from '@/components/layout'
import { Button } from '@/components/ui/button'

import { getManageGroups, MANAGE_GROUPS_QUERY_KEY } from './api'
import { AutoGroupDrawer } from './components/auto-group-drawer'
import { GroupDeleteDialog } from './components/group-delete-dialog'
import { GroupMutateDrawer } from './components/group-mutate-drawer'
import { GroupsTable } from './components/groups-table'
import type { ServiceGroupItem } from './types'

export function Groups() {
  const { t } = useTranslation()
  const [mutateOpen, setMutateOpen] = useState(false)
  const [editingRow, setEditingRow] = useState<ServiceGroupItem | undefined>(
    undefined
  )
  const [deletingRow, setDeletingRow] = useState<ServiceGroupItem | null>(null)
  const [autoDrawerOpen, setAutoDrawerOpen] = useState(false)

  const overviewQuery = useQuery({
    queryKey: MANAGE_GROUPS_QUERY_KEY,
    queryFn: getManageGroups,
  })

  const handleCreate = () => {
    setEditingRow(undefined)
    setMutateOpen(true)
  }

  const handleEdit = (item: ServiceGroupItem) => {
    setEditingRow(item)
    setMutateOpen(true)
  }

  return (
    <>
      <SectionPageLayout fixedContent>
        <SectionPageLayout.Title>{t('Groups')}</SectionPageLayout.Title>
        <SectionPageLayout.Actions>
          <div className='flex items-center gap-2'>
            <Button
              type='button'
              variant='outline'
              size='sm'
              disabled={!overviewQuery.data}
              onClick={() => setAutoDrawerOpen(true)}
            >
              <ArrowUpDown className='size-4' aria-hidden='true' />
              {t('Auto group settings')}
            </Button>
            <Button type='button' size='sm' onClick={handleCreate}>
              <Plus className='size-4' aria-hidden='true' />
              {t('Create group')}
            </Button>
          </div>
        </SectionPageLayout.Actions>
        <SectionPageLayout.Content>
          {overviewQuery.isError ? (
            <ErrorState
              description={overviewQuery.error.message}
              onRetry={() => void overviewQuery.refetch()}
            />
          ) : (
            <GroupsTable
              items={overviewQuery.data?.items ?? []}
              isLoading={overviewQuery.isPending}
              isFetching={overviewQuery.isFetching}
              onEdit={handleEdit}
              onDelete={(item) => setDeletingRow(item)}
            />
          )}
        </SectionPageLayout.Content>
      </SectionPageLayout>

      <GroupMutateDrawer
        open={mutateOpen}
        onOpenChange={setMutateOpen}
        currentRow={editingRow}
      />

      <GroupDeleteDialog
        open={deletingRow !== null}
        onOpenChange={(open) => {
          if (!open) setDeletingRow(null)
        }}
        target={deletingRow}
        allGroups={overviewQuery.data?.items ?? []}
      />

      {overviewQuery.data && (
        <AutoGroupDrawer
          open={autoDrawerOpen}
          onOpenChange={setAutoDrawerOpen}
          overview={overviewQuery.data}
        />
      )}
    </>
  )
}

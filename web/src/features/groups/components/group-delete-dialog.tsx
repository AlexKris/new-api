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
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { ConfirmDialog } from '@/components/confirm-dialog'
import { Combobox } from '@/components/ui/combobox'
import { Label } from '@/components/ui/label'
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { handleServerError } from '@/lib/handle-server-error'

import { deleteManageGroup, invalidateAllGroupQueries } from '../api'
import { getTotalGroupReferences, type ServiceGroupItem } from '../types'

type GroupDeleteDialogProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  target: ServiceGroupItem | null
  allGroups: ServiceGroupItem[]
}

export function GroupDeleteDialog(props: GroupDeleteDialogProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const queryClient = useQueryClient()
  const [migrateToId, setMigrateToId] = useState<string>('')

  useEffect(() => {
    if (!props.open) {
      setMigrateToId('')
    }
  }, [props.open, props.target])

  const totalRefs = props.target ? getTotalGroupReferences(props.target) : 0
  const needsMigration = totalRefs > 0

  const migrationOptions = useMemo(() => {
    if (!props.target) return []
    return props.allGroups
      .filter((item) => item.id !== props.target?.id)
      .map((item) => ({
        value: String(item.id),
        label: item.description
          ? `${item.name} (${item.description})`
          : item.name,
      }))
  }, [props.allGroups, props.target])

  const mutation = useMutation({
    mutationFn: async () => {
      if (!props.target) return
      const targetId = migrateToId ? Number(migrateToId) : undefined
      await deleteManageGroup(props.target.id, targetId)
    },
    onSuccess: async () => {
      await invalidateAllGroupQueries(queryClient)
      toast.success(t('Group deleted successfully'))
      props.onOpenChange(false)
    },
    onError: (error) => {
      handleServerError(error)
    },
  })

  if (!props.target) return null

  return (
    <ConfirmDialog
      open={props.open}
      onOpenChange={props.onOpenChange}
      destructive
      isLoading={mutation.isPending}
      disabled={needsMigration && !migrateToId}
      title={t('Delete group "{{name}}"?', { name: props.target.name })}
      desc={
        needsMigration
          ? t(
              'This group is still referenced by active resources. Select a target group below to migrate all references atomically before deleting.'
            )
          : t(
              'This group has no linked keys, channels, users, or managers and can be safely removed.'
            )
      }
      confirmText={
        needsMigration ? t('Migrate & Delete') : t('Delete')
      }
      handleConfirm={() => mutation.mutate()}
    >
      {needsMigration && (
        <div className='space-y-3 py-2 text-sm'>
          <div className='bg-muted/50 grid grid-cols-2 gap-2 rounded-lg border p-3 text-xs'>
            <div>
              <span className='text-muted-foreground'>{t('API Keys')}: </span>
              <span className='font-medium'>
                {formatNumber(props.target.token_count, locale)}
              </span>
            </div>
            <div>
              <span className='text-muted-foreground'>{t('Channels')}: </span>
              <span className='font-medium'>
                {formatNumber(props.target.channel_count, locale)}
              </span>
            </div>
            <div>
              <span className='text-muted-foreground'>{t('Users')}: </span>
              <span className='font-medium'>
                {formatNumber(props.target.user_count, locale)}
              </span>
            </div>
            <div>
              <span className='text-muted-foreground'>
                {t('Group managers')}:{' '}
              </span>
              <span className='font-medium'>
                {formatNumber(props.target.manager_count, locale)}
              </span>
            </div>
          </div>

          <div className='space-y-1.5'>
            <Label htmlFor='group-migrate-target'>
              {t('Migrate all references to')}
            </Label>
            <Combobox
              id='group-migrate-target'
              options={migrationOptions}
              value={migrateToId || null}
              onValueChange={(val) => setMigrateToId(val ?? '')}
              placeholder={t('Select target group')}
              searchPlaceholder={t('Search groups...')}
              className='w-full'
            />
          </div>
        </div>
      )}
    </ConfirmDialog>
  )
}

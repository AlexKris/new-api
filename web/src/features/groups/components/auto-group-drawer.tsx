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
import { Plus } from 'lucide-react'
import { Reorder } from 'motion/react'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { AutoGroupOrderItem } from '@/components/auto-group-order-item'
import {
  sideDrawerContentClassName,
  sideDrawerFooterClassName,
  sideDrawerFormClassName,
  sideDrawerHeaderClassName,
} from '@/components/drawer-layout'
import { Button } from '@/components/ui/button'
import { Combobox } from '@/components/ui/combobox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import { Switch } from '@/components/ui/switch'
import { handleServerError } from '@/lib/handle-server-error'

import { invalidateAllGroupQueries, updateManageAutoGroups } from '../api'
import {
  SERVICE_GROUP_STATUS,
  type ServiceGroupItem,
  type ServiceGroupOverview,
} from '../types'

type AutoGroupDrawerProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  overview: ServiceGroupOverview
}

export function AutoGroupDrawer(props: AutoGroupDrawerProps) {
  const { t } = useTranslation()
  const queryClient = useQueryClient()

  const [orderedNames, setOrderedNames] = useState<string[]>([])
  const [autoSelectable, setAutoSelectable] = useState(false)
  const [autoDescription, setAutoDescription] = useState('')
  const [defaultUseAuto, setDefaultUseAuto] = useState(false)
  const [maxTokenAutoGroups, setMaxTokenAutoGroups] = useState('5')
  const [groupToAdd, setGroupToAdd] = useState<string>('')

  const groupByName = useMemo(() => {
    const map = new Map<string, ServiceGroupItem>()
    for (const item of props.overview.items) {
      map.set(item.name, item)
    }
    return map
  }, [props.overview.items])

  useEffect(() => {
    if (!props.open) return
    const sorted = props.overview.items
      .filter(
        (item) =>
          item.auto_order > 0 && item.status !== SERVICE_GROUP_STATUS.DISABLED
      )
      .sort((a, b) => a.auto_order - b.auto_order || a.id - b.id)
      .map((item) => item.name)
    setOrderedNames(sorted)
    setAutoSelectable(props.overview.auto_selectable)
    setAutoDescription(props.overview.auto_description)
    setDefaultUseAuto(props.overview.default_use_auto_group)
    setMaxTokenAutoGroups(String(props.overview.max_token_auto_groups || 5))
    setGroupToAdd('')
  }, [props.open, props.overview])

  const candidateOptions = useMemo(() => {
    const selectedSet = new Set(orderedNames)
    return props.overview.items
      .filter(
        (item) =>
          item.status !== SERVICE_GROUP_STATUS.DISABLED &&
          !selectedSet.has(item.name)
      )
      .map((item) => ({
        value: item.name,
        label: item.description
          ? `${item.name} (${item.description})`
          : item.name,
      }))
  }, [props.overview.items, orderedNames])

  const handleMove = (index: number, direction: 'up' | 'down') => {
    setOrderedNames((prev) => {
      const targetIndex = direction === 'up' ? index - 1 : index + 1
      if (targetIndex < 0 || targetIndex >= prev.length) return prev
      const next = [...prev]
      const current = next[index]
      next[index] = next[targetIndex]
      next[targetIndex] = current
      return next
    })
  }

  const handleRemove = (name: string) => {
    setOrderedNames((prev) => prev.filter((item) => item !== name))
  }

  const handleAdd = () => {
    if (!groupToAdd || orderedNames.includes(groupToAdd)) return
    setOrderedNames((prev) => [...prev, groupToAdd])
    setGroupToAdd('')
  }

  const mutation = useMutation({
    mutationFn: async () => {
      const maxNum = Number(maxTokenAutoGroups)
      if (!Number.isInteger(maxNum) || maxNum < 1) {
        throw new Error(t('Max Auto groups per token must be a positive integer'))
      }
      const orderedIds = orderedNames.flatMap((name) => {
        const found = groupByName.get(name)
        return found ? [found.id] : []
      })
      return updateManageAutoGroups({
        ordered_group_ids: orderedIds,
        auto_selectable: autoSelectable,
        auto_description: autoDescription.trim(),
        default_use_auto_group: defaultUseAuto,
        max_token_auto_groups: maxNum,
      })
    },
    onSuccess: async () => {
      await invalidateAllGroupQueries(queryClient)
      toast.success(t('Auto group settings saved'))
      props.onOpenChange(false)
    },
    onError: (error) => {
      handleServerError(error)
    },
  })

  return (
    <Sheet open={props.open} onOpenChange={props.onOpenChange}>
      <SheetContent className={sideDrawerContentClassName()}>
        <SheetHeader className={sideDrawerHeaderClassName()}>
          <SheetTitle>{t('Auto group settings')}</SheetTitle>
          <SheetDescription>
            {t(
              'Configure the virtual "auto" fallback chain and per-token Auto group limits.'
            )}
          </SheetDescription>
        </SheetHeader>

        <div className={sideDrawerFormClassName()}>
          <div className='space-y-4'>
            <div className='flex items-center justify-between gap-3 rounded-lg border p-3'>
              <div className='space-y-0.5'>
                <Label htmlFor='auto-selectable-switch'>
                  {t('Enable "auto" group for users')}
                </Label>
                <p className='text-muted-foreground text-xs'>
                  {t(
                    'Allow users to select the "auto" fallback group on API keys.'
                  )}
                </p>
              </div>
              <Switch
                id='auto-selectable-switch'
                checked={autoSelectable}
                disabled={mutation.isPending}
                onCheckedChange={setAutoSelectable}
              />
            </div>

            {autoSelectable && (
              <div className='space-y-1.5'>
                <Label htmlFor='auto-desc-input'>
                  {t('Auto group description')}
                </Label>
                <Input
                  id='auto-desc-input'
                  value={autoDescription}
                  disabled={mutation.isPending}
                  onChange={(e) => setAutoDescription(e.target.value)}
                  placeholder={t('Automatic fallback across available groups')}
                />
              </div>
            )}

            <div className='flex items-center justify-between gap-3 rounded-lg border p-3'>
              <div className='space-y-0.5'>
                <Label htmlFor='default-use-auto-switch'>
                  {t('Use "auto" by default on new API keys')}
                </Label>
                <p className='text-muted-foreground text-xs'>
                  {t('Preselect "auto" when users open the create key dialog.')}
                </p>
              </div>
              <Switch
                id='default-use-auto-switch'
                checked={defaultUseAuto}
                disabled={mutation.isPending}
                onCheckedChange={setDefaultUseAuto}
              />
            </div>

            <div className='space-y-1.5'>
              <Label htmlFor='max-token-auto-input'>
                {t('Max custom Auto groups per token')}
              </Label>
              <Input
                id='max-token-auto-input'
                type='number'
                min='1'
                step='1'
                value={maxTokenAutoGroups}
                disabled={mutation.isPending}
                onChange={(e) => setMaxTokenAutoGroups(e.target.value)}
              />
            </div>

            <div className='space-y-2'>
              <Label>{t('Global Auto group fallback order')}</Label>
              <div className='flex gap-2'>
                <Combobox
                  options={candidateOptions}
                  value={groupToAdd || null}
                  onValueChange={(val) => setGroupToAdd(val ?? '')}
                  placeholder={t('Add group to fallback chain')}
                  searchPlaceholder={t('Search groups...')}
                  className='flex-1'
                />
                <Button
                  type='button'
                  variant='outline'
                  disabled={!groupToAdd || mutation.isPending}
                  onClick={handleAdd}
                >
                  <Plus className='size-4' aria-hidden='true' />
                  {t('Add')}
                </Button>
              </div>

              {orderedNames.length === 0 ? (
                <p className='text-muted-foreground rounded-lg border border-dashed p-4 text-center text-xs'>
                  {t('No groups in Auto fallback chain yet.')}
                </p>
              ) : (
                <Reorder.Group
                  axis='y'
                  values={orderedNames}
                  onReorder={setOrderedNames}
                  className='space-y-2 pt-1'
                >
                  {orderedNames.map((name, index) => {
                    const info = groupByName.get(name)
                    return (
                      <AutoGroupOrderItem
                        key={name}
                        group={name}
                        index={index}
                        count={orderedNames.length}
                        onMove={handleMove}
                        onRemove={handleRemove}
                        leading={
                          <span className='bg-muted text-muted-foreground rounded px-1.5 py-0.5 font-mono text-xs'>
                            #{index + 1}
                          </span>
                        }
                      >
                        {info?.description && (
                          <span className='text-muted-foreground truncate text-xs'>
                            {info.description}
                          </span>
                        )}
                      </AutoGroupOrderItem>
                    )
                  })}
                </Reorder.Group>
              )}
            </div>
          </div>
        </div>

        <SheetFooter className={sideDrawerFooterClassName()}>
          <Button
            type='button'
            variant='outline'
            disabled={mutation.isPending}
            onClick={() => props.onOpenChange(false)}
          >
            {t('Cancel')}
          </Button>
          <Button
            type='button'
            disabled={mutation.isPending}
            onClick={() => mutation.mutate()}
          >
            {t('Save changes')}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

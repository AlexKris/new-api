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
import { zodResolver } from '@hookform/resolvers/zod'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Info } from 'lucide-react'
import { useEffect, useMemo } from 'react'
import { useForm, useWatch } from 'react-hook-form'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import {
  sideDrawerContentClassName,
  sideDrawerFooterClassName,
  sideDrawerFormClassName,
  sideDrawerHeaderClassName,
} from '@/components/drawer-layout'
import { Button } from '@/components/ui/button'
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
import { toIntlLocale } from '@/i18n/languages'
import { formatNumber } from '@/lib/format'
import { handleServerError } from '@/lib/handle-server-error'

import {
  createManageGroup,
  invalidateAllGroupQueries,
  updateManageGroup,
} from '../api'
import {
  createGroupFormSchema,
  getDefaultGroupFormValues,
  toGroupUpsertPayload,
  type GroupFormValues,
} from '../lib/schema'
import { getTotalGroupReferences, type ServiceGroupItem } from '../types'

type GroupMutateDrawerProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  currentRow?: ServiceGroupItem
}

export function GroupMutateDrawer(props: GroupMutateDrawerProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const queryClient = useQueryClient()
  const isUpdate = Boolean(props.currentRow)
  const isDefaultGroup = props.currentRow?.name.toLowerCase() === 'default'

  const schema = useMemo(() => createGroupFormSchema(t), [t])
  const form = useForm<GroupFormValues>({
    resolver: zodResolver(schema),
    defaultValues: getDefaultGroupFormValues(props.currentRow),
  })

  useEffect(() => {
    if (props.open) {
      form.reset(getDefaultGroupFormValues(props.currentRow))
    }
  }, [props.open, props.currentRow, form])

  const watchedName = useWatch({ control: form.control, name: 'name' })
  const watchedEnabled = useWatch({ control: form.control, name: 'enabled' })
  const watchedSelectable = useWatch({
    control: form.control,
    name: 'user_selectable',
  })
  const watchedHasTopup = useWatch({
    control: form.control,
    name: 'has_topup_ratio',
  })
  const watchedHasRateLimit = useWatch({
    control: form.control,
    name: 'has_rate_limit',
  })

  const isRenaming =
    isUpdate &&
    props.currentRow !== undefined &&
    watchedName.trim() !== '' &&
    watchedName.trim() !== props.currentRow.name
  const totalRefs = props.currentRow
    ? getTotalGroupReferences(props.currentRow)
    : 0

  const mutation = useMutation({
    mutationFn: async (values: GroupFormValues) => {
      const payload = toGroupUpsertPayload(values, props.currentRow)
      if (isUpdate && props.currentRow) {
        return updateManageGroup(props.currentRow.id, payload)
      }
      return createManageGroup(payload)
    },
    onSuccess: async () => {
      await invalidateAllGroupQueries(queryClient)
      toast.success(
        isUpdate
          ? t('Group updated successfully')
          : t('Group created successfully')
      )
      props.onOpenChange(false)
    },
    onError: (error) => {
      handleServerError(error)
    },
  })

  const onSubmit = (values: GroupFormValues) => {
    mutation.mutate(values)
  }

  return (
    <Sheet open={props.open} onOpenChange={props.onOpenChange}>
      <SheetContent className={sideDrawerContentClassName()}>
        <SheetHeader className={sideDrawerHeaderClassName()}>
          <SheetTitle>
            {isUpdate ? t('Edit group') : t('Create group')}
          </SheetTitle>
          <SheetDescription>
            {isUpdate
              ? t(
                  'Modify group settings or rename it. Renaming automatically updates linked keys, channels, users, and group managers.'
                )
              : t(
                  'Create a new service group with unified billing, visibility, and rate limit rules.'
                )}
          </SheetDescription>
        </SheetHeader>

        <form
          id='group-mutate-form'
          onSubmit={form.handleSubmit(onSubmit)}
          className={sideDrawerFormClassName()}
        >
          <div className='space-y-4'>
            <div className='space-y-1.5'>
              <Label htmlFor='group-name-input'>{t('Group identifier')}</Label>
              <Input
                id='group-name-input'
                placeholder='team-backend'
                disabled={isDefaultGroup || mutation.isPending}
                aria-invalid={Boolean(form.formState.errors.name)}
                {...form.register('name')}
              />
              {isDefaultGroup && (
                <p className='text-muted-foreground text-xs'>
                  {t('The default group identifier cannot be renamed.')}
                </p>
              )}
              {form.formState.errors.name && (
                <p className='text-destructive text-xs'>
                  {form.formState.errors.name.message}
                </p>
              )}
            </div>

            {isRenaming && props.currentRow && (
              <div className='border-primary/30 bg-primary/5 flex items-start gap-2 rounded-lg border p-3 text-xs'>
                <Info
                  className='text-primary mt-0.5 size-4 shrink-0'
                  aria-hidden='true'
                />
                <div className='space-y-1'>
                  <p className='font-medium'>
                    {t(
                      'Renaming "{{from}}" to "{{to}}" will cascade atomically:',
                      {
                        from: props.currentRow.name,
                        to: watchedName.trim(),
                      }
                    )}
                  </p>
                  <p className='text-muted-foreground'>
                    {totalRefs > 0
                      ? t(
                          '{{keys}} API keys, {{channels}} channels, {{users}} users, and {{managers}} group managers will be updated automatically, while historical usage logs stay linked.',
                          {
                            keys: formatNumber(
                              props.currentRow.token_count,
                              locale
                            ),
                            channels: formatNumber(
                              props.currentRow.channel_count,
                              locale
                            ),
                            users: formatNumber(
                              props.currentRow.user_count,
                              locale
                            ),
                            managers: formatNumber(
                              props.currentRow.manager_count,
                              locale
                            ),
                          }
                        )
                      : t('No active resources currently reference this group.')}
                  </p>
                </div>
              </div>
            )}

            <div className='space-y-1.5'>
              <Label htmlFor='group-desc-input'>
                {t('Display name / Description')}
              </Label>
              <Input
                id='group-desc-input'
                placeholder={t('e.g. R&D Department 2')}
                disabled={mutation.isPending}
                aria-invalid={Boolean(form.formState.errors.description)}
                {...form.register('description')}
              />
              {form.formState.errors.description && (
                <p className='text-destructive text-xs'>
                  {form.formState.errors.description.message}
                </p>
              )}
            </div>

            <div className='space-y-1.5'>
              <Label htmlFor='group-ratio-input'>{t('Billing ratio')}</Label>
              <Input
                id='group-ratio-input'
                type='number'
                step='any'
                min='0'
                disabled={mutation.isPending}
                aria-invalid={Boolean(form.formState.errors.ratio)}
                {...form.register('ratio')}
              />
              {form.formState.errors.ratio && (
                <p className='text-destructive text-xs'>
                  {form.formState.errors.ratio.message}
                </p>
              )}
            </div>

            <div className='flex items-center justify-between gap-3 rounded-lg border p-3'>
              <div className='space-y-0.5'>
                <Label htmlFor='group-enabled-switch'>{t('Enabled')}</Label>
                <p className='text-muted-foreground text-xs'>
                  {t(
                    'When disabled, API requests using this group are rejected immediately without losing bindings.'
                  )}
                </p>
              </div>
              <Switch
                id='group-enabled-switch'
                checked={watchedEnabled}
                disabled={mutation.isPending}
                onCheckedChange={(checked) =>
                  form.setValue('enabled', checked, { shouldDirty: true })
                }
              />
            </div>

            <div className='flex items-center justify-between gap-3 rounded-lg border p-3'>
              <div className='space-y-0.5'>
                <Label htmlFor='group-selectable-switch'>
                  {t('User selectable')}
                </Label>
                <p className='text-muted-foreground text-xs'>
                  {t(
                    'Allow regular users to choose this group when creating or editing API keys.'
                  )}
                </p>
              </div>
              <Switch
                id='group-selectable-switch'
                checked={watchedSelectable}
                disabled={mutation.isPending}
                onCheckedChange={(checked) =>
                  form.setValue('user_selectable', checked, {
                    shouldDirty: true,
                  })
                }
              />
            </div>

            <div className='space-y-3 rounded-lg border p-3'>
              <div className='flex items-center justify-between gap-3'>
                <div className='space-y-0.5'>
                  <Label htmlFor='group-topup-switch'>
                    {t('Custom top-up ratio')}
                  </Label>
                  <p className='text-muted-foreground text-xs'>
                    {t('Override wallet top-up multiplier for this group.')}
                  </p>
                </div>
                <Switch
                  id='group-topup-switch'
                  checked={watchedHasTopup}
                  disabled={mutation.isPending}
                  onCheckedChange={(checked) =>
                    form.setValue('has_topup_ratio', checked, {
                      shouldDirty: true,
                    })
                  }
                />
              </div>
              {watchedHasTopup && (
                <div className='space-y-1.5'>
                  <Label htmlFor='group-topup-input'>{t('Top-up ratio')}</Label>
                  <Input
                    id='group-topup-input'
                    type='number'
                    step='any'
                    min='0'
                    disabled={mutation.isPending}
                    aria-invalid={Boolean(form.formState.errors.topup_ratio)}
                    {...form.register('topup_ratio')}
                  />
                  {form.formState.errors.topup_ratio && (
                    <p className='text-destructive text-xs'>
                      {form.formState.errors.topup_ratio.message}
                    </p>
                  )}
                </div>
              )}
            </div>

            <div className='space-y-3 rounded-lg border p-3'>
              <div className='flex items-center justify-between gap-3'>
                <div className='space-y-0.5'>
                  <Label htmlFor='group-ratelimit-switch'>
                    {t('Group rate limit override')}
                  </Label>
                  <p className='text-muted-foreground text-xs'>
                    {t(
                      'Override global model request rate limit counts for requests in this group.'
                    )}
                  </p>
                </div>
                <Switch
                  id='group-ratelimit-switch'
                  checked={watchedHasRateLimit}
                  disabled={mutation.isPending}
                  onCheckedChange={(checked) =>
                    form.setValue('has_rate_limit', checked, {
                      shouldDirty: true,
                    })
                  }
                />
              </div>
              {watchedHasRateLimit && (
                <div className='grid grid-cols-1 gap-3 sm:grid-cols-2'>
                  <div className='space-y-1.5'>
                    <Label htmlFor='group-rl-total-input'>
                      {t('Max total requests (0 = unlimited)')}
                    </Label>
                    <Input
                      id='group-rl-total-input'
                      type='number'
                      min='0'
                      step='1'
                      disabled={mutation.isPending}
                      aria-invalid={Boolean(
                        form.formState.errors.rate_limit_total
                      )}
                      {...form.register('rate_limit_total')}
                    />
                    {form.formState.errors.rate_limit_total && (
                      <p className='text-destructive text-xs'>
                        {form.formState.errors.rate_limit_total.message}
                      </p>
                    )}
                  </div>
                  <div className='space-y-1.5'>
                    <Label htmlFor='group-rl-success-input'>
                      {t('Max successful requests')}
                    </Label>
                    <Input
                      id='group-rl-success-input'
                      type='number'
                      min='1'
                      step='1'
                      disabled={mutation.isPending}
                      aria-invalid={Boolean(
                        form.formState.errors.rate_limit_success
                      )}
                      {...form.register('rate_limit_success')}
                    />
                    {form.formState.errors.rate_limit_success && (
                      <p className='text-destructive text-xs'>
                        {form.formState.errors.rate_limit_success.message}
                      </p>
                    )}
                  </div>
                </div>
              )}
            </div>
          </div>
        </form>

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
            type='submit'
            form='group-mutate-form'
            disabled={mutation.isPending}
          >
            {isUpdate ? t('Save changes') : t('Create')}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

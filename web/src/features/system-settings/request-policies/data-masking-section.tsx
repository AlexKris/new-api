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
import { Link } from '@tanstack/react-router'
import { ShieldAlert } from 'lucide-react'
import { useMemo } from 'react'
import { useForm } from 'react-hook-form'
import { useTranslation } from 'react-i18next'

import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import {
  Form,
  FormControl,
  FormDescription,
  FormField,
  FormItem,
  FormLabel,
  FormMessage,
} from '@/components/ui/form'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { handleServerError } from '@/lib/handle-server-error'

import {
  SettingsControlChildren,
  SettingsControlGroup,
  SettingsForm,
  SettingsSwitchContent,
  SettingsSwitchItem,
} from '../components/settings-form-layout'
import { SettingsPageFormActions } from '../components/settings-page-context'
import { SettingsSection } from '../components/settings-section'
import { useResetForm } from '../hooks/use-reset-form'
import { safeNumberFieldProps } from '../utils/numeric-field'
import {
  createDataMaskingSchema,
  dataMaskingSchema,
  toDataMaskingOptionValues,
  type DataMaskingFormInput,
  type DataMaskingFormValues,
} from './data-masking-form'
import {
  DATA_MASKING_CATEGORIES,
  DATA_MASKING_LABEL_KEYS,
  DATA_MASKING_PLACEHOLDER_EXAMPLES,
} from './defaults'
import { useSavePolicy } from './use-save-policy'

type CategoryCheckboxGridProps = {
  idPrefix: string
  legend: string
  value: string[]
  onChange: (next: string[]) => void
}

function CategoryCheckboxGrid(props: CategoryCheckboxGridProps) {
  const { t } = useTranslation()
  return (
    <fieldset className='flex flex-col gap-2'>
      <legend className='text-sm font-medium'>{props.legend}</legend>
      <div className='grid gap-2 sm:grid-cols-2'>
        {DATA_MASKING_CATEGORIES.map((category) => {
          const id = `${props.idPrefix}-${category}`
          return (
            <div key={category} className='flex flex-wrap items-center gap-2'>
              <Checkbox
                id={id}
                checked={props.value.includes(category)}
                onCheckedChange={(checked) =>
                  props.onChange(
                    checked
                      ? [...props.value, category]
                      : props.value.filter((item) => item !== category)
                  )
                }
              />
              <Label htmlFor={id} className='font-normal'>
                {t(DATA_MASKING_LABEL_KEYS[category])}
              </Label>
              <code className='bg-muted text-muted-foreground rounded px-1.5 py-0.5 font-mono text-[11px]'>
                {DATA_MASKING_PLACEHOLDER_EXAMPLES[category]}
              </code>
            </div>
          )
        })}
      </div>
    </fieldset>
  )
}

type DataMaskingSectionProps = {
  defaultValues: DataMaskingFormInput
}

export function DataMaskingSection(props: DataMaskingSectionProps) {
  const { t } = useTranslation()
  const updateOption = useSavePolicy()
  const schema = useMemo(() => createDataMaskingSchema(t), [t])
  const form = useForm<DataMaskingFormInput, unknown, DataMaskingFormValues>({
    resolver: zodResolver(schema),
    defaultValues: props.defaultValues,
  })
  useResetForm(form, props.defaultValues)

  const detectEnabled = form.watch('detect')
  const allTokensEnabled = form.watch('allTokens')
  const replaceEnabled = form.watch('replace')

  const getStatusBanner = (): string => {
    if (!detectEnabled) {
      return t(
        'Detection is off. Per-key switches have no effect until it is enabled.'
      )
    }
    if (replaceEnabled) {
      return allTokensEnabled
        ? t(
            'Replacement is on for all API keys on channels with data masking enabled. Outbound matches are masked with deterministic placeholders and automatically restored in model responses.'
          )
        : t(
            'Replacement is on for marked API keys on channels with data masking enabled. Outbound matches are masked with deterministic placeholders and automatically restored in model responses.'
          )
    }
    return allTokensEnabled
      ? t(
          'Detection is on for all API keys on channels with data masking enabled.'
        )
      : t(
          'Detection is on. Only API keys with data masking enabled are scanned on enabled channels.'
        )
  }

  const onSubmit = async (values: DataMaskingFormValues) => {
    const baseline = toDataMaskingOptionValues(
      dataMaskingSchema.parse(props.defaultValues)
    )
    const next = toDataMaskingOptionValues(values)
    const updates = Object.fromEntries(
      Object.entries(next).filter(([key, value]) => value !== baseline[key])
    )
    try {
      if (Object.keys(updates).length > 0) {
        await updateOption.mutateAsync(updates)
      }
    } catch (error) {
      handleServerError(error)
    }
  }

  return (
    <SettingsSection title={t('Data masking')}>
      <p className='text-muted-foreground text-sm'>
        {t(
          'Detects and optionally replaces secrets and personal data in outbound requests routed to channels with data masking enabled. Built-in and [ENTITY_8hex] placeholders are automatically restored in model responses so coding agents work seamlessly.'
        )}
      </p>
      <Form {...form}>
        <SettingsForm onSubmit={form.handleSubmit(onSubmit)}>
          <SettingsPageFormActions
            onSave={form.handleSubmit(onSubmit)}
            isSaving={form.formState.isSubmitting}
          />
          <Alert>
            <AlertDescription className='flex flex-wrap items-center justify-between gap-2'>
              <span>{getStatusBanner()}</span>
              <Button
                variant='outline'
                size='sm'
                className='h-7 shrink-0 gap-1.5 px-2.5 text-xs'
                render={<Link to='/data-masking' />}
              >
                <ShieldAlert className='size-3.5' aria-hidden='true' />
                {t('Masking Dashboard')}
              </Button>
            </AlertDescription>
          </Alert>
          <SettingsControlGroup>
            <FormField
              control={form.control}
              name='detect'
              render={({ field }) => (
                <SettingsSwitchItem>
                  <SettingsSwitchContent>
                    <FormLabel>{t('Detect sensitive data')}</FormLabel>
                    <FormDescription>
                      {t(
                        'When enabled, requests from API keys with data masking enabled are scanned and the match counts are recorded.'
                      )}
                    </FormDescription>
                  </SettingsSwitchContent>
                  <FormControl>
                    <Switch
                      checked={field.value}
                      onCheckedChange={field.onChange}
                    />
                  </FormControl>
                </SettingsSwitchItem>
              )}
            />
            <SettingsControlChildren>
              <FormField
                control={form.control}
                name='allTokens'
                render={({ field }) => (
                  <SettingsSwitchItem>
                    <SettingsSwitchContent>
                      <FormLabel>{t('Apply to all API keys')}</FormLabel>
                      <FormDescription>
                        {t(
                          'When enabled, all API keys are covered on channels with data masking enabled, without marking each key individually.'
                        )}
                      </FormDescription>
                    </SettingsSwitchContent>
                    <FormControl>
                      <Switch
                        disabled={!detectEnabled}
                        checked={field.value}
                        onCheckedChange={field.onChange}
                      />
                    </FormControl>
                  </SettingsSwitchItem>
                )}
              />
              <FormField
                control={form.control}
                name='replace'
                render={({ field }) => (
                  <SettingsSwitchItem>
                    <SettingsSwitchContent>
                      <FormLabel>{t('Replace sensitive data')}</FormLabel>
                      <FormDescription>
                        {t(
                          'When enabled, matches in selected replacement categories are replaced with deterministic placeholders such as [PHONE_a1b2c3d4] before forwarding, and automatically unmasked in HTTP, SSE, and WebSocket responses.'
                        )}
                      </FormDescription>
                    </SettingsSwitchContent>
                    <FormControl>
                      <Switch
                        disabled={!detectEnabled}
                        checked={field.value}
                        onCheckedChange={field.onChange}
                      />
                    </FormControl>
                  </SettingsSwitchItem>
                )}
              />
            </SettingsControlChildren>
          </SettingsControlGroup>
          <FormField
            control={form.control}
            name='categories'
            render={({ field }) => (
              <FormItem>
                <CategoryCheckboxGrid
                  idPrefix='data-masking-category'
                  legend={t('Detection categories')}
                  value={field.value}
                  onChange={field.onChange}
                />
                <FormDescription>
                  {t(
                    'Select which patterns to count. Built-in replacement generates deterministic [PREFIX_8hex] placeholders via HMAC-SHA256 so identical values share the same token across turns; connection strings mask only the password segment.'
                  )}
                </FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />
          {detectEnabled && (
            <FormField
              control={form.control}
              name='replaceCategories'
              render={({ field }) => (
                <FormItem>
                  <CategoryCheckboxGrid
                    idPrefix='data-masking-replace-category'
                    legend={t('Replacement categories')}
                    value={field.value}
                    onChange={field.onChange}
                  />
                  <FormDescription>
                    {t(
                      'Select which detected categories are replaced with placeholders. Unchecked categories remain count-only.'
                    )}
                  </FormDescription>
                  <FormMessage />
                </FormItem>
              )}
            />
          )}
          <FormField
            control={form.control}
            name='maxBodyBytes'
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('Maximum scanned bytes')}</FormLabel>
                <FormControl>
                  <Input
                    type='number'
                    step={1}
                    {...safeNumberFieldProps(field)}
                  />
                </FormControl>
                <FormDescription>
                  {t(
                    'Text beyond this size is skipped and marked as truncated (0 uses the default: 2 MiB in detect mode, 16 MiB in replace mode; max 64 MiB).'
                  )}
                </FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name='dictionary'
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t('Dictionary words')}</FormLabel>
                <FormControl>
                  <Textarea
                    rows={6}
                    placeholder={t(
                      'One entry per line: keyword, or keyword => replacement'
                    )}
                    {...field}
                  />
                </FormControl>
                <FormDescription>
                  {t(
                    'Case-insensitive matching. Plain terms default to [ENTITY_8hex]; use "term => replacement" (or "->") for custom replacement text such as domains or client aliases. Blank lines, duplicates, and # comments are ignored.'
                  )}
                </FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />
        </SettingsForm>
      </Form>
    </SettingsSection>
  )
}

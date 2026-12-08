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
import { ArrowDown01Icon, ArrowRight01Icon } from '@hugeicons/core-free-icons'
import { HugeiconsIcon } from '@hugeicons/react'
import { useQuery } from '@tanstack/react-query'
import axios from 'axios'
import { Coins, Hash, Info, KeyRound, Layers } from 'lucide-react'
import { Fragment, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { DatePicker } from '@/components/date-picker'
import { ManagedGroupBadge } from '@/components/managed-group-badge'
import { StatusBadge } from '@/components/status-badge'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { QuotaProgressCell } from '@/features/keys/components/quota-progress-cell'
import { ModelBadge } from '@/features/usage-logs/components/model-badge'
import { useStatus } from '@/hooks/use-status'
import dayjs from '@/lib/dayjs'
import { formatCompactNumber, formatNumber, formatQuota } from '@/lib/format'
import { dateToUnixTimestamp, getEndOfDay, getStartOfDay } from '@/lib/time'

import { getManagedGroupTokenUsage } from '../../api'
import {
  groupManagedGroupUsageByToken,
  resolveManagedGroupUsageDateRange,
  type ManagedGroupSortMetric,
} from '../../lib/managed-group-usage'
import { PanelWrapper } from '../ui/panel-wrapper'
import { StatCard } from '../ui/stat-card'

const RANGE_OPTIONS = [7, 15, 30] as const
const ALL_FILTER_VALUE = '__all__'
const UNKNOWN_MODEL_VALUE = '__unknown_model__'
const EMPTY_GROUP_DESCRIPTIONS: Record<string, string> = {}
type RangeOption = `${(typeof RANGE_OPTIONS)[number]}` | 'custom'

const SORT_LABEL_KEYS: Record<ManagedGroupSortMetric, string> = {
  quota: 'Quota',
  request_count: 'Requests',
  token_used: 'Tokens',
}

type CustomRangeState = {
  startDate: Date | undefined
  endDate: Date | undefined
  appliedStartTimestamp: number
  appliedEndTimestamp: number
}

function getManagedGroupLabel(
  descriptions: Record<string, string>,
  group: string
): string {
  return descriptions[group]?.trim() || group
}

export function ManagedGroupUsage() {
  const { t } = useTranslation()
  const { status } = useStatus()
  const [rangeOption, setRangeOption] = useState<RangeOption>('15')
  const [customRange, setCustomRange] = useState<CustomRangeState>(() => {
    const endDate = new Date()
    const startDate = new Date(endDate.getFullYear(), endDate.getMonth(), 1)
    return {
      startDate,
      endDate,
      appliedStartTimestamp: dateToUnixTimestamp(getStartOfDay(startDate)),
      appliedEndTimestamp: dateToUnixTimestamp(getEndOfDay(endDate)),
    }
  })
  const [selectedGroup, setSelectedGroup] = useState<string | null>(null)
  const [selectedTokenID, setSelectedTokenID] = useState<number | null>(null)
  const [selectedModel, setSelectedModel] = useState<string | null>(null)
  const [sortMetric, setSortMetric] = useState<ManagedGroupSortMetric>('quota')
  const [expandedTokenIDs, setExpandedTokenIDs] = useState<Set<number>>(
    () => new Set()
  )
  const customRangeResult = resolveManagedGroupUsageDateRange(
    customRange.startDate,
    customRange.endDate
  )
  let customRangeError: string | null = null
  if (!customRangeResult.ok) {
    if (customRangeResult.error === 'missing_date') {
      customRangeError = t('Select both start and end dates.')
    } else if (customRangeResult.error === 'start_after_end') {
      customRangeError = t('Start date cannot be later than end date.')
    } else {
      customRangeError = t('Date range cannot exceed 31 days.')
    }
  }
  const usageQuery = useQuery({
    queryKey: [
      'managed-group-token-usage',
      rangeOption,
      rangeOption === 'custom' ? customRange.appliedStartTimestamp : null,
      rangeOption === 'custom' ? customRange.appliedEndTimestamp : null,
      selectedGroup,
      selectedTokenID,
      selectedModel,
    ],
    queryFn: () => {
      const filters = {
        ...(selectedGroup ? { group: selectedGroup } : {}),
        ...(selectedTokenID ? { token_id: selectedTokenID } : {}),
        ...(selectedModel !== null ? { model_name: selectedModel } : {}),
      }
      if (rangeOption === 'custom') {
        return getManagedGroupTokenUsage({
          start_timestamp: customRange.appliedStartTimestamp,
          end_timestamp: customRange.appliedEndTimestamp,
          ...filters,
        })
      }
      const endTimestamp = Math.floor(Date.now() / 1000)
      return getManagedGroupTokenUsage({
        start_timestamp: endTimestamp - Number(rangeOption) * 24 * 60 * 60,
        end_timestamp: endTimestamp,
        ...filters,
      })
    },
    placeholderData: (previousData) => previousData,
    staleTime: 60 * 1000,
  })
  const usage = usageQuery.data?.data
  const dataExportInterval = Number(status?.data_export_interval ?? 5)
  const visibleTokens = useMemo(() => {
    return groupManagedGroupUsageByToken(usage?.items ?? [], sortMetric)
  }, [sortMetric, usage?.items])
  const groupDescriptions =
    usage?.group_descriptions ?? EMPTY_GROUP_DESCRIPTIONS
  const tokenOptions = useMemo(() => {
    const options = new Map<number, string>()
    for (const item of usage?.items ?? []) {
      options.set(item.token_id, item.token_name)
    }
    return [...options.entries()].sort((left, right) =>
      left[1].localeCompare(right[1])
    )
  }, [usage?.items])
  const modelOptions = useMemo(
    () =>
      [...new Set((usage?.items ?? []).map((item) => item.model_name))].sort(),
    [usage?.items]
  )
  const errorCode = axios.isAxiosError(usageQuery.error)
    ? usageQuery.error.response?.data?.code
    : undefined
  const hasUsageError =
    !usageQuery.isLoading &&
    (usageQuery.isError || !usageQuery.data?.success || !usage)
  const appliedCustomRange = t(
    'Data is still showing the last valid range: {{start}} – {{end}}.',
    {
      start: dayjs(customRange.appliedStartTimestamp * 1000).format(
        'YYYY-MM-DD'
      ),
      end: dayjs(customRange.appliedEndTimestamp * 1000).format('YYYY-MM-DD'),
    }
  )

  const tokenStates = usage?.token_states
  const rangeLabel =
    rangeOption === 'custom'
      ? `${dayjs(customRange.appliedStartTimestamp * 1000).format('YYYY-MM-DD')} ~ ${dayjs(customRange.appliedEndTimestamp * 1000).format('YYYY-MM-DD')}`
      : t('Last {{count}} days', { count: Number(rangeOption) })
  const dataNotes = t(
    "Usage data may be delayed by up to {{count}} minutes and is attributed to the final effective group. Remaining quota is read from each key's current state and is not affected by this delay.",
    {
      count:
        Number.isFinite(dataExportInterval) && dataExportInterval > 0
          ? dataExportInterval
          : 5,
    }
  )

  const updateCustomRange = (
    field: 'startDate' | 'endDate',
    date: Date | undefined
  ) => {
    setCustomRange((current) => {
      const next = { ...current, [field]: date }
      const result = resolveManagedGroupUsageDateRange(
        next.startDate,
        next.endDate
      )
      if (!result.ok) return next
      return {
        ...next,
        appliedStartTimestamp: result.start_timestamp,
        appliedEndTimestamp: result.end_timestamp,
      }
    })
  }

  return (
    <div className='space-y-4'>
      <div className='bg-card/50 space-y-3 rounded-lg border p-2.5 shadow-xs sm:p-3'>
        <div className='grid gap-3 sm:grid-cols-2 xl:grid-cols-5'>
          <div className='w-full sm:w-48'>
            <div className='mb-1.5 text-sm font-medium'>{t('Time range')}</div>
            <Select
              value={rangeOption}
              onValueChange={(value) => {
                if (
                  value === '7' ||
                  value === '15' ||
                  value === '30' ||
                  value === 'custom'
                ) {
                  setRangeOption(value)
                }
              }}
            >
              <SelectTrigger>
                <SelectValue>
                  {rangeOption === 'custom'
                    ? t('Custom')
                    : t('Last {{count}} days', {
                        count: Number(rangeOption),
                      })}
                </SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false}>
                <SelectGroup>
                  {RANGE_OPTIONS.map((option) => (
                    <SelectItem key={option} value={String(option)}>
                      {t('Last {{count}} days', { count: option })}
                    </SelectItem>
                  ))}
                  <SelectItem value='custom'>{t('Custom')}</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
          <div className='min-w-0'>
            <div className='mb-1.5 text-sm font-medium'>{t('Group')}</div>
            <Select
              value={selectedGroup ?? ALL_FILTER_VALUE}
              onValueChange={(value) =>
                setSelectedGroup(
                  value === null || value === ALL_FILTER_VALUE ? null : value
                )
              }
            >
              <SelectTrigger>
                <SelectValue>
                  {selectedGroup
                    ? getManagedGroupLabel(groupDescriptions, selectedGroup)
                    : t('All assigned groups')}
                </SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false}>
                <SelectGroup>
                  <SelectItem value={ALL_FILTER_VALUE}>
                    {t('All assigned groups')}
                  </SelectItem>
                  {(usage?.groups ?? []).map((group) => (
                    <SelectItem key={group} value={group}>
                      {getManagedGroupLabel(groupDescriptions, group)}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
          <div className='min-w-0'>
            <div className='mb-1.5 text-sm font-medium'>{t('API Key')}</div>
            <Select
              value={
                selectedTokenID === null
                  ? ALL_FILTER_VALUE
                  : String(selectedTokenID)
              }
              onValueChange={(value) =>
                setSelectedTokenID(
                  value === null || value === ALL_FILTER_VALUE
                    ? null
                    : Number(value)
                )
              }
            >
              <SelectTrigger>
                <SelectValue>
                  {selectedTokenID === null
                    ? t('All API keys')
                    : (tokenOptions.find(
                        ([tokenID]) => tokenID === selectedTokenID
                      )?.[1] ?? `#${selectedTokenID}`)}
                </SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false}>
                <SelectGroup>
                  <SelectItem value={ALL_FILTER_VALUE}>
                    {t('All API keys')}
                  </SelectItem>
                  {tokenOptions.map(([tokenID, tokenName]) => (
                    <SelectItem key={tokenID} value={String(tokenID)}>
                      {tokenName}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
          <div className='min-w-0'>
            <div className='mb-1.5 text-sm font-medium'>{t('Model')}</div>
            <Select
              value={
                selectedModel === null
                  ? ALL_FILTER_VALUE
                  : selectedModel || UNKNOWN_MODEL_VALUE
              }
              onValueChange={(value) => {
                if (value === null || value === ALL_FILTER_VALUE) {
                  setSelectedModel(null)
                } else {
                  setSelectedModel(value === UNKNOWN_MODEL_VALUE ? '' : value)
                }
              }}
            >
              <SelectTrigger>
                <SelectValue>
                  {selectedModel === null
                    ? t('All models')
                    : selectedModel || t('Unknown model')}
                </SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false}>
                <SelectGroup>
                  <SelectItem value={ALL_FILTER_VALUE}>
                    {t('All models')}
                  </SelectItem>
                  {modelOptions.map((model) => (
                    <SelectItem
                      key={model || UNKNOWN_MODEL_VALUE}
                      value={model || UNKNOWN_MODEL_VALUE}
                    >
                      {model || t('Unknown model')}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
          <div className='w-full sm:w-48'>
            <div className='mb-1.5 text-sm font-medium'>{t('Sort by')}</div>
            <Select
              value={sortMetric}
              onValueChange={(value) => {
                if (
                  value === 'quota' ||
                  value === 'request_count' ||
                  value === 'token_used'
                ) {
                  setSortMetric(value)
                }
              }}
            >
              <SelectTrigger>
                <SelectValue>{t(SORT_LABEL_KEYS[sortMetric])}</SelectValue>
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false}>
                <SelectGroup>
                  <SelectItem value='quota'>{t('Quota')}</SelectItem>
                  <SelectItem value='request_count'>{t('Requests')}</SelectItem>
                  <SelectItem value='token_used'>{t('Tokens')}</SelectItem>
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
        </div>
        {rangeOption === 'custom' && (
          <div className='space-y-3'>
            <Separator />
            <FieldGroup className='gap-3 sm:flex-row'>
              <Field className='sm:w-auto'>
                <FieldLabel>{t('Start')}</FieldLabel>
                <DatePicker
                  ariaLabel={t('Start')}
                  selected={customRange.startDate}
                  onSelect={(date) => updateCustomRange('startDate', date)}
                />
              </Field>
              <Field className='sm:w-auto'>
                <FieldLabel>{t('End')}</FieldLabel>
                <DatePicker
                  ariaLabel={t('End')}
                  selected={customRange.endDate}
                  onSelect={(date) => updateCustomRange('endDate', date)}
                />
              </Field>
            </FieldGroup>
            {customRangeError && (
              <div className='space-y-1' role='alert'>
                <p className='text-destructive text-sm'>{customRangeError}</p>
                <p className='text-muted-foreground text-sm'>
                  {appliedCustomRange}
                </p>
              </div>
            )}
          </div>
        )}
      </div>

      {hasUsageError && (
        <Alert variant='destructive'>
          <AlertTitle>{t('Unable to load group usage')}</AlertTitle>
          <AlertDescription>
            {errorCode === 'MANAGED_GROUP_USAGE_RESULT_TOO_LARGE'
              ? t('The result is too large. Narrow the time range or filters.')
              : (usageQuery.data?.message ?? t('Please try again later.'))}
          </AlertDescription>
        </Alert>
      )}

      {!hasUsageError && (
        <div className='grid grid-cols-3 gap-1.5 sm:gap-3'>
          <div className='bg-card rounded-lg border px-2 py-1.5 shadow-xs sm:rounded-xl sm:p-3'>
            <StatCard
              title={t('Total Count')}
              value={formatCompactNumber(usage?.summary.request_count ?? 0)}
              description={rangeLabel}
              icon={Hash}
              tone='accent-1'
              loading={usageQuery.isLoading && !usage}
              compactMobile
            />
          </div>
          <div className='bg-card rounded-lg border px-2 py-1.5 shadow-xs sm:rounded-xl sm:p-3'>
            <StatCard
              title={t('Total Tokens')}
              value={formatCompactNumber(usage?.summary.token_used ?? 0)}
              description={rangeLabel}
              icon={Layers}
              tone='accent-2'
              loading={usageQuery.isLoading && !usage}
              compactMobile
            />
          </div>
          <div className='bg-card rounded-lg border px-2 py-1.5 shadow-xs sm:rounded-xl sm:p-3'>
            <StatCard
              title={t('Total Quota')}
              value={formatQuota(usage?.summary.quota ?? 0)}
              description={rangeLabel}
              icon={Coins}
              tone='accent-3'
              loading={usageQuery.isLoading && !usage}
              compactMobile
            />
          </div>
        </div>
      )}

      {!hasUsageError && (
        <PanelWrapper
          title={t('API key usage by group')}
          headerActions={
            <TooltipProvider delay={300}>
              <Tooltip>
                <TooltipTrigger
                  render={
                    <span
                      tabIndex={0}
                      aria-label={dataNotes}
                      className='text-muted-foreground hover:text-foreground inline-flex cursor-help items-center'
                    />
                  }
                >
                  <Info className='size-4' />
                </TooltipTrigger>
                <TooltipContent side='left' className='max-w-72'>
                  {dataNotes}
                </TooltipContent>
              </Tooltip>
            </TooltipProvider>
          }
          loading={usageQuery.isLoading && !usage}
          empty={Boolean(usage && visibleTokens.length === 0)}
          emptyMessage={t('No usage data in this time range.')}
          height='h-48'
          contentClassName='overflow-x-auto p-0'
        >
          {usage && visibleTokens.length > 0 && (
            <Table className='text-[13px]'>
              <TableHeader>
                <TableRow>
                  <TableHead>{t('API Key')}</TableHead>
                  <TableHead>{t('Remaining quota')}</TableHead>
                  <TableHead>{t('Model')}</TableHead>
                  <TableHead>{t('Group')}</TableHead>
                  <TableHead className='text-right'>{t('Requests')}</TableHead>
                  <TableHead className='text-right'>{t('Tokens')}</TableHead>
                  <TableHead className='text-right'>{t('Quota')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visibleTokens.map((token) => {
                  const expanded = expandedTokenIDs.has(token.token_id)
                  const tokenState = tokenStates?.[String(token.token_id)]
                  let quotaCell = (
                    <span className='text-muted-foreground text-xs'>-</span>
                  )
                  if (tokenState?.deleted) {
                    quotaCell = (
                      <StatusBadge
                        label={t('Deleted key')}
                        variant='neutral'
                        size='sm'
                        copyable={false}
                      />
                    )
                  } else if (tokenState != null) {
                    quotaCell = (
                      <QuotaProgressCell
                        remainQuota={tokenState.remain_quota}
                        usedQuota={tokenState.used_quota}
                        unlimitedQuota={tokenState.unlimited_quota}
                      />
                    )
                  }
                  return (
                    <Fragment key={token.token_id}>
                      <TableRow className='bg-muted/15'>
                        <TableCell className='py-2.5'>
                          <StatusBadge
                            label={token.token_name}
                            icon={KeyRound}
                            size='sm'
                            showDot={false}
                            copyable={false}
                            className='border-border/60 bg-muted/30 text-foreground h-6 max-w-[180px] rounded-md border px-2 [font-family:var(--font-body)]'
                          />
                        </TableCell>
                        <TableCell className='py-2.5'>{quotaCell}</TableCell>
                        <TableCell className='py-2.5'>
                          <Button
                            variant='ghost'
                            size='sm'
                            aria-expanded={expanded}
                            aria-label={t('Model details')}
                            onClick={() =>
                              setExpandedTokenIDs((current) => {
                                const next = new Set(current)
                                if (next.has(token.token_id)) {
                                  next.delete(token.token_id)
                                } else {
                                  next.add(token.token_id)
                                }
                                return next
                              })
                            }
                          >
                            <HugeiconsIcon
                              icon={
                                expanded ? ArrowDown01Icon : ArrowRight01Icon
                              }
                              strokeWidth={2}
                              data-icon='inline-start'
                            />
                            {t('{{count}} models', {
                              count: token.model_count,
                            })}
                          </Button>
                        </TableCell>
                        <TableCell className='py-2.5'>
                          <div className='flex max-w-[320px] flex-wrap gap-1.5'>
                            {token.use_groups.map((group) => (
                              <ManagedGroupBadge
                                key={group}
                                group={group}
                                description={groupDescriptions[group]}
                              />
                            ))}
                          </div>
                        </TableCell>
                        <TableCell className='py-2.5 text-right font-mono text-xs tabular-nums'>
                          {formatNumber(token.request_count)}
                        </TableCell>
                        <TableCell className='py-2.5 text-right font-mono text-xs tabular-nums'>
                          {formatNumber(token.token_used)}
                        </TableCell>
                        <TableCell className='py-2.5 text-right font-mono text-xs font-semibold tabular-nums'>
                          {formatQuota(token.quota)}
                        </TableCell>
                      </TableRow>
                      {expanded &&
                        token.details.map((item) => (
                          <TableRow
                            key={`${item.token_id}-${item.model_name}-${item.use_group}`}
                          >
                            <TableCell className='py-2.5' />
                            <TableCell className='py-2.5' />
                            <TableCell className='py-2.5 pl-8'>
                              {item.model_name ? (
                                <ModelBadge modelName={item.model_name} />
                              ) : (
                                <StatusBadge
                                  label={t('Unknown model')}
                                  variant='neutral'
                                  size='sm'
                                  copyable={false}
                                />
                              )}
                            </TableCell>
                            <TableCell className='py-2.5'>
                              <ManagedGroupBadge
                                group={item.use_group}
                                description={groupDescriptions[item.use_group]}
                              />
                            </TableCell>
                            <TableCell className='py-2.5 text-right font-mono text-xs tabular-nums'>
                              {formatNumber(item.request_count)}
                            </TableCell>
                            <TableCell className='py-2.5 text-right font-mono text-xs tabular-nums'>
                              {formatNumber(item.token_used)}
                            </TableCell>
                            <TableCell className='py-2.5 text-right font-mono text-xs font-semibold tabular-nums'>
                              {formatQuota(item.quota)}
                            </TableCell>
                          </TableRow>
                        ))}
                    </Fragment>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </PanelWrapper>
      )}
    </div>
  )
}

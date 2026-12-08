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
import { ArrowLeft01Icon, ArrowRight01Icon } from '@hugeicons/core-free-icons'
import { HugeiconsIcon } from '@hugeicons/react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import type { ColumnDef } from '@tanstack/react-table'
import axios from 'axios'
import { KeyRound } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'

import {
  DataTablePage,
  DataTableRow,
  useDataTable,
} from '@/components/data-table'
import { PageFooterPortal } from '@/components/layout'
import { ManagedGroupBadge } from '@/components/managed-group-badge'
import { StatusBadge, type StatusBadgeProps } from '@/components/status-badge'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import dayjs from '@/lib/dayjs'
import { formatNumber, formatTimestampToDate } from '@/lib/format'
import { cn } from '@/lib/utils'

import { resolveManagedGroupUsageDateRange } from '../../dashboard/lib/managed-group-usage'
import { getManagedGroupLogs } from '../api'
import { getLogTypeConfig } from '../lib/utils'
import type { ManagedGroupLogItem, ManagedGroupLogsResponse } from '../types'
import { CompactDateTimeRangePicker } from './compact-date-time-range-picker'
import { ManagedLogDetailsDialog } from './dialogs/managed-log-details-dialog'
import { LogCostDisplay } from './log-cost-display'
import {
  LogsFilterField,
  LogsFilterInput,
  LogsFilterToolbar,
} from './logs-filter-toolbar'
import { ModelBadge } from './model-badge'
import { StreamTpsCell, TimingMetricsCell } from './timing-metrics-cell'

type ManagedLogTypeFilter = 'all' | '2' | '5'

const ALL_GROUPS_VALUE = '__all__'
const EMPTY_GROUP_DESCRIPTIONS: Record<string, string> = {}
const PAGE_SIZE_OPTIONS = [10, 20, 50, 100] as const
const PAGE_SIZE_ITEMS = PAGE_SIZE_OPTIONS.map((pageSize) => ({
  label: pageSize,
  value: String(pageSize),
}))
const MANAGED_LOG_TYPE_LABEL_KEYS: Record<ManagedLogTypeFilter, string> = {
  all: 'Consume and error logs',
  '2': 'Consume',
  '5': 'Error',
}
const MANAGED_LOG_TYPE_ITEMS = Object.entries(MANAGED_LOG_TYPE_LABEL_KEYS).map(
  ([value, label]) => ({ value, label })
)

interface ManagedLogFilters {
  startDate: Date
  endDate: Date
  logType: ManagedLogTypeFilter
  group: string
  tokenID: string
  modelName: string
  requestID: string
}

function createDefaultManagedLogFilters(): ManagedLogFilters {
  return {
    startDate: dayjs().subtract(6, 'day').startOf('day').toDate(),
    endDate: dayjs().endOf('day').toDate(),
    logType: 'all',
    group: '',
    tokenID: '',
    modelName: '',
    requestID: '',
  }
}

function getManagedGroupLabel(
  descriptions: Record<string, string>,
  group: string
): string {
  return descriptions[group]?.trim() || group
}

function ManagedGroupLogsPagination(props: {
  page: number
  pageSize: number
  hasMore: boolean
  disabled: boolean
  onPageChange: (page: number) => void
  onPageSizeChange: (pageSize: number) => void
}) {
  const { t } = useTranslation()

  return (
    <PageFooterPortal>
      <div className='flex min-w-0 items-center justify-end gap-3'>
        <div className='flex shrink-0 items-center gap-2'>
          <span className='text-muted-foreground hidden text-sm font-medium sm:inline'>
            {t('Rows per page')}
          </span>
          <Select
            items={PAGE_SIZE_ITEMS}
            value={String(props.pageSize)}
            onValueChange={(value) => {
              if (value) props.onPageSizeChange(Number(value))
            }}
          >
            <SelectTrigger className='h-8 w-[70px] font-medium tabular-nums'>
              <SelectValue>{props.pageSize}</SelectValue>
            </SelectTrigger>
            <SelectContent side='top' alignItemWithTrigger={false}>
              <SelectGroup>
                {PAGE_SIZE_OPTIONS.map((pageSize) => (
                  <SelectItem key={pageSize} value={String(pageSize)}>
                    {pageSize}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        </div>
        <Button
          variant='outline'
          size='icon-sm'
          disabled={props.page <= 1 || props.disabled}
          onClick={() => props.onPageChange(Math.max(1, props.page - 1))}
        >
          <HugeiconsIcon icon={ArrowLeft01Icon} strokeWidth={2} />
          <span className='sr-only'>{t('Previous page')}</span>
        </Button>
        <span className='text-sm font-medium tabular-nums'>
          {t('Page {{page}}', { page: props.page })}
        </span>
        <Button
          variant='outline'
          size='icon-sm'
          disabled={!props.hasMore || props.disabled}
          onClick={() => props.onPageChange(props.page + 1)}
        >
          <HugeiconsIcon icon={ArrowRight01Icon} strokeWidth={2} />
          <span className='sr-only'>{t('Next page')}</span>
        </Button>
      </div>
    </PageFooterPortal>
  )
}

export function ManagedGroupLogsTable() {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [initialFilters] = useState(createDefaultManagedLogFilters)
  const [draftFilters, setDraftFilters] = useState<ManagedLogFilters>(() => ({
    ...initialFilters,
  }))
  const [appliedFilters, setAppliedFilters] = useState<ManagedLogFilters>(
    () => ({
      ...initialFilters,
    })
  )
  const [searchRevision, setSearchRevision] = useState(0)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)
  const [selectedLog, setSelectedLog] = useState<ManagedGroupLogItem | null>(
    null
  )
  const draftRange = resolveManagedGroupUsageDateRange(
    draftFilters.startDate,
    draftFilters.endDate
  )
  const appliedRange = resolveManagedGroupUsageDateRange(
    appliedFilters.startDate,
    appliedFilters.endDate
  )
  const normalizedDraftTokenID = draftFilters.tokenID.trim()
  const parsedDraftTokenID = normalizedDraftTokenID
    ? Number.parseInt(normalizedDraftTokenID, 10)
    : undefined
  const tokenIDIsValid =
    !normalizedDraftTokenID ||
    (/^[1-9]\d*$/.test(normalizedDraftTokenID) &&
      parsedDraftTokenID !== undefined &&
      Number.isSafeInteger(parsedDraftTokenID))
  const normalizedAppliedTokenID = appliedFilters.tokenID.trim()
  const parsedAppliedTokenID = normalizedAppliedTokenID
    ? Number.parseInt(normalizedAppliedTokenID, 10)
    : undefined
  let rangeError: string | null = null
  if (!draftRange.ok) {
    if (draftRange.error === 'missing_date') {
      rangeError = t('Select both start and end dates.')
    } else if (draftRange.error === 'start_after_end') {
      rangeError = t('Start date cannot be later than end date.')
    } else {
      rangeError = t('Date range cannot exceed 31 days.')
    }
  }
  const lastSuccessfulData = useRef<
    NonNullable<ManagedGroupLogsResponse['data']> | undefined
  >(undefined)

  const logsQuery = useQuery({
    queryKey: [
      'managed-group-logs',
      page,
      pageSize,
      appliedRange.ok ? appliedRange.start_timestamp : null,
      appliedRange.ok ? appliedRange.end_timestamp : null,
      appliedFilters.logType,
      appliedFilters.group,
      parsedAppliedTokenID,
      appliedFilters.modelName,
      appliedFilters.requestID,
      searchRevision,
    ],
    queryFn: () => {
      if (!appliedRange.ok) throw new Error('invalid date range')
      return getManagedGroupLogs({
        p: page,
        page_size: pageSize,
        start_timestamp: appliedRange.start_timestamp,
        end_timestamp: appliedRange.end_timestamp,
        ...(appliedFilters.logType === 'all'
          ? {}
          : { type: Number(appliedFilters.logType) as 2 | 5 }),
        ...(appliedFilters.group ? { group: appliedFilters.group } : {}),
        ...(parsedAppliedTokenID ? { token_id: parsedAppliedTokenID } : {}),
        ...(appliedFilters.modelName
          ? { model_name: appliedFilters.modelName }
          : {}),
        ...(appliedFilters.requestID
          ? { request_id: appliedFilters.requestID }
          : {}),
      })
    },
    enabled: appliedRange.ok,
    placeholderData: (previousData) => previousData,
    refetchOnWindowFocus: false,
    retry: false,
  })

  useEffect(() => {
    if (logsQuery.data?.success && logsQuery.data.data) {
      lastSuccessfulData.current = logsQuery.data.data
    }
  }, [logsQuery.data])

  const responseStatus = axios.isAxiosError(logsQuery.error)
    ? logsQuery.error.response?.status
    : undefined
  useEffect(() => {
    if (responseStatus !== 403) return
    lastSuccessfulData.current = undefined
    queryClient.removeQueries({ queryKey: ['managed-group-logs'] })
    void navigate({
      to: '/dashboard/$section',
      params: { section: 'managed-groups' },
      replace: true,
    })
  }, [navigate, queryClient, responseStatus])

  const data = logsQuery.data?.data ?? lastSuccessfulData.current
  const displayedPage = data?.page ?? page
  const groupDescriptions = data?.group_descriptions ?? EMPTY_GROUP_DESCRIPTIONS
  const hasResponseError =
    logsQuery.isError ||
    (logsQuery.data !== undefined && !logsQuery.data.success)
  const columns = useMemo<ColumnDef<ManagedGroupLogItem>[]>(
    () => [
      {
        accessorKey: 'created_at',
        header: t('Time'),
        cell: ({ row }) => (
          <span className='truncate font-mono text-xs tabular-nums'>
            {formatTimestampToDate(row.original.created_at)}
          </span>
        ),
        size: 180,
      },
      {
        accessorKey: 'type',
        header: t('Status'),
        cell: ({ row }) => {
          const config = getLogTypeConfig(row.original.type)
          return (
            <StatusBadge
              label={t(config.label)}
              variant={config.color as StatusBadgeProps['variant']}
              size='sm'
              copyable={false}
            />
          )
        },
      },
      {
        accessorKey: 'token_name',
        header: t('API Key'),
        cell: ({ row }) => (
          <StatusBadge
            label={row.original.token_name}
            icon={KeyRound}
            size='sm'
            showDot={false}
            copyable={false}
            className='border-border/60 bg-muted/30 text-foreground h-6 max-w-[180px] rounded-md border px-2 [font-family:var(--font-body)]'
          />
        ),
      },
      {
        accessorKey: 'model_name',
        header: t('Model'),
        cell: ({ row }) =>
          row.original.model_name ? (
            <ModelBadge modelName={row.original.model_name} />
          ) : (
            t('Unknown model')
          ),
      },
      {
        accessorKey: 'use_group',
        header: t('Group'),
        cell: ({ row }) => (
          <ManagedGroupBadge
            group={row.original.use_group}
            description={groupDescriptions[row.original.use_group]}
          />
        ),
      },
      {
        accessorKey: 'is_stream',
        header: t('Stream'),
        cell: ({ row }) => {
          const log = row.original
          const tokensPerSecond =
            log.use_time > 0 && log.completion_tokens > 0
              ? log.completion_tokens / log.use_time
              : null
          return (
            <StreamTpsCell
              isStream={log.is_stream}
              tokensPerSecond={tokensPerSecond}
            />
          )
        },
      },
      {
        accessorKey: 'prompt_tokens',
        header: t('Tokens'),
        cell: ({ row }) => (
          <span className='font-mono text-xs font-medium tabular-nums'>
            {formatNumber(row.original.prompt_tokens)} /{' '}
            {formatNumber(row.original.completion_tokens)}
          </span>
        ),
      },
      {
        accessorKey: 'quota',
        header: t('Cost'),
        cell: ({ row }) => (
          <LogCostDisplay quota={row.original.quota} other={null} />
        ),
      },
      {
        accessorKey: 'use_time',
        header: t('Timing'),
        cell: ({ row }) => (
          <TimingMetricsCell
            useTimeSec={row.original.use_time}
            completionTokens={row.original.completion_tokens}
            isStream={row.original.is_stream}
          />
        ),
      },
      {
        id: 'details',
        header: t('Details'),
        cell: ({ row }) => (
          <Button
            variant='ghost'
            size='sm'
            onClick={() => setSelectedLog(row.original)}
          >
            {t('Details')}
          </Button>
        ),
      },
    ],
    [groupDescriptions, t]
  )
  const { table } = useDataTable({
    data: data?.items ?? [],
    columns,
    enableRowSelection: false,
    manualPagination: true,
    pageCount: 1,
    getRowId: (row, index) =>
      row.request_id
        ? `${row.request_id}-${row.created_at}`
        : `${row.created_at}-${row.token_id}-${row.model_name}-${row.type}-${index}`,
  })

  const handleSearch = () => {
    if (!draftRange.ok || !tokenIDIsValid) return
    setAppliedFilters({
      ...draftFilters,
      tokenID: normalizedDraftTokenID,
      modelName: draftFilters.modelName.trim(),
      requestID: draftFilters.requestID.trim(),
    })
    setPage(1)
    setSearchRevision((revision) => revision + 1)
  }

  const handleFilterKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (
      event.key !== 'Enter' ||
      event.nativeEvent.isComposing ||
      event.nativeEvent.keyCode === 229
    ) {
      return
    }
    event.preventDefault()
    handleSearch()
  }

  const resetFilters = () => {
    setDraftFilters({ ...initialFilters })
  }

  const hasActiveFilters =
    draftFilters.startDate.getTime() !== initialFilters.startDate.getTime() ||
    draftFilters.endDate.getTime() !== initialFilters.endDate.getTime() ||
    draftFilters.logType !== 'all' ||
    Boolean(
      draftFilters.group ||
      draftFilters.tokenID ||
      draftFilters.modelName ||
      draftFilters.requestID
    )
  const advancedFilterCount = [
    draftFilters.tokenID,
    draftFilters.requestID,
  ].filter(Boolean).length

  const dateRangeFilter = (
    <LogsFilterField wide>
      <CompactDateTimeRangePicker
        start={draftFilters.startDate}
        end={draftFilters.endDate}
        onChange={({ start, end }) =>
          setDraftFilters((current) => ({
            ...current,
            startDate: start ?? current.startDate,
            endDate: end ?? current.endDate,
          }))
        }
      />
    </LogsFilterField>
  )
  const modelFilter = (
    <LogsFilterField>
      <LogsFilterInput
        value={draftFilters.modelName}
        onChange={(event) =>
          setDraftFilters((current) => ({
            ...current,
            modelName: event.target.value,
          }))
        }
        onKeyDown={handleFilterKeyDown}
        placeholder={t('Model Name')}
        aria-label={t('Model Name')}
      />
    </LogsFilterField>
  )
  const groupFilter = (
    <LogsFilterField>
      <Select
        items={[
          { value: ALL_GROUPS_VALUE, label: t('All assigned groups') },
          ...(data?.groups ?? []).map((item) => ({
            value: item,
            label: getManagedGroupLabel(groupDescriptions, item),
          })),
        ]}
        value={draftFilters.group || ALL_GROUPS_VALUE}
        onValueChange={(value) =>
          setDraftFilters((current) => ({
            ...current,
            group: value === null || value === ALL_GROUPS_VALUE ? '' : value,
          }))
        }
      >
        <SelectTrigger aria-label={t('Group')}>
          <SelectValue>
            {draftFilters.group
              ? getManagedGroupLabel(groupDescriptions, draftFilters.group)
              : t('All assigned groups')}
          </SelectValue>
        </SelectTrigger>
        <SelectContent alignItemWithTrigger={false}>
          <SelectGroup>
            <SelectItem value={ALL_GROUPS_VALUE}>
              {t('All assigned groups')}
            </SelectItem>
            {(data?.groups ?? []).map((item) => (
              <SelectItem key={item} value={item}>
                {getManagedGroupLabel(groupDescriptions, item)}
              </SelectItem>
            ))}
          </SelectGroup>
        </SelectContent>
      </Select>
    </LogsFilterField>
  )
  const typeFilter = (
    <LogsFilterField>
      <Select
        items={MANAGED_LOG_TYPE_ITEMS}
        value={draftFilters.logType}
        onValueChange={(value) => {
          if (value === 'all' || value === '2' || value === '5') {
            setDraftFilters((current) => ({
              ...current,
              logType: value,
            }))
          }
        }}
      >
        <SelectTrigger aria-label={t('Type')}>
          <SelectValue>
            {t(MANAGED_LOG_TYPE_LABEL_KEYS[draftFilters.logType])}
          </SelectValue>
        </SelectTrigger>
        <SelectContent alignItemWithTrigger={false}>
          <SelectGroup>
            <SelectItem value='all'>{t('Consume and error logs')}</SelectItem>
            <SelectItem value='2'>{t('Consume')}</SelectItem>
            <SelectItem value='5'>{t('Error')}</SelectItem>
          </SelectGroup>
        </SelectContent>
      </Select>
    </LogsFilterField>
  )
  const advancedFilters = (
    <>
      <LogsFilterField>
        <LogsFilterInput
          value={draftFilters.tokenID}
          onChange={(event) =>
            setDraftFilters((current) => ({
              ...current,
              tokenID: event.target.value,
            }))
          }
          onKeyDown={handleFilterKeyDown}
          inputMode='numeric'
          placeholder={t('API Key ID')}
          aria-label={t('API Key ID')}
        />
      </LogsFilterField>
      <LogsFilterField>
        <LogsFilterInput
          value={draftFilters.requestID}
          onChange={(event) =>
            setDraftFilters((current) => ({
              ...current,
              requestID: event.target.value,
            }))
          }
          onKeyDown={handleFilterKeyDown}
          placeholder={t('Request ID')}
          aria-label={t('Request ID')}
        />
      </LogsFilterField>
    </>
  )

  const toolbar = (
    <div className='space-y-2'>
      <LogsFilterToolbar
        table={table}
        primaryFilters={
          <>
            {dateRangeFilter}
            {modelFilter}
            {groupFilter}
            {typeFilter}
          </>
        }
        advancedFilters={advancedFilters}
        mobilePinnedFilters={dateRangeFilter}
        mobileFilters={
          <>
            {modelFilter}
            {groupFilter}
            {typeFilter}
            {advancedFilters}
          </>
        }
        mobileFilterCount={
          [
            draftFilters.modelName,
            draftFilters.group,
            draftFilters.logType === 'all' ? '' : draftFilters.logType,
          ].filter(Boolean).length + advancedFilterCount
        }
        hasActiveFilters={hasActiveFilters}
        hasAdvancedActiveFilters={advancedFilterCount > 0}
        advancedFilterCount={advancedFilterCount}
        onSearch={handleSearch}
        searchLoading={logsQuery.isFetching}
        onReset={resetFilters}
      />
      <div className='space-y-1'>
        {rangeError && (
          <p role='alert' className='text-destructive text-sm'>
            {rangeError}
          </p>
        )}
        {!tokenIDIsValid && (
          <p role='alert' className='text-destructive text-sm'>
            {t('API Key ID must be a positive integer.')}
          </p>
        )}
      </div>
    </div>
  )

  return (
    <>
      <div className='flex h-full min-h-0 flex-col gap-3'>
        {responseStatus === 429 && (
          <Alert variant='destructive'>
            <AlertTitle>{t('Too many requests')}</AlertTitle>
            <AlertDescription>
              {t(
                'The search rate limit was reached. Current results are preserved; please try again shortly.'
              )}
            </AlertDescription>
          </Alert>
        )}
        {hasResponseError && responseStatus !== 429 && (
          <Alert variant='destructive'>
            <AlertTitle>{t('Failed to load logs')}</AlertTitle>
            <AlertDescription>
              {logsQuery.data?.message ?? t('Please try again later.')}
            </AlertDescription>
          </Alert>
        )}

        <div className='min-h-0 flex-1'>
          <DataTablePage
            table={table}
            columns={columns}
            isLoading={logsQuery.isLoading && !data}
            isFetching={logsQuery.isFetching}
            emptyTitle={t('No Logs Found')}
            emptyDescription={t(
              'No usage logs available. Logs will appear here once API calls are made.'
            )}
            toolbar={toolbar}
            showPagination={false}
            applyHeaderSize
            skeletonKeyPrefix='managed-usage-log-skeleton'
            tableClassName='[&_[data-slot=table]]:text-[13px] [&_[data-slot=table]_td]:text-[13px] [&_[data-slot=table]_td_*]:text-[13px] [&_[data-slot=table]_th]:text-[13px] [&_[data-slot=table]_th_*]:text-[13px]'
            renderRow={(row) => (
              <DataTableRow
                key={row.id}
                row={row}
                className={cn(
                  'transition-colors',
                  row.original.type === 5 && 'bg-destructive/5'
                )}
                getColumnClassName={() => 'py-2'}
              />
            )}
          />
        </div>
      </div>

      <ManagedGroupLogsPagination
        page={displayedPage}
        pageSize={pageSize}
        hasMore={data?.has_more ?? false}
        disabled={logsQuery.isFetching}
        onPageChange={(nextPage) => {
          if (nextPage === page) {
            void logsQuery.refetch()
            return
          }
          setPage(nextPage)
        }}
        onPageSizeChange={(nextPageSize) => {
          setPageSize(nextPageSize)
          setPage(1)
        }}
      />
      <ManagedLogDetailsDialog
        log={selectedLog}
        open={selectedLog !== null}
        groupDescription={
          selectedLog
            ? getManagedGroupLabel(groupDescriptions, selectedLog.use_group)
            : ''
        }
        onOpenChange={(open) => {
          if (!open) setSelectedLog(null)
        }}
      />
    </>
  )
}

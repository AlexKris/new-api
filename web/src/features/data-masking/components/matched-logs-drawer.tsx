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
import { ChevronLeft, ChevronRight, Eye, FileText } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { CopyButton } from '@/components/copy-button'
import {
  sideDrawerContentClassName,
  sideDrawerHeaderClassName,
} from '@/components/drawer-layout'
import { EmptyState } from '@/components/empty-state'
import { ErrorState } from '@/components/error-state'
import { LoadingState } from '@/components/loading-state'
import { StatusBadge } from '@/components/status-badge'
import { Button } from '@/components/ui/button'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { DetailsDialog } from '@/features/usage-logs/components/dialogs/details-dialog'
import { ModelBadge } from '@/features/usage-logs/components/model-badge'
import type { UsageLog } from '@/features/usage-logs/data/schema'
import { toIntlLocale } from '@/i18n/languages'
import dayjs from '@/lib/dayjs'
import { formatNumber } from '@/lib/format'

import { getDataMaskingItemLogs } from '../api'
import type { ActiveLogDrilldown, DataMaskingDashboardParams } from '../types'

interface MatchedLogsDrawerProps {
  drilldown: ActiveLogDrilldown | null
  baseParams: DataMaskingDashboardParams
  isRoot: boolean
  onClose: () => void
}

const PAGE_SIZE = 20

export function MatchedLogsDrawer(props: MatchedLogsDrawerProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [page, setPage] = useState(1)
  const [selectedLog, setSelectedLog] = useState<UsageLog | null>(null)

  const drilldown = props.drilldown
  const open = drilldown !== null

  const effectiveTokenId = drilldown?.tokenId ?? props.baseParams.token_id
  const effectiveTokenName = drilldown?.tokenName ?? props.baseParams.token_name
  const effectiveUsername = drilldown?.username ?? props.baseParams.username
  const effectiveEmptyToken =
    drilldown?.emptyToken ?? Boolean(props.baseParams.empty_token)

  useEffect(() => {
    setPage(1)
  }, [
    drilldown?.valueKey,
    drilldown?.category,
    drilldown?.action,
    effectiveTokenId,
    effectiveTokenName,
    effectiveUsername,
    effectiveEmptyToken,
    props.baseParams.group,
    props.baseParams.start_timestamp,
    props.baseParams.end_timestamp,
  ])

  const logsQuery = useQuery({
    queryKey: [
      'data-masking-item-logs',
      props.baseParams.start_timestamp,
      props.baseParams.end_timestamp,
      effectiveUsername,
      effectiveTokenId,
      effectiveTokenName,
      effectiveEmptyToken,
      props.baseParams.group,
      drilldown?.category,
      drilldown?.valueKey,
      drilldown?.action,
      page,
    ],
    queryFn: () =>
      getDataMaskingItemLogs({
        start_timestamp: props.baseParams.start_timestamp,
        end_timestamp: props.baseParams.end_timestamp,
        username: effectiveUsername,
        token_id: effectiveTokenId,
        token_name: effectiveTokenName,
        empty_token: effectiveEmptyToken ? 1 : undefined,
        group: props.baseParams.group,
        category: drilldown?.category,
        value_key: drilldown?.valueKey,
        action: drilldown?.action,
        p: page,
        page_size: PAGE_SIZE,
      }),
    enabled: open,
  })

  const total = logsQuery.data?.total ?? 0
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const items = logsQuery.data?.items ?? []

  useEffect(() => {
    if (logsQuery.data && page > totalPages) {
      setPage(totalPages)
    }
  }, [logsQuery.data, page, totalPages])

  return (
    <>
      <Sheet
        open={open}
        onOpenChange={(nextOpen) => {
          if (!nextOpen) {
            props.onClose()
          }
        }}
      >
        <SheetContent
          side='right'
          className={sideDrawerContentClassName('sm:max-w-2xl lg:max-w-3xl')}
        >
          <SheetHeader className={sideDrawerHeaderClassName()}>
            <div className='flex flex-wrap items-center gap-2 pr-8'>
              <SheetTitle className='font-mono text-sm'>
                {drilldown?.title ?? t('Matched Logs')}
              </SheetTitle>
              {drilldown?.subtitle && (
                <StatusBadge
                  label={drilldown.subtitle}
                  variant='neutral'
                  size='sm'
                  copyable={false}
                />
              )}
            </div>
            <SheetDescription className='text-xs'>
              {t(
                'Click any log entry to inspect its full masking report and call payload.'
              )}
            </SheetDescription>
          </SheetHeader>

          <div className='min-h-0 flex-1 overflow-y-auto px-4 py-3 sm:px-6'>
            {logsQuery.isLoading && <LoadingState className='min-h-[240px]' />}

            {logsQuery.isError && (
              <ErrorState
                onRetry={() => {
                  void logsQuery.refetch()
                }}
                className='min-h-[240px]'
              />
            )}

            {!logsQuery.isLoading &&
              !logsQuery.isError &&
              items.length === 0 && (
                <EmptyState
                  icon={FileText}
                  title={t('No matching logs found')}
                  className='min-h-[240px]'
                />
              )}

            {!logsQuery.isLoading && !logsQuery.isError && items.length > 0 && (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t('Time')}</TableHead>
                    <TableHead>{t('API Key / User')}</TableHead>
                    <TableHead>{t('Model')}</TableHead>
                    <TableHead className='text-right'>{t('Hits')}</TableHead>
                    <TableHead className='hidden sm:table-cell'>
                      {t('Request ID')}
                    </TableHead>
                    <TableHead className='text-right'>{t('Details')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((row) => (
                    <TableRow
                      key={row.id}
                      className='cursor-pointer'
                      onClick={() => setSelectedLog(row)}
                    >
                      <TableCell className='text-xs whitespace-nowrap tabular-nums'>
                        {dayjs.unix(row.created_at).format('MM-DD HH:mm:ss')}
                      </TableCell>
                      <TableCell className='max-w-[150px]'>
                        <div className='truncate text-xs font-medium'>
                          {row.token_name || row.username || '-'}
                        </div>
                        {row.token_name && row.username && (
                          <div className='text-muted-foreground truncate text-[11px]'>
                            @{row.username}
                          </div>
                        )}
                      </TableCell>
                      <TableCell>
                        {row.model_name ? (
                          <ModelBadge modelName={row.model_name} />
                        ) : (
                          <span className='text-muted-foreground text-xs'>
                            -
                          </span>
                        )}
                      </TableCell>
                      <TableCell className='text-right tabular-nums'>
                        <StatusBadge
                          label={formatNumber(row.matched_count, locale)}
                          variant='amber'
                          size='sm'
                          copyable={false}
                        />
                      </TableCell>
                      <TableCell
                        className='hidden sm:table-cell'
                        onClick={(e) => e.stopPropagation()}
                      >
                        {row.request_id ? (
                          <div className='inline-flex items-center gap-1'>
                            <code className='text-muted-foreground font-mono text-[11px]'>
                              {row.request_id.slice(0, 10)}…
                            </code>
                            <CopyButton
                              value={row.request_id}
                              className='size-5'
                              iconClassName='size-3'
                            />
                          </div>
                        ) : (
                          <span className='text-muted-foreground text-xs'>
                            -
                          </span>
                        )}
                      </TableCell>
                      <TableCell className='text-right'>
                        <Button
                          type='button'
                          variant='ghost'
                          size='sm'
                          className='h-7 gap-1 px-2 text-xs'
                          onClick={(e) => {
                            e.stopPropagation()
                            setSelectedLog(row)
                          }}
                        >
                          <Eye className='size-3.5' aria-hidden='true' />
                          {t('Inspect')}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            )}
          </div>

          {total > 0 && (
            <div className='border-border/70 bg-background/95 flex items-center justify-between border-t px-4 py-2.5 text-xs sm:px-6'>
              <span className='text-muted-foreground tabular-nums'>
                {t('Total {{total}} logs', {
                  total: formatNumber(total, locale),
                })}
              </span>
              <div className='flex items-center gap-1.5'>
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='h-7 px-2'
                  disabled={safePage <= 1 || logsQuery.isFetching}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  aria-label={t('Previous page')}
                >
                  <ChevronLeft className='size-3.5' />
                </Button>
                <span className='px-1.5 tabular-nums'>
                  {formatNumber(safePage, locale)} /{' '}
                  {formatNumber(totalPages, locale)}
                </span>
                <Button
                  type='button'
                  variant='outline'
                  size='sm'
                  className='h-7 px-2'
                  disabled={safePage >= totalPages || logsQuery.isFetching}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  aria-label={t('Next page')}
                >
                  <ChevronRight className='size-3.5' />
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>

      {selectedLog && (
        <DetailsDialog
          log={selectedLog}
          isAdmin
          isRoot={props.isRoot}
          defaultTab='data-masking'
          open={selectedLog !== null}
          onOpenChange={(nextOpen) => {
            if (!nextOpen) {
              setSelectedLog(null)
            }
          }}
        />
      )}
    </>
  )
}

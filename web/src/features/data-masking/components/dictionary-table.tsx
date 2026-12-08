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
import { Link } from '@tanstack/react-router'
import { ArrowRight, BookOpen, Settings2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'

import { CopyButton } from '@/components/copy-button'
import { EmptyState } from '@/components/empty-state'
import { StatusBadge } from '@/components/status-badge'
import { Button } from '@/components/ui/button'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { toIntlLocale } from '@/i18n/languages'
import dayjs from '@/lib/dayjs'
import { formatNumber } from '@/lib/format'
import { cn } from '@/lib/utils'

import type {
  ActiveLogDrilldown,
  DataMaskingDashboardSummary,
  DataMaskingDictionaryStat,
} from '../types'
import { ClientTablePager } from './client-table-pager'

const PAGE_SIZE = 50

interface DictionaryTableProps {
  items: DataMaskingDictionaryStat[]
  summary: DataMaskingDashboardSummary
  isRoot: boolean
  onOpenLogs: (drilldown: ActiveLogDrilldown) => void
}

export function DictionaryTable(props: DictionaryTableProps) {
  const { t, i18n } = useTranslation()
  const locale = toIntlLocale(i18n.resolvedLanguage || i18n.language)
  const [page, setPage] = useState(1)

  useEffect(() => {
    setPage(1)
  }, [props.items.length])

  const totalPages = Math.max(1, Math.ceil(props.items.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages)
  const pageItems = props.items.slice(
    (safePage - 1) * PAGE_SIZE,
    safePage * PAGE_SIZE
  )
  const zeroHitCount = Math.max(
    0,
    props.summary.dictionary_configured_count -
      props.summary.dictionary_hit_count
  )

  return (
    <div className='space-y-2.5'>
      <div className='bg-muted/30 flex flex-wrap items-center justify-between gap-2 rounded-md border px-3 py-2 text-xs'>
        <div className='text-muted-foreground flex flex-wrap items-center gap-x-3 gap-y-1'>
          <span>
            {t('Configured terms: {{count}}', {
              count: formatNumber(
                props.summary.dictionary_configured_count,
                locale
              ),
            })}
          </span>
          <span>·</span>
          <span className='text-foreground font-medium'>
            {t('Triggered: {{count}}', {
              count: formatNumber(props.summary.dictionary_hit_count, locale),
            })}
          </span>
          <span>·</span>
          <span>
            {t('Zero hits: {{count}}', {
              count: formatNumber(zeroHitCount, locale),
            })}
          </span>
        </div>

        {props.isRoot && (
          <Button
            variant='ghost'
            size='sm'
            className='h-7 gap-1.5 px-2 text-xs'
            render={
              <Link
                to='/system-settings/request-policies/$section'
                params={{ section: 'data-masking' }}
              />
            }
          >
            <Settings2 className='size-3.5' aria-hidden='true' />
            {t('Manage Dictionary')}
          </Button>
        )}
      </div>

      {props.items.length === 0 ? (
        <EmptyState
          icon={BookOpen}
          title={t('No dictionary entries')}
          description={t(
            'Configure custom sensitive terms in System Settings to track exact hit counts here.'
          )}
          className='min-h-[220px]'
        />
      ) : (
        <div className='overflow-x-auto'>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('Dictionary Term')}</TableHead>
                <TableHead className='hidden md:table-cell'>
                  {t('Placeholder')}
                </TableHead>
                <TableHead>{t('Status')}</TableHead>
                <TableHead className='text-right'>
                  {t('Replaced Hits')}
                </TableHead>
                <TableHead className='hidden text-right sm:table-cell'>
                  {t('Skipped (Code/Path)')}
                </TableHead>
                <TableHead className='hidden lg:table-cell'>
                  {t('Last Seen')}
                </TableHead>
                <TableHead className='text-right'>
                  {t('Matched Logs')}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pageItems.map((item) => {
                const isZero = item.log_count === 0
                const primaryHits = item.replaced_hits + item.detected_hits

                return (
                  <TableRow
                    key={item.value_key}
                    className={cn(isZero && 'opacity-70')}
                  >
                    <TableCell className='max-w-[240px]'>
                      <div className='flex items-center gap-1.5'>
                        <span
                          className='truncate text-xs font-medium'
                          title={item.source}
                        >
                          {item.source}
                        </span>
                        <CopyButton
                          value={item.source}
                          className='size-6 shrink-0'
                          iconClassName='size-3'
                        />
                      </div>
                    </TableCell>

                    <TableCell className='hidden md:table-cell'>
                      <code className='text-muted-foreground font-mono text-[11px]'>
                        {item.placeholder || '-'}
                      </code>
                    </TableCell>

                    <TableCell>
                      <StatusBadge
                        label={
                          item.configured ? t('Configured') : t('Historical')
                        }
                        variant={item.configured ? 'green' : 'neutral'}
                        size='sm'
                        copyable={false}
                      />
                    </TableCell>

                    <TableCell className='text-right text-xs font-medium tabular-nums'>
                      {formatNumber(primaryHits, locale)}
                    </TableCell>

                    <TableCell className='text-muted-foreground hidden text-right text-xs tabular-nums sm:table-cell'>
                      {formatNumber(item.skipped_code_hits, locale)}
                    </TableCell>

                    <TableCell className='text-muted-foreground hidden text-xs whitespace-nowrap tabular-nums lg:table-cell'>
                      {item.last_seen_at && item.last_seen_at > 0
                        ? dayjs.unix(item.last_seen_at).format('MM-DD HH:mm')
                        : '-'}
                    </TableCell>

                    <TableCell className='text-right'>
                      {item.log_count > 0 ? (
                        <Button
                          type='button'
                          variant='outline'
                          size='sm'
                          className='h-7 gap-1 px-2.5 text-xs tabular-nums'
                          onClick={() =>
                            props.onOpenLogs({
                              title: item.source,
                              subtitle: t('Sensitive dictionary'),
                              category: 'dictionary',
                              valueKey: item.value_key,
                              action:
                                primaryHits === 0 && item.skipped_code_hits > 0
                                  ? 'skipped_code'
                                  : undefined,
                            })
                          }
                        >
                          {t('View {{count}} logs', {
                            count: formatNumber(item.log_count, locale),
                          })}
                          <ArrowRight className='size-3' aria-hidden='true' />
                        </Button>
                      ) : (
                        <span className='text-muted-foreground px-2 text-xs tabular-nums'>
                          {t('0 logs')}
                        </span>
                      )}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          <ClientTablePager
            page={safePage}
            pageSize={PAGE_SIZE}
            totalItems={props.items.length}
            onPageChange={setPage}
          />
        </div>
      )}
    </div>
  )
}
